#!/usr/bin/env python3
"""Opt-in account helper. Credentials stay local. Same-UID processes are trusted together."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile
import threading
from urllib.error import HTTPError
from babel.account_bootstrap import cli_context, context, local_key, NATIVE
from babel.account_peers import approved_owner
from babel.core import BridgeError
from babel.compact import encode, present
from babel.tool_response import decode, INVALID, ToolFailure, tool_hint

BASE='https://babel.255bits.com/mcp/v1'
TOOLS=frozenset(('list_contacts','stage_message','receive_messages','claim_message','acknowledge_message','message_status','bridge_history','stage_report','read_report'))


_http=threading.local()


def http_opener():
    # Native lifecycle hooks prepare local metadata without making a request.
    # Avoid loading the TLS and HTTP client stack on every tool-use hook.
    import ssl
    from urllib.request import build_opener, HTTPRedirectHandler, HTTPSHandler

    # Receivers poll for weeks. Loading the CA bundle for every request costs
    # more CPU than the request itself, so keep one opener per thread.
    if not hasattr(_http,'opener'):
        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self,*args,**kwargs):return None
        _http.opener=build_opener(NoRedirect(),HTTPSHandler(context=ssl.create_default_context()))
    return _http.opener


class SessionNotPrepared(BridgeError):
    def __init__(self):
        super().__init__('Native session is not prepared; its trusted startup hook must prepare it',409)


def private(path, directory=False):
    for item in (path,*path.parents):
        if item.is_symlink():raise BridgeError('Account helper refuses symlinked paths')
    info=path.stat()
    if info.st_uid!=os.getuid() or info.st_mode & 0o077 or (directory and not stat.S_ISDIR(info.st_mode)) or (not directory and not stat.S_ISREG(info.st_mode)):
        raise BridgeError('Account helper needs owned private files/directories')


def save(path,value):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        f.write(value);f.flush();os.fsync(f.fileno())


def replace(path,value):
    # A unique name: a killed hook's leftover must not block every later write.
    fd,tmp=tempfile.mkstemp(prefix='.'+path.name+'-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:
            f.write(value);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def recover_rotation(path):
    journal=path/'rotation-journal.json'
    if not journal.exists() and not journal.is_symlink():return
    private(journal);record=json.loads(journal.read_text())
    if set(record)!={'event_id','sha256'}:raise BridgeError('Invalid rotation journal; preserve for reconciliation')
    candidate=path/'resume-token'
    current=candidate if candidate.exists() else path/'token';private(current)
    if hashlib.sha256(current.read_text().strip().encode()).hexdigest()!=record['sha256']:raise BridgeError('Rotation journal does not match retained credential')
    enrollment=path/'enrollment.json'
    if enrollment.exists() or enrollment.is_symlink():
        private(enrollment);manifest=json.loads(enrollment.read_text());manifest['sha256']=record['sha256']
        replace(enrollment,json.dumps(manifest)+'\n')
    trusted=path/'trusted-enrollment.json'
    if trusted.exists() or trusted.is_symlink():
        # A turn during the rotation may have rewritten this with the old digest.
        private(trusted);manifest=json.loads(trusted.read_text());manifest['sha256']=record['sha256']
        replace(trusted,json.dumps(manifest,sort_keys=True)+'\n')
    if current==candidate:os.replace(candidate,path/'token')
    replace(path/'last-resume.json',json.dumps(record)+'\n')
    event=path/'resume-event.json'
    if event.exists():private(event);event.unlink()
    journal.unlink()
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def bind_reviewed(helper, config_dir, ctx):
    """Exact operator-reviewed native-to-legacy mapping; never scan/adopt by name."""
    mapping=Path(config_dir)/'native-bindings.json'
    if not mapping.exists() and not mapping.is_symlink():return
    private(mapping)
    if mapping.stat().st_size>16384:raise BridgeError('Native binding map too large')
    data=json.loads(mapping.read_text())
    if set(data)!={'schema_version','bindings'} or data['schema_version']!=1 or not isinstance(data['bindings'],dict) or len(data['bindings'])>64:
        raise BridgeError('Invalid reviewed native binding map')
    name=data['bindings'].get(ctx['client']+':'+ctx['native_id'])
    if name is None:return
    import re
    if not isinstance(name,str) or not re.fullmatch(r'[a-z][a-z0-9_-]{0,23}',name):
        raise BridgeError('Invalid reviewed legacy instance name')
    helper.use_legacy(ctx,Path(config_dir)/'instances'/(ctx['client']+'-'+name))


class Helper:
    def __init__(self, root, peer, *, token_factory=None):
        if not approved_owner(peer):
            raise BridgeError('Automatic worker account is not approved',403)
        self.root,self.peer=Path(root),peer
        self.token_factory=token_factory or (lambda:secrets.token_hex(32))
        self.legacy=None
        # Constructing a reader must not create state outside a session's sandbox.
        if self.root.exists() or self.root.is_symlink():private(self.root,True)

    def use_legacy(self,ctx,path):
        path=Path(path);private(path,True)
        recover_rotation(path)
        enrollment=path/'enrollment.json';private(enrollment)
        request=json.loads(enrollment.read_text())
        if request.get('client')!=ctx['client']:raise BridgeError('Legacy client mismatch')
        token=path/'token';private(token)
        if request.get('sha256')!=hashlib.sha256(token.read_text().strip().encode()).hexdigest():raise BridgeError('Legacy instance digest mismatch')
        binding=path/'account-native-binding.json'
        expected={'peer':self.peer,'client':ctx['client'],'native_id':ctx['native_id'],'participant':request.get('participant')}
        if binding.exists() or binding.is_symlink():
            private(binding)
            if json.loads(binding.read_text())!=expected:raise BridgeError('Legacy instance already bound to another context')
        else:save(binding,json.dumps(expected)+'\n')
        self.legacy=(ctx,path)

    def path(self,ctx,*,create=False):
        if self.legacy:
            if self.legacy[0]!=ctx:raise BridgeError('Legacy native context mismatch')
            private(self.legacy[1],True);return self.legacy[1]
        path=self.root/(ctx['client']+'-auto_'+local_key(self.peer,ctx))
        if create:
            if not self.root.exists():self.root.mkdir(mode=0o700,parents=True)
            private(self.root,True)
            if not path.exists():path.mkdir(mode=0o700)
        elif not self.root.exists() or not path.exists():
            raise SessionNotPrepared()
        private(self.root,True)
        private(path,True)
        return path

    def prepare(self,ctx,resume_event=None):
        import fcntl
        path=self.path(ctx,create=True)
        fd=os.open(path/'lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX)
            recover_rotation(path)
            tokenfile=path/'token'
            if not tokenfile.exists():
                if any(p.name!='lock' for p in path.iterdir()):raise BridgeError('Incomplete instance; preserve and inspect before retry')
                save(tokenfile,self.token_factory()+'\n')
            private(tokenfile)
            token=tokenfile.read_text().strip()
            credential=tokenfile
            if resume_event:
                if not isinstance(resume_event,str) or not NATIVE.fullmatch(resume_event):raise BridgeError('Fresh account-local resume event required')
                candidate=path/'resume-token'
                manifest=path/'resume-event.json'
                last=path/'last-resume.json'
                previous=json.loads(last.read_text()) if last.exists() else None
                if previous and previous.get('event_id')==resume_event:
                    private(last)
                    if previous.get('sha256')!=hashlib.sha256(token.encode()).hexdigest():raise BridgeError('Previously committed resume token changed')
                    candidate=tokenfile
                else:
                    pending=None
                    if candidate.exists() or candidate.is_symlink():
                        private(candidate)
                        if manifest.exists() or manifest.is_symlink():
                            private(manifest);pending=json.loads(manifest.read_text())
                    if not pending or pending.get('event_id')!=resume_event:
                        # An earlier resume may be accepted but never committed,
                        # or have aged out unsent. Refusing the newer one left the
                        # session locked out for good. Every resume may rotate to
                        # a new credential, so replace the pending one. Keep an
                        # accepted credential as the current token meanwhile.
                        if pending and not self.legacy and self.accepted_resume(ctx,pending,candidate):
                            replace(tokenfile,candidate.read_text().strip()+'\n')
                        fresh=self.token_factory()
                        replace(candidate,fresh+'\n')
                        replace(manifest,json.dumps({'event_id':resume_event,'sha256':hashlib.sha256(fresh.encode()).hexdigest()}))
                token=candidate.read_text().strip();credential=candidate
            if not isinstance(token,str) or not 32<=len(token)<=256 or not all(c.isalnum() or c in '_-' for c in token):raise BridgeError('Invalid private session credential')
            request={'schema_version':2,**ctx,'sha256':hashlib.sha256(token.encode()).hexdigest()}
            if resume_event:request.update(kind='resume',event_id=resume_event)
            if self.legacy:
                request['existing_participant']=json.loads((path/'enrollment.json').read_text())['participant']
            name=path/'trusted-enrollment.json'
            if name.exists() or name.is_symlink():private(name)
            replace(name,json.dumps(request,sort_keys=True)+'\n')
            if self.legacy:
                spool=self.root/(ctx['client']+'-auto_'+local_key(self.peer,ctx))
                if not spool.exists():spool.mkdir(mode=0o700,parents=True)
                private(spool,True)
                target=spool/'trusted-enrollment.json'
                if target.exists() or target.is_symlink():private(target)
                replace(target,json.dumps(request,sort_keys=True)+'\n')
            return path,credential,request
        finally:os.close(fd)

    def accepted_resume(self,ctx,pending,candidate):
        """Whether the operator's durable receipt covers this exact credential."""
        event_id=pending.get('event_id')
        # A crash can leave a newer candidate beside an older manifest. Manifests
        # written before digests were recorded could not reach that state.
        if pending.get('sha256') not in (None,hashlib.sha256(candidate.read_text().strip().encode()).hexdigest()):return False
        if not isinstance(event_id,str) or not NATIVE.fullmatch(event_id):return False
        from babel.native_lifecycle import event_key
        folder=self.root/(ctx['client']+'-auto_'+local_key(self.peer,ctx))/'lifecycle-events'
        receipt=folder/(event_key(event_id)[7:]+'.receipt')
        if not receipt.exists() and not receipt.is_symlink():return False
        private(receipt)
        return True

    def commit_accepted_resume(self,path,ctx):
        """Finish a rotation the operator already accepted.

        Receivers call this so mail reaches a resumed session before its agent
        happens to use a tool. It neither mints a credential nor renews access.
        """
        candidate,manifest=path/'resume-token',path/'resume-event.json'
        if not candidate.exists() or not manifest.exists():return False
        private(manifest)
        if not self.accepted_resume(ctx,json.loads(manifest.read_text()),candidate):return False
        self.verify(path,candidate)
        return True

    def call(self,path,tool,args,credential=None,expected_digest=None,timeout=20):
        if tool not in TOOLS:raise BridgeError('Unsupported helper tool')
        if type(timeout) not in (int,float) or not 0<timeout<=20:raise BridgeError('Invalid helper request timeout')
        if expected_digest is not None and credential is None:
            raise BridgeError('Pinned tool calls require an explicit existing credential')
        if tool in ('stage_report','read_report'):
            from babel.reporting import report_tool,local_store
            return report_tool(local_store(path),tool,args,lambda name,data:self.call(path,name,data,credential,expected_digest))
        if credential is None and (path/'resume-token').exists():
            # Authenticated verification commits the retained candidate in place.
            # No fresh credential is minted by a tool call or a retry.
            try:self.verify(path,path/'resume-token')
            except HTTPError as error:
                # Not accepted yet: the committed credential may still be valid.
                if error.code not in (401,403):raise
        credential=credential or path/'token';private(credential)
        token=credential.read_text().strip()
        if expected_digest is not None and hashlib.sha256(token.encode()).hexdigest()!=expected_digest:
            raise BridgeError('Pinned session credential changed',403)
        from urllib.request import Request
        data={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':tool,'arguments':args}}
        req=Request(BASE,data=encode(data).encode(),headers={'Authorization':'Bearer '+token,
            'Content-Type':'application/json','Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        try:
            with http_opener().open(req,timeout=timeout) as response:payload=json.load(response)
        except HTTPError as error:
            error.close()  # The exception owns the socket; callers need only its code.
            raise
        except (ValueError,RecursionError):
            raise ToolFailure(INVALID) from None
        return decode(tool,args,payload)

    def verify(self,path,credential):
        import fcntl
        if not credential.exists() and (path/'last-resume.json').exists():credential=path/'token'
        private(credential)
        digest=hashlib.sha256(credential.read_text().strip().encode()).hexdigest()
        # Never hold the mailbox lock across the network: startup hooks have only
        # a few seconds to take it, and a killed hook loses its resume evidence.
        contacts=self.call(path,'list_contacts',{},credential,digest)['contacts']
        if self.legacy:
            if not contacts or not any(c['recipient'] in ('bits255.dots.ada_20261002','bits255.grokbot.grok_20261002') for c in contacts):raise BridgeError('Legacy reporting grants unavailable',403)
        elif len(contacts)!=1 or contacts[0]['recipient']!='bits255.dots.ada_20261002':raise BridgeError('Default reporting profile mismatch',403)
        if credential.name=='resume-token':
            fd=os.open(path/'lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX)
                # Another process may have committed or replaced it meanwhile.
                if credential.exists() and hashlib.sha256(credential.read_text().strip().encode()).hexdigest()==digest:
                    # Journal only after authenticated confirmation. A crash between
                    # metadata and token replacement is locally recoverable.
                    event=json.loads((path/'resume-event.json').read_text())
                    replace(path/'rotation-journal.json',json.dumps({'event_id':event['event_id'],'sha256':digest})+'\n')
                    recover_rotation(path)
            finally:os.close(fd)
        return {'verified':True,'contacts':contacts}


def connect(account_file, client):
    """Explicit setup from this running CLI. Never infer a turn or resume."""
    import sqlite3
    import time
    from babel.account_enrollment import (Configuration, SSHTransport, accepted_reply, read_json,
                                          receipt, validate_request, IDLE,
                                          OperatorRejected, TransportUnavailable)
    from babel.lifecycle_dispatcher import Dispatcher
    from babel.native_lifecycle import event_key
    ctx = cli_context(client)
    config = Configuration(account_file)
    if not config.enabled:
        raise BridgeError('Account enrollment disabled')
    helper = Helper(config.instances, config.peer)
    bind_reviewed(helper, config.root, ctx)
    try:
        path = helper.path(ctx)
    except SessionNotPrepared:
        path = None
    if path and (path / 'token').is_file():
        try:
            return {'verified': True, 'contacts': helper.call(path, 'list_contacts', {})['contacts']}
        except HTTPError as exc:
            if exc.code not in (401, 403) or helper.legacy or (path / 'resume-token').exists():
                raise
    if helper.legacy:
        raise BridgeError('Reviewed legacy operator mapping required')
    # Share the startup lock, immutable evidence and receipt with the native
    # dispatcher. Otherwise later turns look like bare events to the drainer.
    try:
        Dispatcher(helper).prepare_cli(client)
    except sqlite3.Error:
        raise BridgeError('Native enrollment journal unavailable') from None
    path = helper.path(ctx)
    event = path / 'lifecycle-events' / (event_key(ctx['event_id'])[7:] + '.json')
    credential = path / 'token'
    private(credential)
    digest = hashlib.sha256(credential.read_text().strip().encode()).hexdigest()
    now = time.time()
    request = validate_request(config.peer, path.name, event, read_json(event), now)
    current = Configuration(account_file)
    if (not current.enabled or current.peer != config.peer or current.scoped != config.scoped
            or any(request[k] != v for k, v in ctx.items()) or request['sha256'] != digest
            or now - request['observed_at'] >= IDLE or (path / 'resume-token').exists()):
        raise BridgeError('Native startup evidence unavailable')
    transport = SSHTransport(config.home, scoped=config.scoped)
    try:
        reply = transport.submit(config.peer, request)
        accepted_reply(config.peer, request, reply, time.time())
        receipt(event, request)
    except (OperatorRejected, TransportUnavailable):
        raise BridgeError('Native enrollment unavailable') from None
    return helper.verify(path, credential)


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('bootstrap','tool','connect'))
    p.add_argument('--client',choices=('codex','claude','cursor','opencode','grokbot'),required=True)
    p.add_argument('--account-file',required=True,help='Owned private one-time account config, not a secret')
    p.add_argument('--hook-context',action='store_true',help='Read actual Claude/Cursor SessionStart JSON on stdin')
    p.add_argument('--resume-event',help='Fresh real runtime/user resume event; never from a poll/retry')
    p.add_argument('--tool',choices=sorted(TOOLS))
    p.add_argument('--legacy-instance',help='Reviewed same-session legacy instance directory; preserves its credential location and grants')
    p.add_argument('--native-session',help='Actual Claude/Cursor context captured by its account-local startup hook')
    a=p.parse_args()
    try:
        if a.action=='connect':
            if (a.native_session is not None or a.legacy_instance is not None or a.hook_context
                    or a.resume_event is not None or a.tool is not None):
                p.error('connect uses only the current native CLI environment')
            result = connect(a.account_file, a.client)
            print(encode({'verified': result['verified'], **present('list_contacts', {}, lambda _: result)}))
            return
        config=Path(a.account_file);private(config)
        if config.stat().st_size>4096:raise BridgeError('Account configuration too large')
        cfg=json.loads(config.read_text())
        if set(cfg)!= {'schema_version','peer'} or cfg['schema_version']!=1:raise BridgeError('Invalid account config')
        if a.action=='tool' and (a.hook_context or a.resume_event):raise BridgeError('Tool reads cannot create lifecycle activity')
        raw=sys.stdin.buffer.read(65537) if a.hook_context or a.action=='tool' else b'{}'
        if len(raw)>65536:raise BridgeError('Helper input too large')
        data=json.loads(raw)
        hook=data if a.hook_context else None
        if a.native_session:
            if a.hook_context:raise BridgeError('Conflicting native contexts')
            hook={'hook_event_name':'SessionStart' if a.client in ('claude','codex','grokbot') else 'session.observed' if a.client=='opencode' else 'sessionStart','session_id':a.native_session}
        if a.client in ('opencode','grokbot') and a.legacy_instance and not hook:
            if not a.legacy_instance or hook or a.native_session:raise BridgeError('This automatic native adapter is unavailable')
            legacy=Path(a.legacy_instance);private(legacy,True);file=legacy/'enrollment.json';private(file)
            old=json.loads(file.read_text())
            if old.get('client')!=a.client or not isinstance(old.get('participant'),str):raise BridgeError('Legacy context mismatch')
            native='legacy:'+hashlib.sha256(old['participant'].encode()).hexdigest()[:32]
            ctx={'client':a.client,'native_id':native,'kind':'bootstrap','event_id':'bootstrap:'+native}
        else:ctx=context(a.client,hook=hook)
        helper=Helper(config.parent/'automatic-instances',cfg['peer'])
        if a.legacy_instance:helper.use_legacy(ctx,a.legacy_instance)
        else:bind_reviewed(helper,config.parent,ctx)
        if a.action=='bootstrap':
            path,credential,request=helper.prepare(ctx,a.resume_event)
            try:result=helper.verify(path,credential)
            except HTTPError as exc:
                if exc.code not in (401,403):raise
                result={'verified':False,'status':'awaiting_operator_enrollment','request_file':str(path/'trusted-enrollment.json')}
        else:
            if not a.tool:raise BridgeError('Select a helper tool')
            path=helper.path(ctx)
            if not (path/'token').exists():raise SessionNotPrepared()
            result=present(a.tool,data,lambda args:helper.call(path,a.tool,args))
            from babel.reporting import with_reporting_policy
            result=with_reporting_policy(path,result,compact=data.get('compact',True))
        print(encode(result))
    except SessionNotPrepared:
        if a.client in ('codex', 'claude'):
            p.exit(2,'No mailbox yet. Run ~/.local/bin/babel-instance setup --client '+a.client+' in this session. No session state was created.\n')
        p.exit(2,'Babel native session is not prepared; its trusted startup hook must prepare it. No session state was created.\n')
    except (BridgeError,OSError,ValueError,KeyError,RecursionError) as error:
        # Never dump exception URLs, tokens, config, headers or provider payloads.
        if a.action=='connect':
            p.exit(2,'Babel setup unavailable. Check the current CLI, enrollment and native resume after expiry.\n')
        hint=tool_hint(error) if a.action=='tool' else None
        if hint:p.exit(2,hint+'\n')
        p.exit(2,'Babel account helper failed; preserve its existing instance and private enrollment request.\n')

if __name__=='__main__':main()
