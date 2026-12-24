#!/usr/bin/env python3
"""Own native laptop mailbox over the operator's existing verified SSH route."""
import argparse
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
from urllib.error import HTTPError

from account_session_helper import Helper, TOOLS, private, bind_reviewed, SessionNotPrepared
from babel.account_bootstrap import context
from babel.core import BridgeError

PEER = 'ntc@laptop'
OPERATOR = 'root@159.195.17.119'


# Only expose exact known operator failures. Arbitrary SSH stderr can contain
# private request/configuration data and must never be copied to a terminal.
OPERATOR_ERRORS = {
    'Babel could not start: Trusted account or client is unavailable':
        ('Operator enrollment refused: the server does not allow this client from this laptop. '
         'Only its operator can change that (HTTP 403)', 403),
    'Babel could not start: Trusted active-session capacity reached':
        ('Operator enrollment refused: trusted active-session capacity reached (HTTP 429)', 429),
    'Babel could not start: Authorization projection capacity reached':
        ('Operator enrollment refused: authorization projection capacity reached (HTTP 429)', 429),
    'Babel could not start: Idle session needs fresh account-local resume evidence and credential rotation':
        ('Operator enrollment refused: idle session needs fresh account-local resume evidence and credential rotation (HTTP 403)', 403),
}


# The session ID each client exports to its own tool processes.
SESSIONS = {'claude': 'CLAUDE_CODE_SESSION_ID', 'codex': 'CODEX_THREAD_ID'}


def native_context(client=None, *, env=None):
    """This process's own session. Never takes an ID from the command line."""
    env = os.environ if env is None else env
    found = [name for name, variable in SESSIONS.items() if env.get(variable)]
    if client is None:
        if len(found) != 1:
            raise SessionUnknown('More than one session ID is set; add --client claude or --client codex'
                                 if found else 'No Claude or Codex session ID is set here')
        client = found[0]
    elif client not in found:
        raise SessionUnknown(SESSIONS[client]+' is not set, so this is not a '+client+' session')
    # Both clients can be nested, so pass only the chosen session's identity.
    hook = {'hook_event_name': 'SessionStart', 'session_id': env[SESSIONS[client]]}
    return context(client, env=env, hook=hook)


class SessionUnknown(BridgeError):
    """Safe to print: names only the variables, never their values."""


def error_summary(error):
    if isinstance(error, SessionUnknown):
        return str(error)
    if isinstance(error, HTTPError):
        return 'HTTP '+str(error.code)
    if isinstance(error, BridgeError) and str(error) in {
            message for message, _ in OPERATOR_ERRORS.values()}:
        return str(error)
    return type(error).__name__


def submit(request, runner=subprocess.run):
    # Peer is fixed operator metadata from this approved UNIX account, never a
    # field accepted from worker JSON. Only the credential digest leaves here.
    if pwd.getpwuid(os.getuid()).pw_name != 'ntc' or socket.gethostname() != 'laptop':
        raise BridgeError('This helper belongs to the approved laptop account', 403)
    if request.get('schema_version') != 2 or 'peer' in request:
        raise BridgeError('Expected native lifecycle request')
    result = runner(['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                     '-o', 'PreferredAuthentications=publickey', '-o', 'PasswordAuthentication=no',
                     '-o', 'KbdInteractiveAuthentication=no', '-o', 'ConnectTimeout=8',
                     OPERATOR, '/usr/local/sbin/agent-babel-trusted-session', PEER],
                    input=json.dumps(request), capture_output=True, text=True, timeout=30)
    if result.returncode:
        known = OPERATOR_ERRORS.get(result.stderr.strip())
        if known:
            raise BridgeError(*known)
        raise BridgeError('Private operator enrollment failed; preserve the native request', 503)
    return json.loads(result.stdout)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('setup', 'check', 'tool'))
    parser.add_argument('--client', choices=sorted(SESSIONS), help='Only needed when one client runs inside the other')
    parser.add_argument('--tool', choices=sorted(TOOLS))
    args = parser.parse_args()
    try:
        config = Path.home()/'.config/255bits/agent-babel/trusted-account.json'
        private(config)
        if config.stat().st_size > 4096 or json.loads(config.read_text()) != {'schema_version': 1, 'peer': PEER}:
            raise BridgeError('Invalid laptop account configuration')
        ctx = native_context(args.client)
        helper = Helper(config.parent/'automatic-instances', PEER)
        bind_reviewed(helper, config.parent, ctx)
        if args.action == 'setup':
            path, credential, request = helper.prepare(ctx)
            try:
                result = helper.verify(path, credential)
            except HTTPError as error:
                if error.code not in (401, 403):
                    raise
                submit(request)
                result = helper.verify(path, credential)
        else:
            path = helper.path(ctx)
            if not (path/'token').exists():
                raise SessionNotPrepared()
            if args.action == 'check':
                result = helper.verify(path, path/'token')
            else:
                if not args.tool:
                    raise BridgeError('Select a helper tool')
                raw = __import__('sys').stdin.buffer.read(65537)
                if len(raw) > 65536:
                    raise BridgeError('Tool input too large')
                result = helper.call(path, args.tool, json.loads(raw or b'{}'))
        print(json.dumps(result))
        return 0
    except SessionNotPrepared:
        print('Babel native session is not prepared; run babel-session setup first. No session state was created.', file=__import__('sys').stderr)
        return 2
    except (BridgeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print('Babel laptop connection failed: '+error_summary(error)+'. Private session files are retained.', file=__import__('sys').stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
