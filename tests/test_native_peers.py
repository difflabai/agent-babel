"""Native accounts and opt-in setup with private, synthetic local fixtures."""
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import account_session_helper as helper
from babel import account_enrollment as enrollment, account_peers as peers, prompt_intake
from babel.account_bootstrap import cli_context, local_key
from babel.core import BridgeError
from collect_account_sessions import COLLECTOR_PEERS
from tests.account_client_fixture import SID


class NativePeers(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.root = self.home / '.config/255bits/agent-babel'
        self.root.mkdir(mode=0o700, parents=True)
        self.owner = SimpleNamespace(pw_name='ntc', pw_dir=str(self.home))
        self.account = self.root / 'trusted-account.json'
        self.opt_in = self.root / enrollment.TRANSPORT_FILE
        self.write(self.account, dict(schema_version=1, peer='ntc@laptop'))
        self.write(self.opt_in, dict(schema_version=1, enabled=True, transport=enrollment.SCOPED))
        for mock in [patch('pwd.getpwuid', return_value=self.owner),
                     patch('socket.gethostname', return_value='laptop'),
                     patch.dict(os.environ, {'CODEX_THREAD_ID':SID, 'CLAUDE_CODE_SESSION_ID':SID}, clear=True)]:
            mock.start()
            self.addCleanup(mock.stop)

    def write(self, path, data):
        path.write_text(json.dumps(data))
        path.chmod(0o600)

    def test_exact_peer_extension_is_root_managed_and_never_expands_pull_collection(self):
        path = self.home / 'peers'
        self.assertFalse(peers.extra_peers(path))
        self.write(path, ['worker@node-2'])
        real_stat = os.fstat

        def owned(fd):
            data = list(real_stat(fd))
            data[4] = 0
            return os.stat_result(data)

        with patch.object(peers.os, 'fstat', side_effect=owned):
            self.assertEqual(peers.extra_peers(path), {'worker@node-2'})
            self.assertEqual(COLLECTOR_PEERS, {'mikkel@pop-os', 'work@pop-os'})
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                peers.extra_peers(path)
            for invalid in (['*'], ['ntc@*'], ['worker@node', 'worker@node'], ['one@host\n'], {}, [None]):
                self.write(path, invalid)
                with self.assertRaises(ValueError):
                    peers.extra_peers(path)
        self.write(path, ['worker@node-2'])
        with patch.object(peers.os, 'fstat', return_value=SimpleNamespace(st_uid=111)):
            with self.assertRaises(ValueError):
                peers.extra_peers(path)
        link = path.with_suffix('.link')
        link.symlink_to(path)
        with self.assertRaises(OSError):
            peers.extra_peers(link)

    def test_laptop_and_extra_peers_use_same_prompt_gate_as_helpers(self):
        root = self.root / 'automatic-instances'
        self.assertTrue(prompt_intake.location(root, 'ntc@laptop', SID, create=True))
        extra = {'ntc@node-2'}
        with patch.object(peers, 'PEERS', peers.PEERS | extra), patch.object(peers, 'EXTRA_PEERS', extra), \
                patch.object(peers.os, 'uname', return_value=SimpleNamespace(nodename='node-2')):
            self.assertTrue(prompt_intake.location(root, 'ntc@node-2', SID, create=True))
            helper.Helper(root, 'ntc@node-2')
            with self.assertRaises(BridgeError):
                helper.Helper(root, 'ntc@laptop')
            with self.assertRaises(ValueError):
                prompt_intake.location(root, 'ntc@laptop', SID)
            with self.assertRaises(BridgeError):
                helper.Helper(root, 'work@node-2')

    def test_scoped_transport_pins_private_identity_without_agent_or_admin_fallback(self):
        transport = enrollment.Drainer(enrollment.Configuration(self.account)).transport
        with self.assertRaises((BridgeError, OSError)):
            transport.command('ntc@laptop')
        for name in ('enrollment-key', 'enrollment-host'):
            self.write(self.root / name, 'synthetic')
        os.environ['SSH_AUTH_SOCK'] = 'synthetic'
        with patch.object(enrollment, 'bounded_process', return_value=b'{}') as run:
            transport.submit('ntc@laptop', {'check': True})
            argv = run.call_args.args[0]
            self.assertEqual(argv[-3:], ['babel-enroll@159.195.17.119', enrollment.OPERATOR_COMMAND, 'ntc@laptop'])
            self.assertNotIn('User=root', argv)
            self.assertNotIn('SSH_AUTH_SOCK', run.call_args.kwargs['env'])
            for flag in ('IdentitiesOnly=yes', 'IdentityAgent=none', 'StrictHostKeyChecking=yes',
                         'UserKnownHostsFile=' + str(self.root / 'enrollment-host'),
                         str(self.root / 'enrollment-key')):
                self.assertIn(flag, argv)
        (self.root / 'enrollment-key').chmod(0o644)
        with self.assertRaises(BridgeError):
            transport.command('ntc@laptop')

    def test_explicit_setup_without_current_native_context_or_permission_creates_nothing(self):
        for client, env in [('other', {}), ('codex', {}), ('claude', {'CLAUDE_CODE_SESSION_ID':'bad'}),
                            ('claude', {'CLAUDE_CODE_REMOTE':'true', 'CLAUDE_CODE_SESSION_ID':SID})]:
            with patch.dict(os.environ, env, clear=True), self.assertRaises(BridgeError):
                helper.connect(self.account, client)
        self.opt_in.unlink()
        with self.assertRaises(BridgeError):
            helper.connect(self.account, 'codex')
        self.assertFalse((self.root / 'automatic-instances').exists())

    def test_explicit_setup_submits_only_own_bootstrap_and_checks_contacts_before_reporting_success(self):
        calls = []
        def submit(peer, request):
            calls.append((peer, request))
            key = local_key(peer, request)
            return dict(state='active', generation=1, deadline=time.time()+3600,
                        participant='bits255.'+request['client']+'.auto_'+key,
                        conversation='report_auto_'+key+'_ember')
        contacts = {'contacts':[{'recipient':'bits255.dots.ada_20261002'}]}
        with patch.object(enrollment.SSHTransport, 'submit', side_effect=submit), \
                patch.object(helper.Helper, 'call', return_value=contacts) as contacted:
            for client in ('codex', 'claude'):
                self.assertTrue(helper.connect(self.account, client)['verified'])
                self.assertTrue(helper.connect(self.account, client)['verified'])
            self.assertEqual(contacted.call_count, 4)
        self.assertEqual(len(calls), 2)
        for (peer, request), client in zip(calls, ('codex', 'claude')):
            self.assertEqual(peer, 'ntc@laptop')
            self.assertEqual(set(request), {'schema_version','client','native_id','sha256','event_id','kind','observed_at'})
            self.assertEqual(request['kind'], 'bootstrap')
            self.assertEqual(request['event_id'], cli_context(client)['event_id'])
            self.assertEqual(request['client'], client)
        self.assertNotEqual(calls[0][1]['sha256'], calls[1][1]['sha256'])
        self.assertFalse(list(self.root.rglob('resume-token')))

    def test_unverified_reply_fails_setup_and_never_falls_back_to_operator(self):
        with patch.object(enrollment.SSHTransport, 'submit', return_value={'state':'active'}) as submit, \
                patch.object(helper.Helper, 'verify') as verify, self.assertRaises(BridgeError):
            helper.connect(self.account, 'codex')
        submit.assert_called_once()
        verify.assert_not_called()
