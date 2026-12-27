import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from babel.core import BridgeError
from laptop_session_helper import current_session, submit


class LaptopOperatorTests(unittest.TestCase):
    def test_current_cli_is_unambiguous_and_never_takes_an_id_from_arguments(self):
        codex = '10000000-0000-4000-8000-000000000001'
        claude = '10000000-0000-4000-8000-000000000002'
        env = dict(CODEX_THREAD_ID=codex, CLAUDE_CODE_SESSION_ID=claude)
        for invalid in ({},env,{'CLAUDE_CODE_SESSION_ID':'invalid'}):
            with self.assertRaises(BridgeError):
                current_session(None, invalid)
        self.assertEqual(current_session('codex', env)['native_id'], codex)
        self.assertEqual(current_session('claude', env)['native_id'], claude)
        self.assertEqual(current_session(None, {'CLAUDE_CODE_SESSION_ID':claude})['client'], 'claude')

    def test_cli_does_not_borrow_the_other_clients_session(self):
        sid = '10000000-0000-4000-8000-000000000001'
        for client, other, variable in (('codex', 'claude', 'CODEX_THREAD_ID'),
                                        ('claude', 'codex', 'CLAUDE_CODE_SESSION_ID')):
            with self.subTest(client=client):
                env = {variable: sid}
                self.assertEqual(current_session(None, env)['client'], client)
                self.assertEqual(current_session(client, env)['native_id'], sid)
                with self.assertRaises(BridgeError):
                    current_session(other, env)

    def test_operator_refusals_do_not_disclose_private_diagnostics(self):
        with patch('pwd.getpwuid', return_value=SimpleNamespace(pw_name='ntc')), \
                patch('socket.gethostname', return_value='laptop'):
            for reason in ('private detail', 'Babel could not start: Trusted account or client is unavailable'):
                result = SimpleNamespace(returncode=2, stderr=reason + '\nprivate detail', stdout='private output')
                with self.assertRaises(BridgeError) as caught:
                    submit({'schema_version': 2}, lambda *args, **kwargs: result)
                self.assertEqual(caught.exception.status, 503)
                self.assertNotIn('private detail', str(caught.exception))
                self.assertNotIn('private output', str(caught.exception))

    def test_fixed_peer_digest_only_request_over_verified_ssh(self):
        request={'schema_version':2,'client':'codex','native_id':'10000000-0000-4000-8000-000000000001',
                 'sha256':'1'*64,'event_id':'bootstrap:fixture-native-01','kind':'bootstrap'}
        calls=[]
        def runner(argv, **kwargs):
            calls.append((argv,kwargs))
            return SimpleNamespace(returncode=0,stdout='{"participant":"fixture-native-mailbox"}')
        with patch('pwd.getpwuid',return_value=SimpleNamespace(pw_name='ntc')),patch('socket.gethostname',return_value='laptop'):
            self.assertEqual(submit(request,runner)['participant'],'fixture-native-mailbox')
        argv,kwargs=calls[0]
        self.assertIn('StrictHostKeyChecking=yes',argv)
        self.assertEqual(argv[-1],'ntc@laptop')
        self.assertEqual(json.loads(kwargs['input']),request)
        self.assertNotIn('token',kwargs['input'])
    def test_another_account_or_host_cannot_submit_as_laptop(self):
        for user,host in (('root','laptop'),('ntc','other-host')):
            with patch('pwd.getpwuid',return_value=SimpleNamespace(pw_name=user)),patch('socket.gethostname',return_value=host):
                with self.assertRaises(BridgeError):submit({'schema_version':2},lambda *_: self.fail('SSH must not run'))
    def test_legacy_or_worker_supplied_peer_cannot_select_admission(self):
        with patch('pwd.getpwuid',return_value=SimpleNamespace(pw_name='ntc')),patch('socket.gethostname',return_value='laptop'):
            for request in ({'schema_version':1},{'schema_version':2,'peer':'work@pop-os'}):
                with self.assertRaises(BridgeError):submit(request,lambda *_: self.fail('SSH must not run'))
