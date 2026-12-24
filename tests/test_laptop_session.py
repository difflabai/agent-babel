import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from babel.core import BridgeError
from laptop_session_helper import error_summary, native_context, SessionUnknown, submit

A, B = '10000000-0000-4000-8000-000000000001', '20000000-0000-4000-8000-000000000002'
CLAUDE, CODEX = {'CLAUDE_CODE_SESSION_ID': A}, {'CODEX_THREAD_ID': B}


class LaptopOperatorTests(unittest.TestCase):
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
    def test_session_is_found_for_claude_and_codex(self):
        found=[(c['client'],c['native_id']) for c in (native_context(env=CLAUDE),native_context(env=CODEX))]
        self.assertEqual(found,[('claude',A),('codex',B)])
    def test_nested_clients_need_an_explicit_choice(self):
        both={**CLAUDE,**CODEX}
        with self.assertRaises(SessionUnknown):native_context(env=both)
        self.assertEqual(native_context('claude',env=both)['native_id'],A)
        self.assertEqual(native_context('codex',env=both)['native_id'],B)
    def test_missing_session_is_never_guessed(self):
        for client,env in ((None,{}),('codex',CLAUDE)):
            with self.assertRaises(SessionUnknown):native_context(client,env=env)
    def test_known_refusals_are_explained_and_others_stay_private(self):
        request={'schema_version':2,**native_context(env=CLAUDE),'sha256':'1'*64}
        for stderr,shown in (('Babel could not start: Trusted account or client is unavailable\n','does not allow this client'),
                             ('private detail','BridgeError')):
            with patch('pwd.getpwuid',return_value=SimpleNamespace(pw_name='ntc')),patch('socket.gethostname',return_value='laptop'):
                with self.assertRaises(BridgeError) as caught:
                    submit(request,lambda *_,**__:SimpleNamespace(returncode=2,stderr=stderr))
            self.assertIn(shown,error_summary(caught.exception))
            self.assertNotIn('private detail',error_summary(caught.exception))
    def test_another_account_or_host_cannot_submit_as_laptop(self):
        for user,host in (('root','laptop'),('ntc','other-host')):
            with patch('pwd.getpwuid',return_value=SimpleNamespace(pw_name=user)),patch('socket.gethostname',return_value=host):
                with self.assertRaises(BridgeError):submit({'schema_version':2},lambda *_: self.fail('SSH must not run'))
    def test_legacy_or_worker_supplied_peer_cannot_select_admission(self):
        with patch('pwd.getpwuid',return_value=SimpleNamespace(pw_name='ntc')),patch('socket.gethostname',return_value='laptop'):
            for request in ({'schema_version':1},{'schema_version':2,'peer':'work@pop-os'}):
                with self.assertRaises(BridgeError):submit(request,lambda *_: self.fail('SSH must not run'))
