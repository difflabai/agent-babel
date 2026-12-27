"""Opt in with BABEL_TEST_CODEX=1. No production home, provider or mailbox."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from account_session_helper import Helper
from babel import account_wake as wake
from babel.native_receiver import Native, NativeRejected, UnixWebSocket


@unittest.skipUnless(os.environ.get('BABEL_TEST_CODEX') == '1' and shutil.which('codex'), 'opt-in Codex check')
class NativeQueueTests(unittest.TestCase):
    def test_busy_thread_and_receipt_after_admission(self):
        rows, models, tools = {}, [], []
        busy, release = threading.Event(), threading.Event()

        class Stub(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"data":[]}')

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                self.send_response(200)
                if self.path == '/mcp':
                    tool = body['params']
                    tools.append(tool['name'])
                    row = rows[tool['arguments']['message_id']]
                    self.send_header('Content-Type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'jsonrpc': '2.0', 'id': body['id'], 'result': {'content': [
                        {'type': 'text', 'text': json.dumps({'message': row})}]}}).encode())
                    return
                models.append(body)
                if len(models) == 1:
                    busy.set()
                    release.wait(15)
                self.send_header('Content-Type', 'text/event-stream')
                self.end_headers()
                for event, state in [('response.created', 'in_progress'), ('response.completed', 'completed')]:
                    data = {'type': event, 'response': {'id': 'resp_' + str(len(models)), 'status': state, 'output': []}}
                    self.wfile.write(('event: ' + event + '\ndata: ' + json.dumps(data) + '\n\n').encode())

        folder = tempfile.TemporaryDirectory(prefix='babel-codex-')
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        home, config, sock = root / 'codex', root / 'account', root / 'native.sock'
        home.mkdir(mode=0o700)
        config.mkdir(mode=0o700)
        server = ThreadingHTTPServer(('127.0.0.1', 0), Stub)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        url = 'http://127.0.0.1:' + str(server.server_port)
        account = config / 'trusted-account.json'
        wake.write_json(account, {'schema_version': 1, 'peer': 'mikkel@pop-os'})
        (home / 'config.toml').write_text(
            'model_provider="fixture"\nmodel="babel-fixture"\n[model_providers.fixture]\n'
            'name="local"\nbase_url="' + url + '/v1"\nwire_api="responses"\n'
            'requires_openai_auth=false\nrequest_max_retries=0\nstream_max_retries=0\n'
            '[features]\nhooks=true\napps=false\nplugins=false\nmulti_agent_v2=false\n'
            '[analytics]\nenabled=false\n')
        # Route only the fixture's synthetic account to the local HTTP stub.
        wrapper = root / 'hook.py'
        wrapper.write_text(
            'import pwd,sys,types\nsys.path.insert(0,' + repr(str(Path(__file__).resolve().parents[1])) + ')\n'
            'import account_session_helper,account_lifecycle_hook\n'
            'account_session_helper.BASE=' + repr(url + '/mcp') + '\n'
            'pwd.getpwuid=lambda uid:types.SimpleNamespace(pw_name="mikkel")\n'
            'account_lifecycle_hook.main()\n')
        command = shlex.join([sys.executable, str(wrapper), '--client', 'codex', '--account-file', str(account)])
        (home / 'hooks.json').write_text(json.dumps({'hooks': {'UserPromptSubmit': [
            {'hooks': [{'type': 'command', 'command': command, 'timeout': 3}]}]}}))
        binary = os.environ.get('BABEL_TEST_BINARY') or shutil.which('codex')
        env = {'HOME': str(root), 'CODEX_HOME': str(home), 'PATH': os.environ['PATH'], 'LANG': 'C.UTF-8'}
        with patch.dict(os.environ, env, clear=True), subprocess.Popen(
                [binary, 'app-server', '--listen', 'unix://' + str(sock)], cwd=root,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                deadline = time.monotonic() + 10
                while not sock.exists() and proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(.05)
                client = UnixWebSocket(sock)
                self.addCleanup(client.close)
                native = Native(sock)
                sequence = 0

                def rpc(method, params):
                    nonlocal sequence
                    sequence += 1
                    client.deadline = time.monotonic() + 10
                    client.send(json.dumps({'id': sequence, 'method': method, 'params': params}).encode())
                    while True:
                        response = client.receive()
                        if response.get('id') == sequence:
                            self.assertNotIn('error', response)
                            return response['result']

                rpc('initialize', {'clientInfo': {'name': 'babel_fixture', 'version': '1'},
                                   'capabilities': {'experimentalApi': True}})
                client.send(b'{"method":"initialized","params":{}}')
                # The hook is enabled solely in this private, disposable app server.
                result = rpc('thread/start', {'cwd': str(root), 'model': 'babel-fixture', 'modelProvider': 'fixture',
                    'approvalPolicy': 'never', 'sandbox': 'read-only', 'config': {'bypass_hook_trust': True}})
                self.assertEqual(result['modelProvider'], 'fixture')
                sid = result['thread']['id']
                with patch('pwd.getpwuid', return_value=SimpleNamespace(pw_name='mikkel')):
                    helper = Helper(config / 'automatic-instances', 'mikkel@pop-os')
                    helper.prepare({'client': 'codex', 'native_id': sid, 'kind': 'bootstrap', 'event_id': 'bootstrap:' + sid})
                    box = wake.Mailbox(config, helper, sid)
                # Hold the lifecycle lock until the model fixture sees the
                # request. Codex must get a timely hook response and the same
                # native event must still reach disk after the lock clears.
                (box.path / 'lifecycle.lock').touch(mode=0o600)
                with open(box.path / 'lifecycle.lock', 'a') as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    rpc('turn/start', {'threadId': sid, 'input': [{'type': 'text', 'text': 'Hold this synthetic turn.'}]})
                    self.assertTrue(busy.wait(8))
                deadline = time.monotonic() + 5
                while not list((box.path / 'lifecycle-events').glob('*.json')):
                    self.assertLess(time.monotonic(), deadline, 'Codex hook lost the deferred event')
                    time.sleep(.02)
                self.assertEqual(native.metadata(sid)['status'], 'active')
                with self.assertRaises(NativeRejected):
                    native.queue(sid, str(root), 'must not be admitted', time.time() + 120)
                self.assertFalse(rpc('thread/queue/list', {'threadId': sid})['data'])

                # Simulate a prior receiver, or a turn starting during the CLI handoff.
                delivery = wake.Delivery(box, native)
                for i, mid in enumerate(('test-already-handled', 'test-still-unread')):
                    claim = wake.wake_claim(box, mid)
                    rows[mid] = {'id': mid, 'recipient': box.participant, 'status': 'queued', 'text': 'Fixture'}
                    delivery.state['submissions'][mid] = {'state': 'accepted', 'claim_id': claim,
                                                          'fingerprint': wake.fingerprint(rows[mid])}
                    delivery.persist()
                    rpc('thread/queue/add', {'threadId': sid, 'clientUserMessageId': f'10000000-0000-4000-8000-{i:012d}',
                        'input': [{'type': 'text', 'text': wake.notice(box, mid, claim)}]})
                self.assertEqual(len(rpc('thread/queue/list', {'threadId': sid})['data']), 2)
                rows['test-already-handled']['status'] = 'acknowledged'
                release.set()
                client.deadline = time.monotonic() + 12
                completed, hooks = 0, []
                while completed < 3:
                    event = client.receive()
                    if event['method'] == 'turn/completed':
                        self.assertEqual(event['params']['turn']['status'], 'completed')
                        completed += 1
                    elif event['method'] == 'hook/completed':
                        hooks.append(event['params']['run']['status'])
                self.assertIn('stopped', hooks)
                self.assertEqual(tools, ['message_status', 'message_status'])
                self.assertEqual(len(models), 2)
                self.assertIn('test-still-unread', json.dumps(models[1]))
                self.assertFalse(rpc('thread/queue/list', {'threadId': sid})['data'])
                self.assertEqual(wake.read_json(delivery.path), delivery.state)
            finally:
                release.set()
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
