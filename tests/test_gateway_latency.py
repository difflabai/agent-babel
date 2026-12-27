"""Exercise gateway contention with synthetic leases and a local SQLite writer."""
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.request import ProxyHandler, Request, build_opener

from babel.auth import Policy
from babel.core import Store
from babel.gateway import Gateway, GatewayHandler
from babel import mcp2
from babel.session_leases import SessionLeases
from tests.test_session_leases import SID, TOKENS, accounts, fixture, sha


class GatewayLatencyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / 'policy.json'
        path.write_text(json.dumps(fixture(time.time())))
        self.base = Policy.load(path)
        self.store = Store(Path(temp.name) / 'bridge.sqlite3')
        self.addCleanup(self.store.close)
        self.leases = SessionLeases(self.store, accounts(cap=64, records=128))
        self.session = self.boot(SID, TOKENS['auto'], 'first-boot')
        self.server = Gateway(0, self.base, 'https://babel.example.test', store=self.store)
        self.addCleanup(self.server.server_close)

    def boot(self, sid, token, event, kind='bootstrap'):
        return self.leases.bootstrap(self.base, peer='mikkel@pop-os', client='codex',
            native_id=sid, sha256=sha(token), event_id=event, kind=kind)

    def start(self):
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def poll(self, modern=False, token=TOKENS['auto']):
        params = {'name': 'receive_messages', 'arguments': {}}
        headers = {'Host': 'babel.example.test', 'X-Forwarded-Proto': 'https',
                   'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                   'Accept': 'application/json, text/event-stream'}
        if modern:
            params['_meta'] = {mcp2.PREFIX + 'protocolVersion': mcp2.VERSION,
                               mcp2.PREFIX + 'clientCapabilities': {}}
            headers.update({'MCP-Protocol-Version': mcp2.VERSION, 'Mcp-Method': 'tools/call',
                            'Mcp-Name': params['name']})
        rpc = {'jsonrpc': '2.0', 'method': 'tools/call', 'id': 1, 'params': params}
        url = f'http://127.0.0.1:{self.server.port}' + ('/mcp' if modern else '/mcp/v1')
        req = Request(url, data=json.dumps(rpc).encode(), headers=headers)
        with build_opener(ProxyHandler({})).open(req, timeout=5) as response:
            return json.load(response)['result']

    def test_poll_syncs_at_authentication_and_at_use_only(self):
        self.start()
        for modern in (False, True):
            with self.subTest(modern=modern), \
                    patch.object(self.store, 'sync_policy', wraps=self.store.sync_policy) as sync, \
                    patch('babel.gateway.EventService') as events:
                self.assertFalse(self.poll(modern)['isError'])
                self.assertEqual(sync.call_count, 2)
                events.assert_not_called()

    def test_policy_projection_does_not_query_each_unrelated_session(self):
        def select_count():
            selects = []
            self.store.db.set_trace_callback(lambda sql: selects.append(sql.split()[0]))
            try:
                policy = self.server.current_policy()
            finally:
                self.store.db.set_trace_callback(None)
            return len(policy.session_dynamic_roles), selects.count('SELECT')

        before, small = select_count()
        for i in range(25):
            self.boot(f'other-session-{i}', f'synthetic-credential-{i}', f'synthetic-boot-{i}')
        after, large = select_count()
        self.assertEqual(after, before + 25)
        self.assertEqual(large, small)

    def test_rotation_during_body_read_keeps_original_credential_binding(self):
        self.start()
        read = GatewayHandler.read_json

        def rotate(handler):
            self.boot(SID, TOKENS['rotated'], 'new-generation', 'resume')
            return read(handler)

        with patch.object(GatewayHandler, 'read_json', rotate):
            self.assertTrue(self.poll()['isError'])
        self.assertFalse(self.poll(token=TOKENS['rotated'])['isError'])

    def test_busy_writer_cannot_stop_accept_loop_or_change_request_timeout(self):
        self.store.db.execute('PRAGMA busy_timeout=25')
        other = sqlite3.connect(self.store.path)
        self.addCleanup(other.close)
        other.execute('BEGIN IMMEDIATE')
        self.server.service_actions()
        self.assertEqual(self.store.db.execute('PRAGMA busy_timeout').fetchone()[0], 25)
        other.rollback()
        self.start()
        self.assertFalse(self.poll()['isError'])

    def test_busy_request_cannot_block_the_idle_sweep(self):
        with patch.object(self.leases, 'cleanup', wraps=self.leases.cleanup) as sweep:
            with self.store.lock:
                accept = threading.Thread(target=self.server.service_actions)
                accept.start()
                accept.join(2)
                self.assertFalse(accept.is_alive())
            sweep.assert_not_called()
            self.server.next_sweep = 0
            self.server.service_actions()
            sweep.assert_called_once()
