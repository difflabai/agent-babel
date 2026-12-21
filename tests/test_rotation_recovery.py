"""Resumed sessions keep receiving mail; rejected wakes stay recoverable."""
import hashlib
import io
import json
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

import account_session_helper as helper_module
from babel import account_wake as wake
from babel.events import EventService
from babel.native_lifecycle import event_key
from tests.account_client_fixture import DispatcherTests, SID
from tests.test_cloud import EventTests, config, policy

EMBER = 'bits255.dots.ada_20261002'
CTX = {'client': 'codex', 'native_id': SID}
CONTACTS = {'contacts': [{'recipient': EMBER, 'conversation_id': 'synthetic'}]}


def denied(code=401):
    return HTTPError('https://example.test', code, '', {}, io.BytesIO(b''))


class RotationRecoveryTests(DispatcherTests, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.hook()
        self.path = self.helper.path(CTX)

    def resume(self, runtime):
        self.dispatcher.invocation = lambda: runtime
        self.now += 100
        self.assertEqual(self.hook(source='resume')['status'], 'queued')
        return json.loads((self.path / 'resume-event.json').read_text())['event_id']

    def accept(self, event_id):
        receipt = self.path / 'lifecycle-events' / (event_key(event_id)[7:] + '.receipt')
        helper_module.save(receipt, 'synthetic operator receipt\n')

    def read(self, name):
        return (self.path / name).read_text().strip()

    def test_later_resume_replaces_unsent_resume_and_keeps_current_token(self):
        token = self.read('token')
        first = self.resume('runtime-1')
        candidate = self.read('resume-token')
        self.assertNotEqual(self.resume('runtime-2'), first)
        self.assertNotEqual(self.read('resume-token'), candidate)
        self.assertEqual(self.read('token'), token)
        latest = [r for r in self.records() if r['kind'] == 'resume'][-1]
        digests = {r['sha256'] for r in self.records() if r['kind'] == 'resume'}
        self.assertEqual(len(digests), 2)
        self.assertIn(hashlib.sha256(self.read('resume-token').encode()).hexdigest(), digests)
        self.assertEqual(latest['kind'], 'resume')

    def test_later_resume_promotes_an_accepted_uncommitted_credential(self):
        self.accept(self.resume('runtime-1'))
        accepted = self.read('resume-token')
        self.resume('runtime-2')
        self.assertEqual(self.read('token'), accepted)
        self.assertNotEqual(self.read('resume-token'), accepted)

    def test_crash_between_candidate_and_manifest_does_not_lock_out(self):
        self.resume('runtime-1')
        (self.path / 'resume-event.json').unlink()
        self.resume('runtime-2')
        self.assertTrue((self.path / 'resume-event.json').exists())

    def test_receiver_commits_only_an_accepted_resume(self):
        self.helper.call = Mock(return_value=CONTACTS)
        event = self.resume('runtime-1')
        candidate = self.read('resume-token')
        wake.finish_rotation(self.helper, 'codex', SID, wake.AuthRetry())
        self.helper.call.assert_not_called()
        self.assertEqual(self.read('resume-token'), candidate)
        self.accept(event)
        wake.finish_rotation(self.helper, 'codex', SID, wake.AuthRetry())
        self.assertEqual(self.read('token'), candidate)
        self.assertFalse((self.path / 'resume-token').exists())
        self.assertFalse((self.path / 'rotation-journal.json').exists())

    def test_rejected_resume_backs_off_then_a_new_one_is_tried(self):
        self.accept(self.resume('runtime-1'))
        self.helper.call = Mock(side_effect=denied())
        retry = wake.AuthRetry()
        for _ in range(3):
            with self.assertRaises(wake.InboxAuthorizationRejected):
                wake.finish_rotation(self.helper, 'codex', SID, retry)
        self.assertEqual(self.helper.call.call_count, 1)
        self.accept(self.resume('runtime-2'))
        self.helper.call.side_effect = None
        self.helper.call.return_value = CONTACTS
        wake.finish_rotation(self.helper, 'codex', SID, retry)
        self.assertFalse((self.path / 'resume-token').exists())

    def test_tool_uses_current_token_until_resume_is_accepted(self):
        token = self.read('token')
        self.resume('runtime-1')
        seen = []

        def respond(request, timeout):
            value = request.get_header('Authorization')[7:]
            seen.append(value)
            if value != token:
                raise denied()
            return io.StringIO(json.dumps({'result': {'content': [{'text': json.dumps(CONTACTS)}]}}))
        with patch.object(helper_module, 'http_opener') as opener:
            opener.return_value.open.side_effect = respond
            self.assertEqual(self.helper.call(self.path, 'list_contacts', {}), CONTACTS)
        self.assertEqual(len(seen), 2)
        self.assertTrue((self.path / 'resume-token').exists())

    def test_rejected_response_socket_is_closed(self):
        error = denied()
        with patch.object(helper_module, 'http_opener') as opener:
            opener.return_value.open.side_effect = error
            with self.assertRaises(HTTPError):
                self.helper.call(self.path, 'list_contacts', {}, credential=self.path / 'token')
        self.assertTrue(error.fp is None or error.fp.closed)


class AuthRetryTests(unittest.TestCase):
    def test_same_credential_backs_off_to_an_hour(self):
        retry = wake.AuthRetry()
        with patch.object(wake.time, 'monotonic', return_value=0):
            delays = []
            for _ in range(6):
                retry.reject('a')
                delays.append(retry.delay)
            self.assertEqual(delays, [300, 600, 1200, 2400, 3600, 3600])
            retry.check('b')
            retry.reject('b')
            self.assertEqual(retry.delay, 300)


class RejectedWakeTests(EventTests):
    def setUp(self):
        super().setUp()
        self.service = EventService(self.store, policy(), config(grok=True), self.transport)

    def dead_wake(self, status=401):
        row = self.approved('grokbot')
        self.transport.status = status
        with self.assertLogs('babel.events', level='WARNING') as logs:
            self.assertTrue(self.service.process_one())
        return row, ' '.join(logs.output)

    def test_rejection_status_is_recorded_without_destination_or_key(self):
        _, output = self.dead_wake()
        item = self.store.db.execute('SELECT status,last_error FROM outbox').fetchone()
        self.assertEqual(tuple(item), ('dead', 'explicit_rejection_401'))
        self.assertIn('participant=grokbot kind=grok status=401', output)
        self.assertNotIn('routine', output)
        self.assertNotIn('credential', output)

    def test_requeue_retries_unread_only_with_the_same_event(self):
        self.dead_wake()
        event = self.store.db.execute('SELECT event_id FROM outbox').fetchone()[0]
        self.transport.status = 200
        self.assertEqual(self.service.requeue_rejected('ada'), 0)
        self.assertEqual(self.service.requeue_rejected('grokbot'), 1)
        self.assertTrue(self.service.process_one())
        self.assertEqual(self.store.wake_status()['notifications'], {'accepted': 1})
        self.assertEqual(self.store.db.execute('SELECT event_id FROM outbox').fetchone()[0], event)
        self.assertEqual(self.service.requeue_rejected('grokbot'), 0)

    def test_requeue_skips_acknowledged_messages(self):
        row, _ = self.dead_wake()
        self.store.acknowledge(row['id'], 'grokbot')
        self.assertEqual(self.service.requeue_rejected('grokbot'), 0)


def load_tests(loader, tests, pattern):
    # EventTests supplies the fixture; do not run its own cases twice.
    suite = unittest.TestSuite()
    for case in (RotationRecoveryTests, AuthRetryTests):
        suite.addTests(loader.loadTestsFromTestCase(case))
    for name in ('test_rejection_status_is_recorded_without_destination_or_key',
                 'test_requeue_retries_unread_only_with_the_same_event', 'test_requeue_skips_acknowledged_messages'):
        suite.addTest(RejectedWakeTests(name))
    return suite
