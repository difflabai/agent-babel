"""Account receiver tests use synthetic mailboxes/native peers, never models."""
from concurrent.futures import Future
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from babel import account_wake as wake
from babel.core import BridgeError
from babel import native_receiver as native
from tests.account_client_fixture import DispatcherTests, SID, TURN

SID2 = '20000000-0000-4000-8000-000000000002'
EMBER = 'bits255.dots.ada_20261002'


class AccountWakeFixture(DispatcherTests):
    def setUp(self):
        super().setUp()
        self.hook()
        self.config = self.helper.root.parent
        self.config.chmod(0o700)
        self.account_file = self.config / 'trusted-account.json'
        wake.write_json(self.account_file, {'schema_version': 1, 'peer': self.helper.peer})
        self.box = wake.Mailbox(self.config, self.helper, SID)
        self.native = Mock()
        self.native.metadata.return_value = {'id': SID, 'cwd': '/synthetic/task', 'status': 'idle'}
        self.route = {'recipient': EMBER, 'conversation_id': 'synthetic-conversation'}
        self.rows = [{'id': 'synthetic-wake-message', 'seq': 1, 'source': EMBER,
                      'recipient': self.box.participant, 'conversation_id': self.route['conversation_id'],
                      'text': 'Synthetic task content must not enter the native notification.',
                      'status': 'queued', 'created': 10, 'approved': 10}]
        self.busy = self.acked = False
        self.helper.call = Mock(side_effect=self.remote)

    def remote(self, path, name, args, **kwargs):
        self.assertEqual(kwargs['credential'], self.box.path / 'token')
        self.assertEqual(kwargs['expected_digest'], self.box.digest)
        if name == 'list_contacts':
            return {'contacts': [self.route]}
        if name == 'receive_messages':
            return {'messages': [row for row in self.rows if row['seq'] > args['after']][:50]}
        if name == 'claim_message':
            return {'claimed': not self.busy, 'claim_id': args['claim_id'],
                    'message': self.rows[0], 'expires': time.time() + 120}
        if name == 'message_status':
            return {'message': dict(self.rows[0], status='acknowledged' if self.acked else 'queued')}
        raise AssertionError(name)

    def delivery(self):
        return wake.Delivery(self.box, self.native)


class CodexWakeTests(AccountWakeFixture, unittest.TestCase):
    def test_active_turn_leaves_mail_visible_and_does_not_wake_after_manual_ack(self):
        delivery = self.delivery()
        wake.write_json(delivery.scan_path, 12)
        self.rows[0]['seq'] = 14
        self.native.metadata.return_value['status'] = 'active'
        with patch('babel.account_introduction.ensure_introduction') as introduce:
            for _ in range(2):
                self.assertEqual(self.delivery().step(), 0)
            introduce.assert_called_with(self.box, [self.route])
        self.assertEqual([c.args[1] for c in self.helper.call.call_args_list], ['list_contacts'] * 2)
        self.assertEqual(wake.read_json(delivery.scan_path), 12)
        self.assertFalse(delivery.path.exists())
        self.rows.clear()  # The running agent claimed and acknowledged it.
        self.native.metadata.return_value['status'] = 'idle'
        self.assertEqual(self.delivery().step(), 0)
        self.native.queue.assert_not_called()

    def test_active_to_idle_queues_one_then_rechecks_the_inbox(self):
        self.rows.append(dict(self.rows[0], id='another-message', seq=2))
        self.native.metadata.return_value['status'] = 'active'
        self.assertEqual(self.delivery().step(), 0)
        self.native.metadata.return_value['status'] = 'idle'
        self.assertEqual(self.delivery().step(), 1)
        self.assertEqual(wake.read_json(self.delivery().scan_path), 1)
        self.assertEqual(self.native.queue.call_count, 1)
        self.rows.pop(0)
        self.assertEqual(self.delivery().step(), 1)
        self.assertEqual(self.delivery().step(), 0)
        self.assertEqual(self.native.queue.call_count, 2)

    def test_busy_after_inbox_read_preserves_next_unclaimed_row(self):
        idle = self.native.metadata.return_value
        self.native.metadata.side_effect = [idle, dict(idle, status='active')]
        self.rows.insert(0, dict(self.rows[0], source='not.a.coordinator', id='skip-this-row'))
        self.rows[1]['seq'] = 2
        self.assertEqual(self.delivery().step(), 0)
        self.assertEqual(wake.read_json(self.delivery().scan_path), 1)
        self.assertFalse(self.delivery().path.exists())
        self.assertNotIn('claim_message', [c.args[1] for c in self.helper.call.call_args_list])
        self.native.queue.assert_not_called()
        self.native.metadata.side_effect = None
        self.rows.pop(0)
        self.assertEqual(self.delivery().step(), 1)

    def test_busy_between_claim_and_queue_is_retryable_with_the_same_claim(self):
        self.native.queue.side_effect = native.NativeRejected('now active')
        self.assertEqual(self.delivery().step(), 0)
        self.assertFalse(self.delivery().state['submissions'])
        self.assertFalse(self.delivery().scan_path.exists())
        self.native.queue.side_effect = None
        self.assertEqual(self.delivery().step(), 1)
        claims = [c.args[2] for c in self.helper.call.call_args_list if c.args[1] == 'claim_message']
        self.assertEqual(len(claims), 2)
        self.assertEqual(*claims)

    def test_only_exact_acknowledged_queue_input_stops_at_consumption(self):
        self.assertEqual(self.delivery().step(), 1)
        prompt = self.native.queue.call_args.args[2]
        delivery = self.delivery()
        original = delivery.path.read_bytes()
        self.helper.call.reset_mock()
        self.acked = True
        before = self.records()
        self.assertEqual(self.hook('UserPromptSubmit', turn_id=TURN, prompt=prompt),
                         {'status': 'already_acknowledged'})
        self.assertEqual(self.records(), before)
        self.assertEqual(delivery.path.read_bytes(), original)
        self.helper.call.assert_called_once_with(
            self.box.path, 'message_status', {'message_id': self.rows[0]['id']},
            credential=self.box.path / 'token', expected_digest=self.box.digest, timeout=1)
        # A new notice can reach the hook before the native client returns.
        item = delivery.state['submissions'][self.rows[0]['id']]
        item['state'] = 'submitting'
        delivery.persist()
        self.assertTrue(wake.acknowledged_notice(self.helper, SID, prompt))
        item['state'] = 'reserving'
        delivery.persist()
        self.assertFalse(wake.acknowledged_notice(self.helper, SID, prompt))

    def test_pre_upgrade_notice_needs_the_same_exact_proof(self):
        self.assertEqual(self.delivery().step(), 1)
        mid = self.rows[0]['id']
        old = wake.notice(self.box, mid, wake.wake_claim(self.box, mid), legacy=True)
        self.assertLess(len(self.native.queue.call_args.args[2]), len(old))
        self.assertFalse(wake.acknowledged_notice(self.helper, SID, old))
        self.acked = True
        self.assertTrue(wake.acknowledged_notice(self.helper, SID, old))
        self.assertFalse(wake.acknowledged_notice(self.helper, SID, old + " extra"))
        self.assertFalse(wake.acknowledged_notice(self.helper, SID2, old))

    def test_unread_expired_offline_or_changed_messages_do_not_stop_a_turn(self):
        self.assertEqual(self.delivery().step(), 1)
        prompt = self.native.queue.call_args.args[2]
        with patch.object(wake.time, 'time', return_value=time.time() + 600):
            self.assertFalse(wake.acknowledged_notice(self.helper, SID, prompt))
        for outcome in (TimeoutError(), {}, {'message': None},
                        {'message': dict(self.rows[0], status='acknowledged', text='different')}):
            with patch.object(self.helper, 'call', side_effect=[outcome]):
                self.assertFalse(wake.acknowledged_notice(self.helper, SID, prompt))

    def test_no_status_lookup_for_user_text_cross_session_or_missing_intent(self):
        self.assertEqual(self.delivery().step(), 1)
        prompt = self.native.queue.call_args.args[2]
        self.helper.call.reset_mock()
        self.acked = True
        for text in (prompt + ' Can you explain?', 'Babel mailbox notification for a test',
                     prompt.replace('wake_', 'wake_x'), prompt.replace(self.rows[0]['id'], 'another-message')):
            self.assertFalse(wake.acknowledged_notice(self.helper, SID, text))
        self.assertFalse(wake.acknowledged_notice(self.helper, SID2, prompt))
        self.assertEqual(self.hook('UserPromptSubmit', turn_id=TURN, prompt=prompt, agent_id='child'),
                         {'status': 'ignored'})
        with patch('babel.account_wake.acknowledged_notice') as check:
            self.hook('UserPromptSubmit', turn_id=TURN, prompt='Explain the notification.')
            check.assert_not_called()
        delivery = self.delivery()
        delivery.state['submissions'].clear()
        delivery.persist()
        self.assertFalse(wake.acknowledged_notice(self.helper, SID, prompt))
        self.helper.call.assert_not_called()


class AccountWakeTests(AccountWakeFixture, unittest.TestCase):
    def test_rejected_polls_back_off_until_timeout_or_credential_rotation(self):
        receiver = object.__new__(wake.Receiver)
        receiver.root, receiver.helper, receiver.client = self.config, self.helper, self.box.client
        receiver.native = self.native
        receiver.native_factory = Mock(return_value=self.native)
        receiver.rejected_inboxes = {}
        self.helper.call.side_effect = wake.HTTPError('https://example.test', 401, '', {}, None)
        with patch.object(wake.time, 'monotonic', return_value=1000):
            with self.assertRaises(wake.InboxAuthorizationRejected):
                receiver.deliver(SID)
            with self.assertRaises(wake.InboxAuthorizationRejected):
                receiver.deliver(SID)
            self.assertEqual(self.helper.call.call_count, 1)
        self.helper.call.side_effect = wake.HTTPError('https://example.test', 403, '', {}, None)
        with patch.object(wake.time, 'monotonic', return_value=1000 + wake.AUTH_RETRY_SECONDS):
            with self.assertRaises(wake.InboxAuthorizationRejected):
                receiver.deliver(SID)
            self.assertEqual(self.helper.call.call_count, 2)
            # Commit a different synthetic credential for this same mailbox.
            token = self.box.path / 'token'
            token.write_text('rotated-synthetic-test-credential-1234567890')
            manifest = self.box.path / 'trusted-enrollment.json'
            data = wake.read_json(manifest)
            data['sha256'] = hashlib.sha256(token.read_bytes()).hexdigest()
            wake.write_json(manifest, data)
            self.rows = []
            self.box = wake.Mailbox(self.config, self.helper, SID, client=receiver.client)
            self.helper.call.side_effect = self.remote
            self.assertEqual(receiver.deliver(SID), 0)
            self.assertNotIn(SID, receiver.rejected_inboxes)
        self.native.queue.assert_not_called()

    def test_invalid_scan_hint_can_be_rebuilt_from_the_delivery_ledger(self):
        self.assertEqual(self.delivery().step(), 1)
        path = self.delivery().scan_path
        wake.write_json(path, -1)
        path.write_text('{')
        self.assertEqual(self.delivery().step(), 0)
        self.assertEqual(wake.read_json(path), 0)
        self.assertEqual(self.native.queue.call_count, 1)

    def test_full_accepted_ledger_can_be_reopened_without_replaying(self):
        delivery = self.delivery()
        for i in range(8192):
            mid = f'accepted-message-{i:05d}'
            binding = f'{self.box.participant}:{self.box.sid}:{mid}'.encode()
            delivery.state['submissions'][mid] = {
                'state': 'accepted', 'claim_id': 'wake_' + hashlib.sha256(binding).hexdigest(),
                'fingerprint': 'f' * 64,
            }
        delivery.persist()
        self.assertGreater(delivery.path.stat().st_size, 1024 * 1024)
        self.rows[0]['id'] = 'accepted-message-00000'
        self.assertEqual(self.delivery().step(), 0)
        self.native.queue.assert_not_called()

    def test_backlog_continues_across_polls_and_revisits_earlier_rows(self):
        target = dict(self.rows[0], seq=1001)
        older = [dict(target, seq=n, id=f'older-message-{n}', source='other.participant')
                 for n in range(1, 1001)]
        self.rows = older + [target]
        remote = self.remote
        def lookup(path, name, args, **kwargs):
            if name in ('claim_message', 'message_status'):
                # The fixture's default claim implementation uses self.rows[0].
                with patch.object(self, 'rows', [target]):
                    return remote(path, name, args, **kwargs)
            return remote(path, name, args, **kwargs)
        self.helper.call.side_effect = lookup
        self.assertEqual(self.delivery().step(), 0)
        self.assertEqual(self.delivery().step(), 1)
        self.assertEqual(self.native.queue.call_count, 1)
        # Earlier queued rows can become eligible between passes.
        target = dict(older[0], source=EMBER)
        self.rows = [target]
        self.assertEqual(self.delivery().step(), 1)
        self.assertEqual(self.delivery().step(), 0)
        self.assertEqual(self.native.queue.call_count, 2)

    def test_unenrolled_loaded_thread_never_creates_identity_or_registration(self):
        before = set(self.helper.root.iterdir())
        with self.assertRaises(wake.Deferred):
            wake.Mailbox(self.config, self.helper, SID2)
        self.assertEqual(set(self.helper.root.iterdir()), before)
        self.assertFalse(list(self.config.rglob('*registration*')))
        self.helper.call.assert_not_called()

    def test_prompt_only_session_waits_for_setup_without_polling_or_issuing_credentials(self):
        with self.assertRaisesRegex(BridgeError, 'bootstrap first'):
            self.hook('UserPromptSubmit', sid=SID2, turn_id=TURN, prompt='Check the fixture.')
        path = self.helper.path({'client':'codex','native_id':SID2})
        before = set(path.iterdir())
        with self.assertRaisesRegex(wake.Deferred, 'bootstrap pending'):
            wake.Mailbox(self.config, self.helper, SID2)
        self.assertEqual(set(path.iterdir()), before)
        self.assertFalse((path/'token').exists())
        self.helper.call.assert_not_called()

    def test_duplicate_and_restart_only_queue_once_with_reserved_claim_and_no_peer_text(self):
        delivery = self.delivery()
        self.assertEqual(delivery.step(), 1)
        self.assertEqual(delivery.step(), 0)
        self.assertEqual(self.delivery().step(), 0)
        self.assertEqual(self.native.queue.call_count, 1)
        args = self.native.queue.call_args.args
        self.assertEqual(args[0], SID)
        self.assertIn('Reserved claim ID: wake_', args[2])
        self.assertIn('--native-session ' + SID, args[2])
        self.assertNotIn(self.rows[0]['text'], args[2])
        self.assertNotIn('acknowledge_message', [call.args[1] for call in self.helper.call.call_args_list])

    def test_empty_inbox_and_claim_ack_races_do_not_queue(self):
        rows, self.rows = self.rows, []
        self.assertEqual(self.delivery().step(), 0)
        self.rows = rows
        self.busy = True
        self.assertEqual(self.delivery().step(), 0)
        self.busy, self.acked = False, True
        self.assertEqual(self.delivery().step(), 0)
        self.native.queue.assert_not_called()

    def test_uncertain_queue_retains_intent_and_quarantines_restart(self):
        self.native.queue.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.delivery().step()
        with self.assertRaises(wake.Quarantined):
            self.delivery()
        state = wake.read_json(self.box.path / 'account-wake-state.json')
        self.assertEqual(state['submissions'][self.rows[0]['id']]['state'], 'submitting')
        self.assertEqual(self.native.queue.call_count, 1)

    def test_uncertain_claim_is_not_retried(self):
        remote = self.remote
        def fail(path, name, args, **kwargs):
            if name == 'claim_message':
                raise TimeoutError
            return remote(path, name, args, **kwargs)
        self.helper.call.side_effect = fail
        with self.assertRaises(TimeoutError):
            self.delivery().step()
        with self.assertRaises(wake.Quarantined):
            self.delivery()
        self.native.queue.assert_not_called()

    def test_lost_post_submit_commit_is_quarantined(self):
        write, calls = wake.write_json, []
        def fail(path, value):
            calls.append(1)
            if len(calls) == 3:
                raise OSError('Synthetic fsync failure after queue acceptance')
            write(path, value)
        with patch.object(wake, 'write_json', side_effect=fail):
            with self.assertRaises(OSError):
                self.delivery().step()
        self.assertEqual(self.native.queue.call_count, 1)
        with self.assertRaises(wake.Quarantined):
            self.delivery()

    def test_failed_intent_write_never_claims_or_queues(self):
        with patch.object(wake, 'write_json', side_effect=OSError):
            with self.assertRaises(OSError):
                self.delivery().step()
        self.assertNotIn('claim_message', [call.args[1] for call in self.helper.call.call_args_list])
        self.native.queue.assert_not_called()

    def test_pending_rotation_waits_without_committing_candidate_or_network(self):
        pending = self.box.path / 'resume-token'
        pending.write_text('synthetic-pending-candidate')
        pending.chmod(0o600)
        before = (self.box.path / 'token').read_bytes()
        with self.assertRaises(wake.Deferred):
            wake.Mailbox(self.config, self.helper, SID)
        self.assertEqual((self.box.path / 'token').read_bytes(), before)
        self.assertTrue(pending.exists())
        self.helper.call.assert_not_called()

    def test_cross_session_manifest_and_recipient_are_rejected(self):
        request = self.box.path / 'trusted-enrollment.json'
        data = wake.read_json(request)
        data['native_id'] = SID2
        wake.write_json(request, data)
        with self.assertRaises(ValueError):
            wake.Mailbox(self.config, self.helper, SID)
        self.rows[0]['recipient'] = 'different-mailbox'
        with self.assertRaises(ValueError):
            self.delivery().step()
        self.native.queue.assert_not_called()

    def test_old_watcher_lock_and_uncertain_state_are_preserved(self):
        path = self.box.path / 'wake.lock'
        with wake.locked(path):
            with self.assertRaises(wake.Deferred):
                with wake.locked(path, create=False):
                    self.fail('Competing watcher acquired lock')
        path = self.box.path / 'wake-state.json'
        wake.write_json(path, {'thread': SID, 'submissions': {'old-message': {'state': 'submitting'}}})
        with self.assertRaises(wake.Quarantined):
            self.delivery()
        self.assertTrue(path.exists())
        path.unlink()
        pending = self.box.path / 'wake-state.pending.json'
        wake.write_json(pending, {})
        with self.assertRaises(wake.Quarantined):
            self.delivery()
        self.assertTrue(pending.exists())

    def test_committed_previous_watcher_submission_is_not_replayed(self):
        wake.write_json(self.box.path / 'relay-session-wake-state.json',
                        {'thread': SID, 'participant': self.box.participant,
                         'submissions': {self.rows[0]['id']: {'state': 'accepted'}}})
        self.assertEqual(self.delivery().step(), 0)
        self.native.queue.assert_not_called()

    def test_closed_thread_never_claims(self):
        self.native.metadata.side_effect = native.NativeUnavailable
        with self.assertRaises(native.NativeUnavailable):
            self.delivery().step()
        self.helper.call.assert_not_called()

    def test_nonfinite_claim_expiry_is_quarantined(self):
        remote = self.remote
        def nan(*args, **kwargs):
            result = remote(*args, **kwargs)
            if args[1] == 'claim_message':
                result['expires'] = float('nan')
            return result
        self.helper.call.side_effect = nan
        with self.assertRaises(wake.Quarantined):
            self.delivery().step()
        self.native.queue.assert_not_called()

    def test_legacy_mapping_requires_existing_exact_binding_and_does_not_create_one(self):
        legacy = self.config / 'instances/codex-reviewed'
        legacy.mkdir(mode=0o700, parents=True)
        token = 'synthetic-reviewed-credential'
        wake.write_json(legacy / 'enrollment.json', {'client': 'codex', 'participant': 'synthetic.legacy',
                                                    'sha256': hashlib.sha256(token.encode()).hexdigest()})
        (legacy / 'token').write_text(token)
        (legacy / 'token').chmod(0o600)
        wake.write_json(self.config / 'native-bindings.json',
                        {'schema_version': 1, 'bindings': {'codex:' + SID: 'reviewed'}})
        binding = legacy / 'account-native-binding.json'
        with self.assertRaises(FileNotFoundError):
            wake.Mailbox(self.config, self.helper, SID)
        self.assertFalse(binding.exists())
        wake.write_json(binding, {'peer': self.helper.peer, 'client': 'codex',
                                 'native_id': SID, 'participant': 'synthetic.legacy'})
        box = wake.Mailbox(self.config, self.helper, SID)
        self.assertEqual(box.path, legacy)
        self.assertEqual(box.participant, 'synthetic.legacy')


class ReceiverSchedulingTests(unittest.TestCase):
    def test_new_loaded_sessions_discovered_automatically_and_failures_isolated(self):
        receiver = object.__new__(wake.Receiver)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        receiver.root = Path(temporary.name)
        receiver.native = Mock()
        receiver.native.loaded.return_value = [SID]
        receiver.pool = Mock()
        receiver.workers = 2
        receiver.rejected_inboxes = {}
        receiver.futures, receiver.due, receiver.statuses = {}, {}, {}
        pending = Future()
        receiver.pool.submit.side_effect = [pending, Future()]
        receiver.tick()
        self.assertEqual(receiver.pool.submit.call_args.args[1], SID)
        # One stalled session leaves a worker for a new session without a registry.
        receiver.native.loaded.return_value = [SID, SID2]
        receiver.tick()
        self.assertEqual(receiver.pool.submit.call_args.args[1], SID2)
        pending.set_exception(wake.Quarantined())
        with contextlib.redirect_stdout(io.StringIO()):
            receiver.tick()
        self.assertEqual(receiver.statuses[SID], 'quarantined')
        self.assertIn(SID2, receiver.futures)


class AutomaticStartTests(DispatcherTests, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.config = self.helper.root.parent
        self.config.chmod(0o700)
        self.account_file = self.config / 'trusted-account.json'
        wake.write_json(self.account_file, {'schema_version': 1, 'peer': self.helper.peer})

    def test_noncanonical_synthetic_account_never_launches_process(self):
        with patch.object(wake.subprocess, 'Popen') as spawn:
            self.assertFalse(wake.ensure_receiver(self.account_file))
        spawn.assert_not_called()

    def test_hook_only_starts_receiver_for_actual_root_start_or_real_work(self):
        from babel import lifecycle_dispatcher
        argv = ['account_lifecycle_hook.py', '--client', 'codex', '--account-file', str(self.account_file)]
        with patch.object(wake, 'ensure_receiver') as ensure, \
                patch.object(lifecycle_dispatcher.sys, 'argv', argv), \
                patch.dict(os.environ, {}, clear=True), \
                contextlib.redirect_stdout(io.StringIO()):
            lifecycle_dispatcher.main(raw=json.dumps({'hook_event_name': 'SessionStart',
                                                       'session_id': SID, 'source': 'startup'}).encode())
            ensure.assert_called_once_with(self.account_file)
            ensure.reset_mock()
            for data in (
                {'hook_event_name': 'SessionStart', 'session_id': SID, 'source': 'compact'},
                {'hook_event_name': 'SessionStart', 'session_id': SID, 'source': 'startup', 'agent_id': 'child'},
                {'hook_event_name': 'UserPromptSubmit', 'session_id': SID, 'turn_id': TURN,
                 'prompt': 'Babel mailbox notification for synthetic fixture. Message ID: synthetic-message.'},
            ):
                lifecycle_dispatcher.main(raw=json.dumps(data).encode())
            ensure.assert_not_called()

    def test_start_uses_single_inherited_lock_without_registration_or_systemd(self):
        socket_dir = self.root / '.codex/app-server-control'
        socket_dir.mkdir(mode=0o700, parents=True)
        path = socket_dir / 'app-server-control.sock'
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(path))
            path.chmod(0o600)
            with patch.object(wake.Path, 'home', return_value=self.root), \
                    patch.dict(os.environ, {'CODEX_HOME': str(self.root / '.codex')}), \
                    patch.object(wake.subprocess, 'Popen') as spawn:
                self.assertTrue(wake.ensure_receiver(self.account_file))
                self.assertIn('pass_fds', spawn.call_args.kwargs)
                self.assertNotIn('systemctl', spawn.call_args.args[0])
                info = path.stat()
                wake.write_json(self.config / 'account-wake-runtime.json', {'socket': [info.st_dev, info.st_ino]})
                with wake.locked(self.config / 'account-wake-runtime.lock'):
                    self.assertTrue(wake.ensure_receiver(self.account_file))
                self.assertEqual(spawn.call_count, 1)
        self.assertFalse(list(self.config.rglob('*registration*')))


class NativeFrameTests(unittest.TestCase):
    def ws(self, payload):
        ws = object.__new__(native.UnixWebSocket)
        ws.socket = Mock()
        ws.buffer = bytearray(payload)
        ws.deadline = time.monotonic() + 5
        return ws

    def frame(self, raw, opcode=1, final=True):
        return bytes([(128 if final else 0) | opcode, len(raw)]) + raw

    def test_fragmented_json_and_ping(self):
        ws = self.ws(self.frame(b'{"ok":', final=False) + self.frame(b'ping', opcode=9)
                     + self.frame(b'true}', opcode=0))
        self.assertEqual(ws.receive(), {'ok': True})
        ws.socket.sendall.assert_called_once()

    def test_oversized_or_masked_server_frame_is_rejected(self):
        for payload in (b'\x81\xff' + struct.pack('!Q', 8),
                        b'\x81\x7f' + struct.pack('!Q', native.LIMIT + 1)):
            with self.assertRaises(native.NativeUnavailable):
                self.ws(payload).receive()

    def test_trickled_frames_share_one_absolute_deadline(self):
        ws = self.ws(b'')
        clock = [0]
        chunks = iter(self.frame(b'{"ok":true}'))
        def trickle(count):
            clock[0] += 2
            return bytes([next(chunks)])
        ws.socket.recv.side_effect = trickle
        ws.deadline = 5
        with patch.object(native.time, 'monotonic', side_effect=lambda: clock[0]):
            with self.assertRaises(native.NativeUnavailable):
                ws.receive()
        self.assertLessEqual(ws.socket.recv.call_count, 3)

    def test_active_or_moved_thread_rejects_before_the_queue_command(self):
        instance = native.Native('/synthetic/socket')
        for row in ({'cwd': '/task', 'status': 'active'}, {'cwd': '/moved', 'status': 'idle'}):
            with patch.object(instance, 'metadata', return_value=row), patch.object(native.subprocess, 'run') as run:
                with self.assertRaises(native.NativeRejected):
                    instance.queue(SID, '/task', 'Synthetic notice', time.time() + 120)
                run.assert_not_called()

    def test_expired_claim_never_calls_native_queue(self):
        instance = native.Native('/synthetic/socket', {'binary': '/synthetic/codex', 'target': '/synthetic/socket'})
        with patch.object(instance, 'metadata', return_value={'cwd': '/task', 'status': 'idle'}), \
                patch.object(native.subprocess, 'run') as run:
            with self.assertRaises(native.NativeUnavailable):
                instance.queue(SID, '/task', 'Synthetic notice', time.time() + 1)
        run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
