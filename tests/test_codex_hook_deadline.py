"""Codex's command deadline is three seconds. Use only a disposable mailbox."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

from tests.account_client_fixture import DispatcherTests, SID, TURN


class CodexHookDeadlineTests(DispatcherTests, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.account = self.helper.root.parent / 'test-account.json'
        self.account.write_text(json.dumps({'schema_version': 1, 'peer': self.helper.peer}))
        self.account.chmod(0o600)
        self.hook()
        self.path = self.helper.path({'client': 'codex', 'native_id': SID})

    def cli(self, data, *, setup=''):
        # Use the installed command's actual entrypoint with a synthetic UID
        # and a noncanonical account. No receiver, SSH or real mailbox.
        script = """
import pwd,sys,types
pwd.getpwuid=lambda uid:types.SimpleNamespace(pw_name='mikkel',pw_dir='/nonexistent')
import account_lifecycle_hook
""" + setup + """
account_lifecycle_hook.main()
"""
        result = subprocess.run([sys.executable, '-c', script, '--client', 'codex',
                                 '--account-file', str(self.account)],
            cwd=Path(__file__).resolve().parents[1],
            env={'HOME': str(self.root), 'PATH': os.defpath, 'CODEX_THREAD_ID': SID},
            input=json.dumps(dict(data, session_id=SID)), text=True, capture_output=True, timeout=3)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('PRIVATE', result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_busy_lifecycle_lock_does_not_block_prompt_or_lose_activity(self):
        with open(self.path / 'lifecycle.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            response = self.cli(dict(hook_event_name='UserPromptSubmit', turn_id=TURN,
                                     prompt='Implement the PRIVATE feature'))
            self.assertIsNot(response.get('continue'), False)
            self.assertEqual(len(self.records()), 1)
        self.wait_for_records(2)
        self.assertNotIn('PRIVATE', json.dumps(self.records()))

    def test_busy_tool_hook_records_the_original_edit_once(self):
        self.hook('UserPromptSubmit', turn_id=TURN, prompt='Implement the requested change.')
        event = dict(hook_event_name='PostToolUse', turn_id=TURN, tool_name='apply_patch',
                     tool_use_id='call_fixture_0001', tool_input={'patch': 'PRIVATE'})
        with open(self.path / 'lifecycle.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.cli(event), {})
            self.assertEqual(len(self.records()), 2)
        self.wait_for_records(3)
        self.assertEqual(self.cli(event), {})
        self.assertEqual(len(self.records()), 3)
        self.assertNotIn('PRIVATE', json.dumps(self.records()))

    def test_busy_credential_lock_does_not_block_stop_or_duplicate_completion(self):
        self.hook('UserPromptSubmit', turn_id=TURN, prompt='Implement the requested change.')
        event = dict(hook_event_name='Stop', turn_id=TURN)
        with open(self.path / 'lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.cli(event), {})
            self.assertEqual(len(self.records()), 2)
        self.wait_for_records(3)
        self.assertEqual(self.cli(event), {})
        self.assertEqual(len(self.records()), 3)

    def wait_for_records(self, count):
        deadline = time.monotonic() + 5
        while len(list((self.path / 'lifecycle-events').glob('*.json'))) < count:
            self.assertLess(time.monotonic(), deadline, 'Deferred native event was lost')
            time.sleep(.02)
        # Wait for the original writer to finish publishing.
        with open(self.path / 'lifecycle.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(len(self.records()), count)

    def test_normal_start_and_real_prompt_keep_native_advisories(self):
        start = self.cli(dict(hook_event_name='SessionStart', source='startup'))
        self.assertIn(SID, start['hookSpecificOutput']['additionalContext'])
        prompt = self.cli(dict(hook_event_name='UserPromptSubmit', turn_id=TURN,
                               prompt='Implement the PRIVATE feature'))
        self.assertIn('stage_report', prompt['hookSpecificOutput']['additionalContext'])

    def test_repeated_resume_uses_original_native_parent_identity(self):
        # The two commands have the same stable parent but different worker PIDs.
        event = dict(hook_event_name='SessionStart', source='resume')
        self.cli(event)
        self.cli(event)
        self.wait_for_records(2)
        self.assertCountEqual([r['kind'] for r in self.records()], ['bootstrap', 'resume'])

    def test_acknowledged_notice_still_stops_prompt_before_deadline(self):
        setup = """
import babel.account_wake
babel.account_wake.acknowledged_notice = lambda *args: True
"""
        result = self.cli(dict(hook_event_name='UserPromptSubmit', turn_id=TURN,
                               prompt='Babel mailbox notification for PRIVATE'), setup=setup)
        self.assertEqual(result, {'continue': False, 'suppressOutput': True})
        self.assertEqual(len(self.records()), 1)

    def test_late_receipt_check_never_suppresses_an_unverified_notice(self):
        setup = """
import time, babel.account_wake
def slow_check(*args):
    time.sleep(4)
    return True
babel.account_wake.acknowledged_notice = slow_check
"""
        result = self.cli(dict(hook_event_name='UserPromptSubmit', turn_id=TURN,
                               prompt='Babel mailbox notification for PRIVATE'), setup=setup)
        self.assertIsNot(result.get('continue'), False)
        self.assertEqual(len(self.records()), 1)
