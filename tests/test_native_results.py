"""One real helper invocation per call, using only a synthetic mailbox and transport."""
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import account_session_helper as client
from babel.compact import encode
from babel.core import Store
from babel.mcp import dispatch
from babel.tool_response import decode, INVALID, ToolFailure
from tests.account_client_fixture import SID

MID = "synthetic-native-message"
CLAIM = {"message_id": MID, "claim_id": "synthetic-native-claim"}
BODY = "Résumé and 指示 🪶" * 90


def envelope(data, error=False):
    return {"jsonrpc": "2.0", "id": 1, "result": {"isError": error, "content": [
        {"type": "text", "text": data if error else encode(data)}]}}


class NativeResults(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.config = self.root / "trusted-account.json"
        client.save(self.config, encode({"schema_version": 1, "peer": "mikkel@pop-os"}))
        for change in (patch.dict(os.environ, CODEX_THREAD_ID=SID, CLAUDE_CODE_REMOTE="false"),
                       patch("pwd.getpwuid", return_value=SimpleNamespace(pw_name="mikkel")),
                       patch.object(Path, "cwd", return_value=self.root)):
            change.start()
            self.addCleanup(change.stop)
        self.helper = client.Helper(self.root / "automatic-instances", "mikkel@pop-os",
                                    token_factory=lambda: "synthetic-fixture-only-" * 3)
        self.path, _, _ = self.helper.prepare(client.context("codex"))
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.calls = []

    def server(self, request, **options):
        data = json.loads(request.data)
        params = data["params"]
        self.assertNotIn("compact", params["arguments"])
        self.assertNotIn("query", params["arguments"])
        self.calls.append(params)
        # A gateway with the ordinary full v1 result contract.
        role = "ada" if params["name"] == "stage_message" else "grokbot"
        return io.BytesIO(encode(dispatch(self.store, role, data)).encode())

    def tool(self, name, args, *, response=None, error=False, calls=1):
        argv = ["helper", "tool", "--client", "codex", "--native-session", SID,
                "--account-file", str(self.config), "--tool", name]
        stdout, stderr = io.StringIO(), io.StringIO()
        source = io.TextIOWrapper(io.BytesIO(encode(args).encode()))
        before = os.umask(0o077)
        try:
            with source, patch.object(sys, "argv", argv), patch.object(sys, "stdin", source), \
                    patch.object(sys, "stdout", stdout), patch.object(sys, "stderr", stderr), \
                    patch.object(client, "http_opener") as opener:
                opener.return_value.open.side_effect = self.server if response is None else response
                if error:
                    with self.assertRaises(SystemExit) as exc:
                        client.main()
                    self.assertEqual(exc.exception.code, 2)
                else:
                    client.main()
        finally:
            os.umask(before)
        self.assertEqual(opener.return_value.open.call_count, calls)
        self.assertNotIn("synthetic-fixture-only", stdout.getvalue() + stderr.getvalue())
        if error:
            self.assertEqual(stdout.getvalue(), "")
            self.assertLess(len(stderr.getvalue()), 180)
            self.assertNotIn("SECRET", stderr.getvalue())
            return stderr.getvalue()
        self.assertEqual(stderr.getvalue(), "")
        return json.loads(stdout.getvalue())

    def test_v1_handoff_reads_exact_body_once_and_keeps_full_opt_out(self):
        contact = self.tool("list_contacts", {"query": "ada"})
        self.assertEqual(contact["contacts"], [{"recipient": "ada"}])
        self.assertIn("stage_report", contact["local_reporting_policy"])
        self.assertLess(len(contact["local_reporting_policy"].encode()), 256)
        self.assertEqual(self.tool("receive_messages", {}), {"messages": []})
        stage = {"message_id": MID, "recipient": "grokbot", "text": BODY}
        receipt = self.tool("stage_message", stage)
        self.assertEqual(receipt["message"]["status"], "draft")
        self.store.approve(MID)
        inbox = self.tool("receive_messages", {})
        self.assertEqual(inbox["messages"][0]["id"], MID)
        claim = self.tool("claim_message", CLAIM)
        self.assertEqual(claim["message"]["text"], BODY)
        ack = self.tool("acknowledge_message", CLAIM)
        self.assertEqual(ack["message"]["receipt"], "mcp-recipient")
        status = self.tool("message_status", {"message_id": MID})
        self.assertEqual(status["message"]["status"], "acknowledged")
        self.assertNotIn(BODY, encode([receipt, inbox, ack, status]))
        full = self.tool("message_status", {"message_id": MID, "compact": False})
        self.assertEqual(full["message"]["text"], BODY)
        self.assertEqual(self.tool("bridge_history", {})["messages"][0]["truncated"], True)
        self.assertEqual(len(self.store.history()), 1)
        self.assertEqual(sum(c["name"] == "stage_message" for c in self.calls), 1)

    def test_full_first_read_keeps_policy_and_directory_shape(self):
        full = self.tool("list_contacts", {"compact": False})
        self.assertEqual(full["local_reporting_policy"]["local_detail_tool"], "read_report")
        self.assertTrue(all("conversation_id" in c for c in full["contacts"]))
        self.assertNotIn("local_reporting_policy", self.tool("list_contacts", {}))

    def test_failures_never_replay_writes_or_copy_provider_diagnostics(self):
        self.assertIn("boolean", self.tool("stage_message", {"compact": 1}, error=True, calls=0))
        self.assertIn("same IDs", self.tool("stage_message", {}, response=[io.BytesIO(b"SECRET")], error=True))
        for reason, expected in (("Ambiguous recipient SECRET", "send_to"), ("Claim expired SECRET", "Renew"),
                                 ("http://provider.invalid/SECRET", "rejected")):
            value = io.BytesIO(encode(envelope(reason, True)).encode())
            self.assertIn(expected, self.tool("acknowledge_message", CLAIM, response=[value], error=True))
        for exc, expected in ((TimeoutError("SECRET"), "same IDs"),
                              (HTTPError("SECRET", 429, "SECRET", {}, None), "minute"),
                              (HTTPError("SECRET", 401, "SECRET", {}, None), "enrollment")):
            self.assertIn(expected, self.tool("stage_message", {}, response=exc, error=True))

    def test_malformed_claims_and_receipts_never_imply_success(self):
        valid = {"claimed": True, "claim_id": CLAIM["claim_id"], "lease_seconds": 120, "expires": 1800000120, "message": {
            "id": MID, "status": "queued", "text": BODY, "source": "ada", "recipient": "grokbot", "provenance": "mcp"}}
        self.assertEqual(decode("claim_message", CLAIM, envelope(valid)), valid)
        for reason in ("busy", "acknowledged"):
            refusal = {"claimed": False, "message_id": MID, "reason": reason}
            self.assertEqual(decode("claim_message", CLAIM, envelope(refusal)), refusal)
        for payload in ([], {"error": "SECRET"}, {"result": None}, {"result": {"content": []}},
                        dict(envelope(valid), id=2), envelope(dict(valid, claim_id="other-claim")),
                        dict(envelope(valid), id=True), envelope(dict(valid, expires=float("nan"))),
                        envelope(dict(valid, lease_seconds=False)),
                        envelope({"claimed": False, "message_id": MID, "reason": "SECRET"}),
                        envelope(dict(valid, message=dict(valid["message"], text=None))),
                        envelope(dict(valid, message=dict(valid["message"], id="wrong-message"))),
                        envelope(dict(valid, claimed=False, message_id=MID))):
            with self.assertRaisesRegex(ToolFailure, "Unconfirmed"):
                decode("claim_message", CLAIM, payload)
        ack = envelope({"message": {"id": MID, "status": "acknowledged"}})
        hint = self.tool("acknowledge_message", CLAIM, response=[io.BytesIO(encode(ack).encode())], error=True)
        self.assertEqual(hint.strip(), INVALID)

    def test_local_suppression_and_conflict_do_not_call_remote(self):
        args = dict(task_ref=SID, event_ref="routine-check", recipient="ada",
                    conversation_id="fixture-route", kind="progress", summary="Local only")
        receipt = self.tool("stage_report", args, calls=0)
        self.assertFalse(receipt["notification_sent"])
        record = self.tool("read_report", receipt["local_report"], calls=0)
        self.assertEqual(record["local_report"]["summary"], args["summary"])
        hint = self.tool("stage_report", dict(args, summary="New version"), calls=0, error=True)
        self.assertIn("revision", hint)
