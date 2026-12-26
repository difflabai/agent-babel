"""Real scoped operations, synthetic identities and in-memory histories only."""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.request import ProxyHandler, Request, build_opener

from babel import mcp2
from babel.auth import Policy, ScopedStore
from babel.claude_channel import BabelClient
from babel.compact import PAGE_BYTES, PAGE_SIZE, PREFERENCE, PREVIEW_BYTES, encode, present
from babel.core import BridgeError, Store, MAX_TEXT_BYTES
from babel.gateway import Gateway
from babel.mcp import dispatch
from babel.reporting import MAX_NOTICE_BYTES, report_tool, with_reporting_policy
from tests.test_participants import fixture, DOT, GUEST, CODEX, GROK, TOKENS

CID = "chat_shared_01"
MID = "selected-message-001"
LEASE = {"message_id": MID, "claim_id": "lease-000001"}


def rpc(name, args=None, meta=None):
    params = {"name": name, "arguments": args or {}}
    if meta is not None:
        params["_meta"] = meta
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}


class CompactTests(unittest.TestCase):
    def setUp(self):
        self.config = fixture()
        self.config["approval"] = "automatic"
        self.config["participants"][GUEST].update(display_name="Birch", aliases=["guestalias"], role="Test")
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.policy = Policy(self.config)
        self.store.policy_provider = lambda: self.policy

    def scope(self, role):
        return ScopedStore(self.store, role, self.policy.agents[role][1], self.policy)

    def invoke(self, role, name, error=False, meta=None, **args):
        result = dispatch(self.scope(role), role, rpc(name, args, meta))["result"]
        self.assertEqual(result["isError"], error, result)
        text = result["content"][0]["text"]
        return text if error else json.loads(text)

    def send(self, mid=MID, text="Selected synthetic body", **options):
        return self.invoke(DOT, "stage_message", recipient=GUEST, conversation_id=CID, text=text,
                           message_id=mid, **options)

    def test_text_once_and_exact_legacy_rows(self):
        text = "🪶" * (MAX_TEXT_BYTES // 4)
        sent = self.send(text=text, compact=True)
        self.assertFalse(sent["duplicate"])
        self.assertEqual(sent["message"], {"id": MID, "source": DOT, "recipient": GUEST,
                                          "conversation_id": CID, "status": "queued"})
        self.assertTrue(self.send(text=text, compact=True)["duplicate"])
        full = self.send(text=text)
        self.assertTrue(full["duplicate"])
        self.assertEqual(full["message"]["text"], text)
        self.assertIn("recipient_contact", full["message"])
        self.assertEqual(len(self.store.history()), 1)
        inbox = self.invoke(GUEST, "receive_messages", compact=True)
        self.assertEqual(inbox["messages"][0]["id"], MID)
        self.assertNotIn("text", inbox["messages"][0])
        self.assertIsNone(self.store.db.execute("SELECT 1 FROM message_claims").fetchone())
        claim = self.invoke(GUEST, "claim_message", compact=True, **LEASE)
        self.assertEqual(claim["claim_id"], LEASE["claim_id"])
        self.assertEqual(claim["lease_seconds"], 120)
        self.assertEqual(claim["message"]["source"], DOT)
        self.assertEqual(claim["message"]["text"], text)
        self.assertEqual(encode(claim).count(text), 1)
        self.assertNotIn("source_contact", claim["message"])
        self.assertEqual(self.invoke(GUEST, "receive_messages", compact=True), {"messages": []})
        busy = self.invoke(GUEST, "claim_message", message_id=MID, claim_id="different-01", compact=True)
        self.assertEqual(busy, {"claimed": False, "message_id": MID, "reason": "busy"})
        self.invoke(GUEST, "acknowledge_message", error=True, compact=True, message_id=MID)
        self.invoke(GUEST, "acknowledge_message", error=True, compact=True, message_id=MID, claim_id="other-abc")
        ack = self.invoke(GUEST, "acknowledge_message", compact=True, **LEASE)
        self.assertEqual(ack["message"]["status"], "acknowledged")
        self.assertEqual(ack["message"]["receipt"], "mcp-recipient")
        self.assertEqual(ack, self.invoke(GUEST, "acknowledge_message", compact=True, **LEASE))
        self.assertFalse(self.invoke(GUEST, "claim_message", compact=True, **LEASE)["claimed"])
        check = self.invoke(DOT, "message_status", compact=True, message_id=MID)
        self.assertEqual(check["message"]["acknowledged"], ack["message"]["acknowledged"])
        for result in (sent, ack, check, inbox):
            self.assertLess(len(encode(result)), 320)
            self.assertNotIn(text, encode(result))
        raw = self.invoke(GUEST, "message_status", message_id=MID)
        self.assertEqual(raw, self.invoke(GUEST, "message_status", compact=False, message_id=MID))
        self.assertEqual(raw["message"]["text"], text)
        self.assertIn("header", raw["message"])

    def test_bad_options_and_unicode_never_mutate(self):
        for value in (None, 1, 0, "true", [], {}):
            self.send(compact=value, error=True)
        self.send(text="\ud800", error=True)
        self.invoke(DOT, "stage_message", message="wrong", compact=True, error=True)
        self.assertEqual(self.store.history(), [])
        self.send()
        self.invoke(GUEST, "claim_message", compact="yes", error=True, **LEASE)
        self.assertIsNone(self.store.db.execute("SELECT 1 FROM message_claims").fetchone())
        self.invoke(GUEST, "claim_message", compact=True, **LEASE)
        self.invoke(GUEST, "acknowledge_message", compact=1, error=True, **LEASE)
        self.assertEqual(self.store.history()[0]["status"], "queued")
        for tool in ("receive_messages", "bridge_history", "list_contacts"):
            for value in (True, 0, -1, 101, "5", None):
                self.invoke(GUEST, tool, compact=True, limit=value, error=True)
            self.invoke(GUEST, tool, compact=True, unauthorized=True, error=True)
        for args in ({"offset": True}, {"offset": 2**63}, {"offset": -1}, {"query": 1},
                     {"query": " "}, {"query": "\n"}, {"query": "x" * 129}):
            self.invoke(GUEST, "list_contacts", compact=True, error=True, **args)
        for args in ({"before": 2**63}, {"root_id": None}, {"root_id": "invalid"}, {"conversation_id": []}):
            self.invoke(GUEST, "bridge_history", compact=True, error=True, **args)

    def test_thread_and_conversation_filters_before_limit_and_within_scope(self):
        self.send()
        reply = self.invoke(GUEST, "stage_message", compact=True, recipient=DOT, message_id="selected-reply-01",
                            text="Thread reply", reply_to=MID)["message"]
        self.assertEqual((reply["root_id"], reply["reply_to"], reply["conversation_id"]), (MID, MID, CID))
        self.send(mid="unrelated-message-01")
        self.invoke(GUEST, "stage_message", compact=True, recipient="owner_a.codex.run_02",
                    message_id="other-contact-01", text="Other recipient", conversation_id="chat_second_01")
        self.assertEqual(self.invoke(GUEST, "bridge_history", compact=True, root_id=MID, limit=1)["messages"][0]["id"],
                         reply["id"])
        history = self.invoke(GUEST, "bridge_history", compact=True, conversation_id=CID, root_id=MID)
        self.assertEqual([row["id"] for row in history["messages"]], [reply["id"], MID])
        self.assertEqual(self.invoke(GUEST, "bridge_history", root_id=MID, conversation_id="chat_second_01")["messages"], [])
        self.assertEqual(self.invoke(CODEX, "bridge_history", compact=True, root_id=MID)["messages"], [])
        self.assertEqual(self.invoke(DOT, "bridge_history", compact=True, conversation_id="chat_second_01")["messages"], [])
        self.invoke(CODEX, "message_status", compact=True, message_id=MID, error=True)
        self.invoke(CODEX, "claim_message", compact=True, error=True, **LEASE)
        self.config["conversations"][CID]["state"] = "closed"
        self.policy = Policy(self.config)
        self.assertEqual(self.invoke(GUEST, "bridge_history", compact=True, root_id=MID), {"messages": []})
        self.invoke(GUEST, "message_status", compact=True, message_id=MID, error=True)

    def test_walk_both_directions_without_skips_or_duplicate_rows(self):
        mids = [f"selected-message-{i:03}" for i in range(19)]
        text = "q" * (PREVIEW_BYTES - 1) + "🪶" * 2000
        for mid in mids:
            self.send(mid=mid, text=text, compact=True)
        for tool, key, expected in (("receive_messages", "after", mids), ("bridge_history", "before", mids[::-1])):
            args = {}
            ids = []
            for _ in range(5):
                page = self.invoke(GUEST, tool, compact=True, **args)
                self.assertLessEqual(len(page["messages"]), PAGE_SIZE)
                for item in page["messages"]:
                    ids.append(item["id"])
                    self.assertNotIn("text", item)
                    if tool == "bridge_history":
                        self.assertTrue(item["truncated"])
                        self.assertEqual(item["preview"], "q" * (PREVIEW_BYTES - 1))
                cursor = page.get("next_" + key)
                if cursor is None:
                    break
                self.assertEqual(cursor, page["messages"][-1]["seq"])
                args[key] = cursor
            self.assertEqual(ids, expected)
        self.assertEqual(len(self.invoke(GUEST, "bridge_history")["messages"]), len(mids))
        self.assertEqual(self.invoke(GUEST, "message_status", message_id=mids[3])["message"]["text"], text)

    def test_byte_budget_resumes_at_last_emitted_row(self):
        rows = [dict(seq=i, id="m" * 120 + str(i), source=DOT, recipient=GUEST, text="\x01" * 500)
                for i in range(100, 0, -1)]
        def call(args):
            return {"messages": [r for r in rows if r["seq"] < args.get("before", 101)][:args["limit"]]}
        seen = []
        args = {"limit": 100}
        for _ in range(30):
            result = present("bridge_history", args, call)
            self.assertLessEqual(len(encode(result).encode()), PAGE_BYTES)
            seen.extend(row["seq"] for row in result["messages"])
            if "next_before" not in result:
                break
            args["before"] = result["next_before"]
        self.assertEqual(seen, list(range(100, 0, -1)))

    def test_directory_search_preserves_authority_aliases_and_paging(self):
        for query in ("birch", "guestALIAS", "TEST", GUEST, CID):
            match = self.invoke(DOT, "list_contacts", compact=True, query=query)["contacts"][0]
            self.assertEqual(match["recipient"], GUEST)
            self.assertIn("send_to", match)
        self.assertEqual(self.invoke(DOT, "list_contacts", query=GROK)["contacts"], [])
        self.assertNotIn("aliases", match)
        self.assertEqual(self.invoke(DOT, "list_contacts", compact=False)["contacts"][0]["aliases"], ["guestalias"])
        one = self.invoke(GUEST, "list_contacts", compact=True, limit=1)
        two = self.invoke(GUEST, "list_contacts", compact=True, limit=1, offset=one["next_offset"])
        self.assertNotIn("next_offset", two)
        self.assertNotEqual(one["contacts"], two["contacts"])
        self.invoke(DOT, "stage_message", recipient=match["send_to"], compact=True, text="A", message_id=MID)
        self.config["conversations"][CID]["state"] = "closed"
        self.policy = Policy(self.config)
        self.invoke(DOT, "stage_message", recipient=match["send_to"], compact=True, text="A", message_id=MID, error=True)
        self.assertEqual(self.invoke(DOT, "list_contacts", query="birch", compact=True)["contacts"], [])

    def test_mcp_schema_does_not_drift_across_scopes(self):
        request = {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}
        public = dispatch(self.scope(DOT), DOT, request)["result"]["tools"]
        local = dispatch(self.store, "ada", request)["result"]["tools"]
        self.assertEqual(len(public), 7)
        for t in public:
            self.assertIn("compact", t["inputSchema"]["properties"])
            self.assertFalse(t["inputSchema"]["additionalProperties"])
        self.assertEqual(public[3]["inputSchema"]["required"], ["message_id", "claim_id"])
        self.assertEqual(local[3]["inputSchema"]["required"], ["message_id"])
        self.assertNotIn(GUEST, encode(public))
        self.assertNotIn("stage_report", encode(public))

    def gateway_call(self):
        gateway = Gateway(0, self.policy, "https://bridge.example.com", store=self.store)
        thread = threading.Thread(target=gateway.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(gateway.server_close)
        self.addCleanup(gateway.shutdown)
        opener = build_opener(ProxyHandler({}))

        def call(role, modern, tool, args, meta=None):
            meta = dict(meta or {})
            headers = {"Host": "bridge.example.com", "X-Forwarded-Proto": "https",
                       "Authorization": "Bearer " + TOKENS[role], "Content-Type": "application/json",
                       "Accept": "application/json, text/event-stream"}
            if modern:
                meta.update({mcp2.PREFIX + "protocolVersion": mcp2.VERSION, mcp2.PREFIX + "clientCapabilities": {}})
                headers.update({"MCP-Protocol-Version": mcp2.VERSION, "Mcp-Method": "tools/call", "Mcp-Name": tool})
            req = Request(f"http://127.0.0.1:{gateway.port}/mcp" + ("" if modern else "/v1"),
                          data=encode(rpc(tool, args, meta)).encode(), headers=headers)
            with opener.open(req, timeout=4) as response:
                result = json.load(response)["result"]
            self.assertFalse(result["isError"], result)
            return json.loads(result["content"][0]["text"])
        return call

    def test_legacy_and_modern_http_and_preference(self):
        call = self.gateway_call()
        self.send()
        for modern in (False, True):
            for meta, args, full in (({}, {}, True), ({PREFERENCE: True}, {}, False),
                                     ({PREFERENCE: True}, {"compact": False}, True), ({}, {"compact": True}, False)):
                row = call(GUEST, modern, "receive_messages", args, meta)["messages"][0]
                self.assertEqual("text" in row, full)
                self.assertEqual(row["id"], MID)

    def test_each_gateway_can_send_to_the_other_without_echoing_the_body(self):
        call = self.gateway_call()
        for modern in (True, False):
            def sender(tool, **args):
                return call(DOT, modern, tool, {"compact": True, **args})

            def reader(tool, **args):
                return call(GUEST, not modern, tool, args, {PREFERENCE: True})

            mid = MID + str(modern)
            body = "🪶" * (MAX_TEXT_BYTES // 4)
            contact, = sender("list_contacts", query="guestalias")["contacts"]
            send = dict(recipient=contact["send_to"], message_id=mid, text=body)
            staged = sender("stage_message", **send)
            self.assertEqual(staged["message"]["conversation_id"], CID)
            self.assertTrue(sender("stage_message", **send)["duplicate"])
            inbox, = reader("receive_messages")["messages"]
            self.assertEqual(inbox["id"], mid)
            lease = dict(message_id=mid, claim_id="gateway-claim-" + str(modern))
            claim = reader("claim_message", **lease)
            self.assertEqual(claim["message"]["text"], body)
            self.assertEqual(claim["message"]["source"], DOT)
            receipt = reader("acknowledge_message", **lease)
            status = sender("message_status", message_id=mid)
            self.assertEqual(status["message"]["acknowledged"], receipt["message"]["acknowledged"])
            history, = sender("bridge_history", root_id=mid)["messages"]
            self.assertTrue(history["truncated"])
            self.assertEqual(history["id"], mid)
            for part in (staged, inbox, receipt, status, history):
                self.assertNotIn("text", part.get("message", part))
            self.assertEqual(reader("message_status", message_id=mid, compact=False)["message"]["text"], body)

    def test_claude_client_preserves_metadata_and_never_retries(self):
        client = BabelClient(Mock(headers=lambda: {}))
        client.opener = Mock()
        receipt = {"message": {"id": MID, "text": "NO ECHO", "status": "queued"}, "duplicate": False}
        client.opener.open.return_value = io.BytesIO(encode({"result": {
            "content": [{"type": "text", "text": encode(receipt)}]}}).encode())
        params = rpc("stage_message", {"message_id": MID}, {"existing": "kept"})["params"]
        before = deepcopy(params)
        result = client.rpc("tools/call", params)
        self.assertNotIn("NO ECHO", encode(result))
        self.assertEqual(json.loads(result["content"][0]["text"])["message"]["id"], MID)
        self.assertEqual(params, before)
        self.assertEqual(client.opener.open.call_count, 1)
        self.assertEqual(json.loads(client.opener.open.call_args.args[0].data)["params"]["_meta"],
                         {PREFERENCE: False, "existing": "kept"})
        client.opener.open.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            client.rpc("tools/call", params)
        self.assertEqual(client.opener.open.call_count, 2)

    def test_claude_query_and_full_override_work_on_legacy_gateway(self):
        client = BabelClient(Mock(headers=lambda: {}))
        client.opener = Mock()

        def legacy(request, **options):
            params = json.loads(request.data)["params"]
            self.assertEqual(params["arguments"], {})
            self.assertFalse(params["_meta"][PREFERENCE])
            return io.BytesIO(encode(dispatch(self.scope(DOT), DOT, rpc("list_contacts"))).encode())

        client.opener.open.side_effect = legacy
        for compact in (True, False):
            params = rpc("list_contacts", {"query": "guestalias", "compact": compact})["params"]
            result = client.rpc("tools/call", params)
            row, = json.loads(result["content"][0]["text"])["contacts"]
            self.assertEqual(row["recipient"], GUEST)
            self.assertEqual("aliases" in row, not compact)
        self.assertEqual(client.opener.open.call_count, 2)


class ReportViews(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.args = dict(kind="completed", task_ref="synthetic-session", event_ref="done-123",
                         recipient=GUEST, conversation_id=CID, summary="Done ✔", details="PRIVATE LOCAL DETAIL")
        self.sent = []

    def call(self, name, args):
        def send(operation, data):
            self.assertEqual(operation, "stage_message")
            self.sent.append(data)
            return {"duplicate": len(self.sent) > 1, "message": {
                "id": data["message_id"], "text": data["text"], "status": "queued",
                "source": DOT, "recipient": data["recipient"], "conversation_id": data["conversation_id"]}}
        return present(name, args, lambda options: report_tool(self.root, name, options, send))

    def test_one_readable_id_stable_retry_full_private_details(self):
        result = self.call("stage_report", self.args)
        mid = result["message"]["id"]
        self.assertEqual(encode(result).count(mid), 1)
        self.assertNotIn("PRIVATE", encode(result) + encode(self.sent))
        self.assertNotIn("text", result["message"])
        self.assertEqual(self.call("read_report", {"message_id": mid})["local_report"]["details"], self.args["details"])
        self.assertEqual(len(self.sent), 1)
        full = self.call("stage_report", dict(self.args, compact=False))
        self.assertTrue(full["duplicate"])
        self.assertEqual(full["local_report"]["message_id"], mid)
        self.assertEqual(self.sent[0], self.sent[1])
        with self.assertRaises(BridgeError):
            self.call("stage_report", dict(self.args, summary="Conflicting retry"))
        self.assertEqual(len(self.sent), 2)

    def test_reports_signal_partial_summary_without_losing_full_text(self):
        for i, summary in enumerate(("🪶" * 500, "a\x01" * 500, "\x00" * 600)):
            result = self.call("stage_report", dict(self.args, summary=summary, event_ref=f"event{i}"))
            self.assertTrue(result["summary_truncated"])
            notice = self.sent[-1]["text"]
            self.assertLessEqual(len(notice.encode()), MAX_NOTICE_BYTES)
            self.assertTrue(summary.startswith(json.loads(notice)["summary"]))
            self.assertNotIn("PRIVATE", notice)
            record = self.call("read_report", {"message_id": result["message"]["id"]})
            self.assertEqual(record["local_report"]["summary"], summary)

    def test_no_wake_for_routine_or_unchanged_state_and_distinct_question_updates(self):
        for kind in ("tool", "progress", "status", "subagent", "experiment_transition"):
            args = dict(self.args, kind=kind)
            if kind == "experiment_transition":
                args.update(from_state="active", to_state="active")
            result = self.call("stage_report", args)
            self.assertFalse(result["notification_sent"])
            self.assertEqual(result["notification"], "suppressed")
            self.assertIn("message_id", result["local_report"])
        self.assertEqual(self.sent, [])
        for revision, state in ((1, "pending"), (1, "resolved"), (2, "pending")):
            self.call("stage_report", dict(self.args, kind="question", revision=revision, question_state=state))
        self.assertEqual(len({row["message_id"] for row in self.sent}), 3)
        self.assertNotIn("PRIVATE", encode(self.sent))

    def test_large_private_report_pages_are_lossless_and_stay_local(self):
        details = ("x🥝Æ" * 4000) + "\n"
        args = dict(self.args, details=details)
        mid = self.call("stage_report", args)["message"]["id"]
        default = self.call("read_report", {"message_id": mid})
        self.assertNotIn("🥝", encode(default))
        self.assertEqual(default["local_report"]["sections"]["details"], len(details))
        self.assertEqual(default["local_report"]["text"], args["summary"])
        chunks = []
        cursor = 0
        for _ in range(15):
            page = self.call("read_report", {"message_id": mid, "section": "details", "offset": cursor})
            self.assertLessEqual(len(encode(page).encode()), PAGE_BYTES)
            self.assertFalse(page["notification_sent"])
            chunks.append(page["local_report"]["text"])
            if "next_offset" not in page:
                break
            self.assertGreater(page["next_offset"], cursor)
            cursor = page["next_offset"]
        self.assertEqual("".join(chunks), details)
        full = self.call("read_report", {"message_id": mid, "compact": False})
        self.assertEqual(full["local_report"]["details"], details)
        for invalid in ({"offset": -1}, {"offset": True}, {"offset": 99999}, {"section": "../not-a-file"}):
            with self.assertRaises(BridgeError):
                self.call("read_report", {"message_id": mid, **invalid})
        self.assertEqual(len(self.sent), 1)

    def test_corrupt_marker_cannot_mask_a_successful_mutation(self):
        with patch("babel.reporting.local_store", return_value=self.root):
            result = {"message": {"id": MID, "status": "queued"}}
            self.assertIn("local_reporting_policy", with_reporting_policy(self.root, result))
            marker = self.root / "report-details" / "policy-context-cli.json"
            for bad in ("[]", "null", "{", "x" * 512):
                marker.write_text(bad)
                self.assertEqual(with_reporting_policy(self.root, result), result)

    def test_policy_hint_waits_for_space_without_changing_a_page_or_claim(self):
        with patch("babel.reporting.local_store", return_value=self.root):
            page = {"messages": [{"seq": 2, "preview": "x" * (PAGE_BYTES - 180)}], "next_before": 2}
            claim = {"claimed": True, "message": {"text": "🪶" * (MAX_TEXT_BYTES // 4)}}
            for original in (page, claim):
                before = deepcopy(original)
                self.assertEqual(with_reporting_policy(self.root, original, compact=True), before)
            self.assertLess(len(encode(page).encode()), PAGE_BYTES)
            small = {"messages": []}
            self.assertIn("local_reporting_policy", with_reporting_policy(self.root, small, compact=True))
            self.assertEqual(with_reporting_policy(self.root, small, compact=True), small)


class PresenterTests(unittest.TestCase):
    def test_controls_are_client_side_and_never_replay_a_write(self):
        send = Mock(side_effect=TimeoutError())
        with self.assertRaises(BridgeError):
            present("stage_message", {"compact": 1}, send)
        send.assert_not_called()
        with self.assertRaises(TimeoutError):
            present("stage_message", {"compact": True, "message_id": MID}, send)
        send.assert_called_once_with({"message_id": MID})

    def test_contact_search_legacy_server_and_pending_state(self):
        waiting = {"verified": False, "retry_after": 20}
        self.assertIs(present("list_contacts", {}, lambda _: waiting), waiting)
        many = [{"recipient": f"owner_a.codex.run_{i}", "display_name": f"Worker {i}",
                 "role": "Reviewer", "conversation_id": f"route-{i:04}",
                 "send_to": "contact:" + hashlib.sha256(str(i).encode()).hexdigest()[:20]}
                for i in range(1024)]
        fetch = Mock(return_value={"contacts": many})
        first = present("list_contacts", {}, fetch)
        self.assertEqual(first["next_offset"], PAGE_SIZE)
        self.assertEqual(len(first["contacts"]), PAGE_SIZE)
        self.assertLess(len(encode(first)), 1600)
        self.assertEqual(len(present("list_contacts", {"compact": False}, fetch)["contacts"]), 1024)
        result = present("list_contacts", {"query": "worker 1023"}, fetch)
        self.assertEqual(result["contacts"][0]["recipient"], many[-1]["recipient"])
        fetch.assert_called_with({})

    def test_mcp_full_and_native_default_agree_on_content(self):
        store = Store(":memory:")
        self.addCleanup(store.close)
        def call(name, role, args):
            result = dispatch(store, role, rpc(name, args))["result"]
            self.assertFalse(result["isError"])
            return json.loads(result["content"][0]["text"])
        stage = {"text": "Unicode 🏁 選択", "message_id": MID, "recipient": "grokbot"}
        receipt = present("stage_message", stage, lambda args: call("stage_message", "ada", args))
        self.assertEqual(receipt["message"]["status"], "draft")
        self.assertNotIn("text", receipt["message"])
        store.approve(MID)
        for name, args in (("receive_messages", {}), ("message_status", {"message_id": MID}),
                           ("bridge_history", {}), ("claim_message", LEASE), ("acknowledge_message", LEASE)):
            with patch("babel.core.time.time", return_value=1800000000):
                native = present(name, args, lambda data: call(name, "grokbot", data))
                self.assertEqual(native, call(name, "grokbot", dict(args, compact=True)))
        self.assertEqual(store.history()[0]["text"], stage["text"])


class BudgetTests(unittest.TestCase):
    def test_synthetic_context_budgets_without_a_tokenizer_dependency(self):
        from tools.token_cost import SHORT_TEXT, measure
        import sys
        with patch.object(sys, "path", sys.path.copy()), patch("time.time", return_value=1800000000.25):
            sample = measure(Path(__file__).resolve().parents[1])
        sizes = {key: sum(len(part.encode()) for part in parts) for key, parts in sample.items()}
        self.assertLess(sizes["discovery"], 4400)
        self.assertLess(sizes["first native contact"], 600)
        self.assertLess(sizes["short handoff"], 1500)
        self.assertLess(sizes["history (8 rows)"], 4100)
        self.assertLess(sizes["local report receipt"], 380)
        # The growing body is present once, in the claim. A second echo in
        # a receipt or inbox would cost another ~4000 bytes here.
        self.assertEqual(sizes["4 KiB handoff"] - sizes["short handoff"], 4096 - len(SHORT_TEXT.encode()))
