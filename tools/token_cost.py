#!/usr/bin/env python3
"""Measure model-visible, synthetic Babel results. No network calls to Babel.

Optional dev dependency: tiktoken. Compare an unmodified checkout with this
one by running this script twice, pointing --source at each trusted checkout.
Counts exclude input arguments, JSON-RPC framing and model responses.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch


SHORT_TEXT = "Checked the worker on Python 3.10 and 3.13. All tests passed. Review the release before rollout. "


def profile():
    coordinator = "example.dots.lead_20261001"
    worker = "example.codex.auto_37ca887649329b4319da57db945aa2fb"
    cid = "report_auto_37ca887649329b4319da57db945aa2fb_lead"
    participants = {}
    for pid in (worker, coordinator):
        owner, client, session = pid.split(".")
        participants[pid] = dict(owner=owner, client=client, session=session, state="active",
                                 accepted=True, activated_at=1799999000, expires=1800003600,
                                 sha256=sha256(("synthetic-" + pid).encode()).hexdigest())
    participants[coordinator].update(display_name="Lead", platform="ChatGPT Work", aliases=["lead"])
    config = dict(schema_version=3, owners={"example": {"enabled": True}}, approval="automatic",
                  participants=participants, conversations={cid: dict(state="active",
                  participants=list(participants), routes=[dict(sender=worker, recipient=coordinator),
                                                         dict(sender=coordinator, recipient=worker)])})
    return config, worker, coordinator, cid


def measure(source):
    sys.path.insert(0, str(source))
    from babel.auth import Policy, ScopedStore
    from babel.core import Store
    from babel.mcp import INSTRUCTIONS, dispatch
    from babel.prompt_intake import REPORTING_HINT
    from babel.reporting import report_tool, with_reporting_policy
    updated = (source / "babel" / "compact.py").exists()
    if updated:
        from babel.compact import present, encode
    config, sender, target, cid = profile()
    policy = Policy(config)
    store = Store(":memory:")

    def scope(role):
        return ScopedStore(store, role, policy.agents[role][1], policy)

    def rpc(role, name, args):
        response = dispatch(scope(role), role, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": name, "arguments": args}})["result"]
        result = response["content"][0]["text"]
        if response["isError"]:
            raise RuntimeError(result)
        return result

    def call(role, name, args):
        return rpc(role, name, {**args, "compact": True} if updated else args)

    def send(mid, text):
        return call(sender, "stage_message", dict(recipient=target, conversation_id=cid,
                    message_id=mid, text=text))

    results = {}
    try:
        tools = dispatch(scope(sender), sender, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        results["discovery"] = [INSTRUCTIONS, json.dumps(tools["result"]["tools"], separators=(",", ":"))]
        results["first prompt hint"] = [REPORTING_HINT]
        results["contact"] = [call(sender, "list_contacts", {})]
        with tempfile.TemporaryDirectory() as folder, patch("babel.reporting.local_store", return_value=Path(folder)):
            row = json.loads(results["contact"][0])
            options = {"compact": True} if updated else {}
            first = with_reporting_policy(Path(folder), row, **options)
            assert "local_reporting_policy" in first
            assert with_reporting_policy(Path(folder), row, **options) == row
            results["first native contact"] = [encode(first) if updated else json.dumps(first)]
        results["idle inbox"] = [call(target, "receive_messages", {})]
        unit = SHORT_TEXT
        for label, body in (("short", unit), ("4 KiB", (unit * 50)[:4096])):
            mid = "message-" + sha256(label.encode()).hexdigest()[:24]
            lease = {"message_id": mid, "claim_id": "wake_" + sha256(mid.encode()).hexdigest()}
            stages = [("stage", send(mid, body)),
                      ("inbox", call(target, "receive_messages", {})),
                      ("claim", call(target, "claim_message", lease)),
                      ("ack", call(target, "acknowledge_message", lease)),
                      ("status", call(sender, "message_status", {"message_id": mid}))]
            assert json.loads(stages[2][1])["message"]["text"] == body
            assert json.loads(stages[4][1])["message"]["status"] == "acknowledged"
            for kind, value in stages:
                results[label + " " + kind] = [value]
            results[label + " handoff"] = [value for _, value in stages]
        for i in range(8):
            send(f"sample-{i:03}", unit * 4)
        results["history (8 rows)"] = [call(sender, "bridge_history", {"limit": 8})]
        with tempfile.TemporaryDirectory() as folder:
            def local(args):
                return report_tool(Path(folder), "stage_report", args,
                                   lambda name, data: json.loads(rpc(sender, name, data)))
            args = dict(kind="completed", task_ref="178249c1-faba-41fe-9af4-7ddfcdb87181",
                        event_ref="tests-finished-01", recipient=target, conversation_id=cid,
                        summary=unit, details="Selected private details.")
            result = encode(present("stage_report", args, local)) if updated else json.dumps(local(args))
            results["local report receipt"] = [result]
    finally:
        store.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--encoding", choices=("bytes", "o200k_base", "cl100k_base"), default="bytes")
    args = parser.parse_args()
    if args.encoding == "bytes":
        def count(value):
            return len(value.encode("utf-8"))
    else:
        import tiktoken
        tokenizer = tiktoken.get_encoding(args.encoding)

        def count(value):
            return len(tokenizer.encode_ordinary(value))
    with patch("time.time", return_value=1800000000.25):
        values = measure(args.source.resolve())
    print(json.dumps({k: sum(map(count, v)) for k, v in values.items()}, indent=2))


if __name__ == "__main__":
    main()
