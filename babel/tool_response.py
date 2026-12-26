"""Validate native MCP replies and expose only fixed, actionable diagnostics."""
import json
import math
from urllib.error import HTTPError

from .core import BridgeError


class ToolFailure(BridgeError):
    """A client-selected message. Never constructed with provider-supplied text."""


INVALID = "Unconfirmed Babel result. Check status before retrying with the same IDs."


def rejection(reason):
    # Do not copy even a suffix, URL, or a list of candidates from a remote error.
    if not isinstance(reason, str):
        return "Babel rejected the call. Check the arguments and existing grants."
    if reason.startswith(("Ambiguous recipient", "Recipient is unavailable", "Agent route is not permitted",
                          "Conversation route is not permitted", "Invalid conversation route")):
        return "Check list_contacts with query and use the exact authorized send_to route."
    if reason.startswith(("Matching recipient claim", "Claim expired", "Public receipt requires")):
        return "Renew claim_message with the same IDs. Acknowledge only a successful claim."
    if reason.startswith(("Replies require", "Replies cannot", "A reply must", "Auto-session")):
        return "Use reply_to for the approved incoming message and reverse its route in the same conversation."
    if reason.startswith(("Sender rate limit", "Owner rate limit", "Agent request limit")):
        return "Babel rate limit. Wait a minute and retry with the same IDs."
    return {
        "Message ID already belongs to different content":
            "Message ID conflict. Check message_status before sending anything else.",
        "Bridge message not found": "Message unavailable to this mailbox. Check the ID and route.",
        "Missing required fields or unsupported fields":
            "Check required fields and gateway support for optional filters.",
        "Message must contain text and be at most 16 KiB in UTF-8": "Use nonblank text up to 16 KiB UTF-8.",
        "ID must be 8–128 ASCII letters, numbers, _, ., :, or -":
            "Use 8–128 character IDs starting with a letter or digit. Allowed punctuation is _ . : -",
        "Thread hop limit reached; stop and ask the user": "Thread hop limit reached. Stop replying.",
    }.get(reason, "Babel rejected the call. Check the arguments and existing grants.")


def tool_hint(error):
    if isinstance(error, ToolFailure):
        return str(error)
    if isinstance(error, HTTPError):
        if error.code == 429:
            return "Babel rate limit. Wait a minute and retry with the same IDs."
        if error.code in (401, 403):
            return "Check enrollment and grants for this exact session. Keep the existing mailbox."
    if isinstance(error, TimeoutError):
        return INVALID
    if isinstance(error, BridgeError):
        return {
            "Logical event changed; use a new event reference or material revision":
                "Report conflict. Keep retry content identical. Use a new revision for a real change.",
            "Missing or unsupported typed report fields":
                "stage_report needs recipient, conversation_id, task_ref, event_ref, kind and summary.",
            "Question state must be pending or resolved": "Use question_state pending or resolved.",
            "Read one exact local report ID": "Use read_report with the exact local message_id.",
            "Missing required fields or unsupported fields": "Check required fields and page options.",
        }.get(str(error))


def decode(tool, args, payload):
    """Check receipt and claim bindings before a view drops any fields."""
    try:
        if (not isinstance(payload, dict) or "error" in payload or payload.get("jsonrpc", "2.0") != "2.0"
                or type(payload.get("id", 1)) is not int or payload.get("id", 1) != 1):
            raise ToolFailure(INVALID)
        result = payload["result"]
        part, = result["content"]
        if part.get("type", "text") != "text" or not isinstance(part["text"], str):
            raise ToolFailure(INVALID)
        if result.get("isError") is True:
            raise ToolFailure(rejection(part["text"]))
        if result.get("isError", False) is not False:
            raise ToolFailure(INVALID)
        value = json.loads(part["text"])
        if not isinstance(value, dict):
            raise ToolFailure(INVALID)
        if tool in ("list_contacts", "receive_messages", "bridge_history"):
            rows = value["contacts" if tool == "list_contacts" else "messages"]
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise ToolFailure(INVALID)
            return value
        if tool == "claim_message" and value.get("claimed") is False:
            if (value["message_id"] != args["message_id"] or "message" in value
                    or value["reason"] not in ("busy", "acknowledged")):
                raise ToolFailure(INVALID)
            return value
        row = value["message"]
        if row["id"] != args["message_id"] or row["status"] not in ("draft", "queued", "acknowledged", "canceled"):
            raise ToolFailure(INVALID)
        if tool == "claim_message":
            if (value["claimed"] is not True or value["claim_id"] != args["claim_id"]
                    or type(value["lease_seconds"]) is not int or value["lease_seconds"] <= 0
                    or type(value["expires"]) not in (int, float) or not math.isfinite(value["expires"])
                    or row["status"] != "queued" or not all(isinstance(row[k], str) and row[k].strip()
                        for k in ("source", "recipient", "provenance", "text"))):
                raise ToolFailure(INVALID)
        if tool == "stage_message" and type(value["duplicate"]) is not bool:
            raise ToolFailure(INVALID)
        if tool == "acknowledge_message" and (row["status"] != "acknowledged"
                or row["receipt"] != "mcp-recipient" or type(row["acknowledged"]) not in (int, float)
                or not math.isfinite(row["acknowledged"])):
            raise ToolFailure(INVALID)
        return value
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        raise ToolFailure(INVALID) from None
