"""Bound model context after authorization, without changing stored messages.

The same presenter runs at the MCP boundary and in native clients talking to
older gateways. The latter still request ordinary v1 rows. Never use these
projections for delivery fingerprints, credential verification or approval.
"""
import json

from .core import fields
from .tool_response import ToolFailure

# Old v1 servers ignore this preference. Never retry a write to negotiate it.
PREFERENCE = "com.255bits.babel/compact"
PAGE_SIZE = 8
PAGE_BYTES = 8192
PREVIEW_BYTES = 160
MAX_LIMIT = {"receive_messages": 50, "bridge_history": 100, "list_contacts": 100}


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def select(row, *keys):
    return {key: row[key] for key in keys if row.get(key) is not None}


def message(tool, row):
    if tool == "acknowledge_message":
        return select(row, "id", "status", "acknowledged", "receipt")
    if tool == "message_status":
        # The ID pins the immutable message. Polling needs lifecycle changes,
        # including any currently applicable return-route decision.
        return select(row, "id", "status", "approved", "acknowledged", "receipt",
                      "retired_at", "return_route")
    if tool == "receive_messages":
        # Claim before reading. Never spend context on unclaimed bodies.
        return select(row, "seq", "id", "source", "created", "reply_to")
    result = select(row, "id", "source", "recipient", "conversation_id", "status",
                    "reply_to", "retired_at")
    if row.get("reply_to") is not None:
        result.update(select(row, "root_id", "hops"))
    if tool in ("claim_message", "bridge_history"):
        result.update(select(row, "provenance", "created"))
    if tool == "claim_message":
        # Only this view returns the complete selected body by default.
        result.update(select(row, "text", "approved"))
    elif tool == "bridge_history":
        result.update(select(row, "seq"))
        raw = row["text"].encode("utf-8")
        if len(raw) > PREVIEW_BYTES:
            result["preview"] = raw[:PREVIEW_BYTES].decode("utf-8", errors="ignore")
            result["truncated"] = True
        else:
            result["text"] = row["text"]
    return result


def contact(row):
    result = select(row, "recipient", "conversation_id", "send_to", "role", "reply_only")
    if row.get("display_name") != row.get("recipient"):
        result.update(select(row, "display_name"))
    if row.get("platform") != row.get("client"):
        result.update(select(row, "platform"))
    return result


def matches(row, query):
    values = [row.get(k) for k in ("recipient", "conversation_id", "send_to", "display_name",
                                  "platform", "role", "owner", "client")]
    return any(query in value.casefold() for value in (*values, *row.get("aliases", ())) if value)


def page(tool, rows, limit, *, offset=0, compact=True):
    """Stop at a row boundary. Cursors always reference the last *emitted* row."""
    items = []
    result = {"contacts" if tool == "list_contacts" else "messages": items}
    budget = PAGE_BYTES - 128  # Array wrapper, commas and continuation.
    for row in rows:
        if len(items) == limit:
            break
        if compact:
            row = contact(row) if tool == "list_contacts" else message(tool, row)
            cost = len(encode(row).encode("utf-8")) + 1
            if items and cost > budget:
                break
            budget -= cost
        items.append(row)
    # At the legacy maximum a caller cannot look ahead. One final empty
    # page is possible; never skip a row or claim inbox exhaustion early.
    if len(items) < len(rows) or (tool != "list_contacts" and len(items) == MAX_LIMIT[tool]):
        if tool == "list_contacts":
            result["next_offset"] = offset + len(items)
        else:
            cursor = "next_after" if tool == "receive_messages" else "next_before"
            result[cursor] = items[-1]["seq"]
    return result


def contacts(args, call, compact):
    fields(args, ("query", "offset", "limit"))
    offset = args.get("offset", 0)
    if type(offset) is not int or not 0 <= offset < 2**63:
        raise ToolFailure("Invalid contact offset")
    query = args.get("query", "")
    if "query" in args and (not isinstance(query, str) or not 1 <= len(query) <= 128
                            or not query.strip() or not query.isprintable()):
        raise ToolFailure("Use 1–128 printable characters for the contact query")
    limit = args.get("limit", PAGE_SIZE if compact else MAX_LIMIT["list_contacts"])
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT["list_contacts"]:
        raise ToolFailure("Contact limit must be an integer from 1 to 100")
    result = call({})
    if "contacts" not in result or not (compact or args):
        return result  # Includes OpenCode's verified:false enrollment result.
    rows = result["contacts"]
    if query:
        needle = query.casefold()
        rows = [row for row in rows if matches(row, needle)]
    return page("list_contacts", rows[offset:], limit, offset=offset, compact=compact)


def report_page(args, call):
    """Show large private reports a section at a time, at Unicode boundaries."""
    fields(args, ("message_id", "section", "offset"), ("message_id",))
    section = args.get("section", "summary")
    if section not in ("summary", "details"):
        raise ToolFailure("Choose summary or details")
    offset = args.get("offset", 0)
    if type(offset) is not int or not 0 <= offset <= 65536:
        raise ToolFailure("Invalid report offset")
    result = call({"message_id": args["message_id"]})
    if len(args) == 1 and len(encode(result).encode()) <= PAGE_BYTES:
        return result
    record = result["local_report"]
    lengths = {key: len(record[key]) for key in ("summary", "details") if key in record}
    if section not in lengths or offset > lengths[section]:
        raise ToolFailure("Report section or offset unavailable")
    # A JSON-escaped character costs at most six UTF-8 bytes. Never split
    # a codepoint or echo another section while the reader is paging.
    text = record[section][offset:offset + 1024]
    view = {"message_id": record["message_id"], "sections": lengths,
            "section": section, "offset": offset, "text": text}
    result = {"local_report": view, "notification_sent": False}
    if offset + len(text) < lengths[section]:
        result["next_offset"] = offset + len(text)
    return result


def present(tool, arguments, call, *, default=True):
    """Validate display options before calling the underlying operation once."""
    if not isinstance(arguments, dict):
        raise ToolFailure("Tool arguments must be an object")
    args = dict(arguments)
    compact = args.pop("compact", default)
    if type(compact) is not bool:
        raise ToolFailure("compact must be a boolean")
    if tool == "list_contacts":
        return contacts(args, call, compact)
    if not compact:
        return call(args)
    if tool == "read_report":
        return report_page(args, call)
    if tool in ("receive_messages", "bridge_history"):
        limit = args.get("limit", PAGE_SIZE)
        maximum = MAX_LIMIT[tool]
        if type(limit) is not int or not 1 <= limit <= maximum:
            raise ToolFailure(f"limit must be an integer from 1 to {maximum}")
        result = call({**args, "limit": min(limit + 1, maximum)})
        return page(tool, result["messages"], limit)
    result = call(args)
    if tool == "stage_report":
        if "message" not in result:
            return {**result, "local_report": select(result["local_report"], "message_id")}
        # message.id is also the private read_report key.
        result = select(result, "duplicate", "message", "summary_truncated")
    elif tool == "claim_message":
        if result.get("claimed") is False:
            return select(result, "claimed", "message_id", "reason")
        result = select(result, "claimed", "claim_id", "lease_seconds", "expires", "message")
    elif tool == "stage_message":
        result = select(result, "duplicate", "message")
    if "message" in result:
        return {**result, "message": message(tool, result["message"])}
    return result
