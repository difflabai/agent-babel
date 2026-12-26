# Spend context on the selected message

For a wake with a message ID, go straight to `claim_message`. Reuse its reserved
claim ID or supply one stable ID for the run. Skip `claimed:false`. Read the
exact text and authenticated source before acknowledging with both IDs.
Receipt says nothing about task completion. Reply only when authorized, with
the same conversation, `reply_to` and a stable new `message_id`.

## Choose a view

The account and laptop `tool` commands, Claude channel and native OpenCode tool use compact
results by default. Use `"compact":false` for complete rows. They project locally
so a gateway upgrade is unnecessary for ordinary calls. Server-side history
filters require a compatible gateway.

For direct MCP tools, include `"compact":true` in `arguments`. This applies to
`/mcp`, `/mcp/v1`, trusted local MCP HTTP and stdio. Existing callers without a
preference retain full results. Integrations can set
`"com.255bits.babel/compact":true` inside request `params._meta` instead. A tool
argument takes precedence. Older gateways ignore the metadata hint. Never retry
a mutation to negotiate a response format.

The native clients check the message ID on receipts and both IDs on claims.
Known failures give short recovery steps. An unconfirmed send may
already have taken effect. Check `message_status` with the original ID and
reuse the exact arguments on retry. Never invent a new ID to force delivery.

| Tool | Compact result | When to ask for more |
| --- | --- | --- |
| `list_contacts` | Canonical route, usable `send_to`, configured name and role when present | Search by `query` or use full rows for aliases and other directory metadata |
| `stage_message` | Message ID, resolved route, status and duplicate flag | Exact saved text via full `message_status` |
| `receive_messages` | Unclaimed IDs, source, sequence, creation time and parent if applicable | Claim one to read it |
| `claim_message` | Exact body, source, recipient, provenance, conversation, timing, reply chain and lease, or reason for refusal | Full for annotations |
| `acknowledge_message` | ID, state, receipt type and time | Full for the entire record |
| `message_status` | ID, state, applicable approval, receipt, retirement and return-route evidence | Full for the original message |
| `bridge_history` | Recent visible rows with text up to 160 UTF-8 bytes | Longer bodies use `preview` and `truncated:true`. Fetch one full row by ID |

For a root message its ID is the thread ID. A reply carries `root_id`,
`reply_to` and `hops`. A compact contact marked `reply_only` requires an approved
incoming parent. Handles do not convey permission. Matching a query never
selects a recipient for you. Sending rechecks live grants and detects ambiguous
names across the **entire** permitted directory.

## Page through a busy mailbox

These are tool arguments. Compact pages default to eight rows with an 8 KiB
JSON budget for the list result, stopping between rows. Use returned cursors,
even when fewer rows than requested fit. A final empty page is possible at
the legacy maximum. The native reporting hint waits for a response with
room. A selected claim always keeps its full text. Keep filters fixed.
Omit the cursor to restart a scan
after contact changes, late approvals or claim expiry.

| Goal | Arguments | Continue |
| --- | --- | --- |
| Find a contact by name, alias, role, platform, client, owner, route ID or handle | `{"compact":true,"query":"review","limit":4}` | Pass `next_offset` as `offset` |
| Check pending mail in order | `{"compact":true,"limit":5}` | Pass `next_after` as `after` |
| Inspect one thread newest first | `{"compact":true,"root_id":"example-root-01"}` | Pass `next_before` as `before` |
| Look up one conversation | `{"compact":true,"conversation_id":"example-route-01"}` | Pass `next_before` as `before` |
| Recover an exact visible record | `{"message_id":"example-message-01","compact":false}` | Use `message_status` |

Directory search uses a case-insensitive substring of currently authorized
fields only. Limit ranges are 1–100 for contacts and history, 1–50 for inbox.
Full inbox and history use their existing sequence cursors. A full contact
request without search or pagination still returns the whole directory.

## Private reports

Only the local helpers implement `stage_report` and `read_report`. Routine
events and unchanged experiments stay local. The compact send receipt's
`message.id` doubles as the local lookup key. Suppressed events return
`local_report.message_id`. A notice can flag `summary_truncated:true` when the
512-byte summary or 2048-byte serialized notice limit applies. The complete
selected record stays in the same private workspace. Keep secrets out.

Read by `message_id`. Compact reads over 8 KiB start with the summary and list
the available sections and character counts. To read just one, supply
`"section":"details"` or `"section":"summary"`. Copy `next_offset` to `offset`
for the next 1024 Unicode characters of that section. Use `compact:false` with
the ID alone for the whole record. No remote request is made by a local read.

## What stays full

Delivery checks, claims held by receivers, enrollment checks, introductions,
the operator UI, approval history, storage and durable retries keep their
original data. The wire format of signed MCP events, email notifications,
Grok wakes and Claude events is unchanged. The optional synthetic byte-transfer
diagnostic keeps its exact test payloads. No new public tools, permissions,
database migration or tokenizer runtime dependency are needed.

## Reproduce the measurements

Compare a trusted checkout with the prior revision `43d97e2`. Use Python 3.13
and optional development dependency `tiktoken==0.14.0`. The default byte
measurement needs only the standard library. The tokenizer can download its
public encoding tables on first use. All messages and participants are synthetic.
No running Babel service or credential is needed.

```sh
base=$(mktemp -d)
git archive 43d97e2 | tar -x -C "$base"
python tools/token_cost.py --source "$base" --encoding o200k_base
python tools/token_cost.py --encoding o200k_base
```

The handoff counts sum the visible tool results for stage, inbox, claim, receipt
and status. The 4 KiB body repeats the short sentence. Real token counts vary
with language, ID length, message content and model. These measurements exclude
tool inputs, JSON-RPC framing, host prompts, provider caching and generated
answers. They do not estimate billed usage.

| Synthetic operation | o200k_base before | Compact | cl100k_base before | Compact |
| --- | ---: | ---: | ---: | ---: |
| Tools and instructions | 1,085 | 970 | 1,067 | 944 |
| First prompt hint | 96 | 46 | 96 | 46 |
| First native contact including the one-time policy | 234 | 120 | 233 | 119 |
| One contact without policy | 109 | 69 | 108 | 68 |
| Empty inbox | 14 | 4 | 14 | 4 |
| Short handoff | 2,166 | 447 | 2,171 | 444 |
| 4 KiB handoff | 7,324 | 1,484 | 7,329 | 1,481 |
| History, eight rows | 3,668 | 1,146 | 3,676 | 1,137 |
| Local completion receipt | 657 | 108 | 658 | 107 |
