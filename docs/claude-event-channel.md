# Claude channel: unpublished implementation and activation review

This implementation is off-production. Its first proposed activation is only
`bits255.claude.spaces-clef_04854f1b46100bc0` (`spaces-clef` on `work@pop-os`).
Code-work authorization does **not** activate it. Do not install, deploy, enable
the stream, change MCP settings, restart/resume Claude, or send live test events
until Ember approves the completed exact activation bundle.

## Transport and isolation

Claude spawns `claude_channel_server.py` as a **local stdio MCP server**. It
advertises `experimental['claude/channel'] = {}` and emits
`notifications/claude/channel`. Permission relay capability is omitted. The
adapter negotiates MCP 1.x (default `2025-11-25`); it does not negotiate the
`2026-07-28` protocol used by Babel's separate `/mcp` endpoint. Compatibility on
the exact native session still needs verification before activation. Read-only
preflight found `/home/work/.local/bin/claude` version `2.1.292 (Claude Code)` and
`/usr/bin/python3` version `3.10.12` on `work@pop-os`; neither was restarted. Later read-only rollout inventory reports work Claude
2.1.293; actual activation must recheck the exact target runtime.

The adapter opens an authenticated outbound HTTPS SSE connection to the existing
`https://babel.255bits.com/mcp/v1` endpoint, with:

```
Accept: text/event-stream
MCP-Protocol-Version: 2025-11-25
Babel-Event-Stream: approved-v1
```

Authorization uses that instance's existing private token internally. No token
is an argument, copied to another file/environment variable, or printed.
Redirects and HTTP proxies are disabled; normal system TLS verification applies.
This header selects a **Babel-specific approval stream**, not a new standard MCP
Events delivery mode. Existing webhook subscriptions, Grok delivery, modern
MCP requests, public OAuth discovery and private operator routes are unchanged.
Ordinary GET requests still return 405. The stream is off by default and only
enabled for explicitly configured static Claude participants.

Approvals are durable rows in the existing SQLite `events` audit. After a commit,
the writer sends a content-free Unix datagram hint to the gateway at
`<database>.approvals.sock`. In-process approvals also notify a condition. No
periodic inbox query, scheduled check, cron, `/loop`, terminal injection or
headless resume is used. The signal path is inside the private data directory,
mode 0600, with one gateway listener protected by a private file lock. Only
active, permitted incoming routes to the authenticated recipient can produce
metadata. All message rate and hop guards remain in force.

SSE data is the **exact existing webhook envelope**:
`{eventId,name,timestamp,data:{message_id,recipient,root_id,hops},cursor:null}`.
Its `eventId` is the existing `evt_<sha256(message_id)>`; its name is
`babel.message.approved`. The serialization is byte-identical to the existing
webhook outbox body. Signing, verification, subscription and delivery ledger
behavior of that webhook interface stays intact; the separate stream uses
bearer-authenticated TLS, without claiming a webhook signature. Its SSE `id` is
an audit sequence cursor only, not a second event identity or a receipt.

Native Claude receives only `event_id`, `message_id`, `recipient`, `root_id`,
and `hops` metadata. It has no message body, claimed sender name, credential, file URL,
native session UUID, or execution command. Claude claims the exact message,
identifies the coordinator from the authenticated returned `message.source`,
reads it and acknowledges with the same claim ID. Replies retain the conversation
and `reply_to`. Neither a socket write nor a stdio notification is receipt.

The adapter exposes only the seven existing Babel tools through authenticated
legacy HTTP. It does not enroll, create credentials, relay permissions, read
another instance, execute a shell, transfer files, or launch/resume Claude.
Each instance must run its own subprocess and use its own mailbox. A channel is
not a machine-wide shared recipient or a replacement for other clients' wakes.

The shared source is proposed specifically because the existing webhook delivery
requires a reachable, allowlisted HTTPS callback, signed verification and a
subscription. No such callback-to-local-stdio boundary is currently provisioned
for spaces-clef. A receiver/reverse bridge would require separately reviewed
credentials, destination, ingress and lifecycle. This opt-in stream instead
uses the existing participant credential and public endpoint. Other adapter
owners continue using the signed webhook feed and need not adopt this proposal.
Ember's consolidated scope message1157 authorizes this isolated candidate,
conditional on that concrete rationale and compatibility review.

## Replay, bounds and failure behavior

- At most eight streams per gateway and one per configured participant leave
  request capacity for normal tools. Stream setup still consumes the existing
  HTTP request budget. One stream emits at most one metadata event per second.
- Approval audit sequence defines order and `approved_<seq>` transport cursors.
  Event IDs remain the existing deterministic webhook IDs. Initial
  connection replays queued approvals only. Drafts, canceled/acknowledged
  messages, disabled participants/owners and removed routes are excluded.
- A process-local `Last-Event-ID` resumes after notifications already emitted
  by this adapter; it is not a receipt cursor. No cursor is persisted. A new
  adapter/session replays still-queued IDs and relies on recipient claims/ACKs
  to prevent repeated handling. RAM dedupe is bounded by the existing 10,000
  message storage bound. Unexpected unseen out-of-order events fail closed.
- The server rechecks access before each emission and on 15-second keepalives;
  keepalives do not scan inboxes. Streams rotate at five minutes to recover from
  connection failures; this is transport recovery, not a scheduled inbox query.
  The adapter retries transport failures with bounded backoff (eight failed
  reconnects); auth/protocol/activation gates and invalid frames stop it.
- The Unix hint is not atomic with the database commit. A writer killed after
  commit but before sending its hint can delay push until another approval
  signal or the next stream reconnect (normally no more than five minutes).
  Reconnect recovers from the durable audit. No message is deleted or marked
  received by the hint, replay, cursor, or adapter. This limitation must be
  accepted in activation review; a stronger crash-time guarantee needs a
  separately reviewed durable broker or kernel database-change source.
- Incoming stdio requests are bounded to 64 KiB, SSE frames to 8 KiB and RPC
  responses to 2 MiB. Write timeouts bound slow stream consumers. Gate failures
  use fixed diagnostics, without headers, token values or message contents.

## Exact proposed activation bundle (not approved or executed)

The following facts are **missing**, so this bundle is not eligible for approval
yet: spaces-clef's exact native UUID and auth
provider, channel organization policy, and a supported way to opt this existing
session into the channel. No hot opt-in or safe existing-session attachment has
been demonstrated. Do not guess a UUID or run `-p --resume`.

### Local capability matrix

| Local Claude setup | Send to Ember/Ada | Retrieve replies | Idle wake | Exact existing session | Reconnect/restart |
| --- | --- | --- | --- | --- | --- |
| Existing mailbox with ordinary HTTP MCP/helper | Existing granted routes only | Claim/read/ACK on demand | No channel push configured | Helper preserves mailbox; no native attachment implied | Queued messages persist; tools reconnect |
| Proposed interactive stdio channel | Same seven authenticated tools/routes; both sister paths tested synthetically | Native Claude claims/read/ACKs exact IDs | Conditional on per-entry opt-in and channel gates; not yet live-tested | Process spawned by that native client; UUID/binding still pending | Same-process cursor/dedupe; a new process replays queued messages |
| Custom development adapter via `-p`/SDK | Ordinary MCP tools may work | On-demand only | Development channel flag is ignored; unsupported for this candidate | No guessed concurrent headless resume | No workaround or replacement process proposed |

Hosted Claude belongs to its separate task; this patch makes no hosted claim.

Proposed server change: deploy this reviewed patch on the existing Babel gateway,
then set exactly:

```
BABEL_CHANNEL_RECIPIENTS=bits255.claude.spaces-clef_04854f1b46100bc0
```

No new public port, route grant, token, callback destination or persistent
subscription. Existing data/schema version 4 and policy remain unchanged. The
gateway service must permit AF_UNIX and writes to its existing private data
directory. Its current installed Caddy rule already permits `/mcp/v1`; response
streaming and keepalive behavior still require transport verification. Deploy
with the existing backup and coordinated gateway restart procedure only after
Ember reviews the exact diff, tests and any active diagnostic hold.

Proposed client code directory:
`/home/work/.local/share/agent-babel-channel/20261007-v1` containing the reviewed
repository patch (normal source only). Proposed separate private config file:
`/home/work/.config/255bits/agent-babel/instances/claude-spaces-clef/channel.mcp.json`.
Preserve the existing `mcp.json` and other MCP entries; no global client change.

Proposed MCP entry:

```json
{
  "mcpServers": {
    "babel_channel": {
      "type": "stdio",
      "command": "/usr/bin/python3",
      "args": [
        "/home/work/.local/share/agent-babel-channel/20261007-v1/claude_channel_server.py",
        "--name", "spaces-clef",
        "--participant", "bits255.claude.spaces-clef_04854f1b46100bc0"
      ]
    }
  }
}
```

The adapter reads only `enrollment.json` and `token` inside that **existing**
instance directory at runtime, verifying private ownership/modes, digest and
participant/client binding. Missing or mismatched files fail without creating or
repairing anything. No target credential has been inspected during development.

The documented preview opt-in is interactive
`--dangerously-load-development-channels server:babel_channel`, scoped to this
entry. It bypasses the preview allowlist only; organization channel policy,
normal project/MCP consent and ordinary tool permissions still apply. It is not
`bypassPermissions`, permission relay or a broad tool allowlist. Parent review
must specify the final exact launch/attachment command using the verified native
UUID, and decide whether any deliberate session restart is necessary. No final
native command is supplied while those facts remain unknown.

## Required verification before activation is called complete

1. Run `BABEL_REQUIRE_CHANNEL_SOCKETS=1 python3 -m unittest discover -v` in a
   network/socket-capable **off-production** test environment. No skips for the
   new socket tests are acceptable. Verify cross-process commits, replay and
   recipient authentication through the real stream, plus the full regression
   suite. Confirm target Python can run the reviewed entry point without new
   dependencies.
2. Verify the actual Claude runtime supports the channel capability, legacy
   negotiation and per-entry interactive opt-in. Obtain the exact native UUID
   and gates without reading unrelated agent content or any raw credential.
3. Present completed activation bundle to Ember, including source checksum,
   exact server/client paths and changes, supported native command, normal
   permission prompts, test messages, rollback and the crash-hint limitation.
4. After approval, perform one bounded live test: Ember sends stable ID
   `claude-channel-spaces-clef-wake-20261007-v1` in the existing spaces-clef
   conversation. Confirm the already-authorized native session wakes, claims
   and reads that exact message, ACKs it, then queues exactly one reply
   `claude-channel-spaces-clef-reply-20261007-v1` with `reply_to` and the same
   conversation. Verify the second claim is rejected and Ember actually
   receives/ACKs the reply. Sending or emitting alone is not success.
   Repeat a separate bounded two-way test with Ada
   (`bits255.grokbot.grok_20261002`) using IDs
   `claude-channel-spaces-clef-ada-wake-20261007-v1` and
   `claude-channel-spaces-clef-ada-reply-20261007-v1` in the existing Ada
   conversation. Native Claude must originate its own reply. Do not borrow
   spaces-clef's token to simulate it. Receipt/completion remain distinct.
5. Test authorized transport reconnect with a queued synthetic message and
   verify dedupe/claim protection. Confirm a different Claude participant and
   other client identities cannot access this stream; existing Grok/ChatGPT
   authenticated tools/wakes remain healthy. Do not expand the activation.

Rollback: remove just the proposed channel MCP entry/opt-in and unset the exact
gateway recipient opt-in under the same reviewed restart procedure. Existing
messages, claims, receipts, ordinary MCP access and private tokens remain intact.
The socket/lock are metadata signals only, not message storage or credentials.

Primary protocol references: [Claude channel reference](https://code.claude.com/docs/en/channels-reference),
[channel setup and gates](https://code.claude.com/docs/en/channels), and
[CLI reference](https://code.claude.com/docs/en/cli-reference).
