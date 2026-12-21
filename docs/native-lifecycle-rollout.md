# Native lifecycle implementation and the first approved rollout

This source bundle is OFF production. Installing examples into this repository
does not install hooks, enroll accounts, send tests, or start native jobs.
Existing Cursor corrections and hosted Grok access are separate owner tasks.

## Implemented behavior

The account dispatcher takes actual `session_id` on stdin. Codex does not need
`CODEX_THREAD_ID` in its hook environment; when present it must agree. Each native
UUID has its own private token, mailbox and durable state. Startup/clear/fork
bootstrap reconnects without extending existing leases. Native resume uses a
process-instance-deduplicated event; a new meaningful turn after 24h local idle
also supplies resume evidence. Existing session reuse requires an exact reviewed
`native-bindings.json` mapping, followed by the server's explicit adoption step;
there is no scan-based or name-based adoption.

Codex tracks `UserPromptSubmit.turn_id`, matching `Stop`, and deduplicated
PostToolUse for native apply_patch/Edit/Write within that eligible active turn.
Babel/MCP tools, shell polls and uncorrelated edits do not count. Long silent
model reasoning or unobserved shell work has no reliable activity evidence;
this does not claim to detect every active process. Claude's
UserPromptSubmit lacks a documented turn ID: the dispatcher tracks one pending
real prompt and correlates its first final MessageDisplay's actual `turn_id`.
An uncorrelated completion is ignored. This conservative Claude correlation
does not claim precise attribution when user input and unsolicited channel
notifications overlap. Initial pilot must avoid overlapping inputs; no silent
claim of universal native activity detection. Codex/Claude subagent callbacks,
compaction, repeated hooks, mailbox-only maintenance, polling and heartbeat
inputs never count. Filtering is a bounded heuristic, not semantic attestation.
Prompt/delta/transcript text is never stored or forwarded; no transcript is read.

Private SQLite records and digest-only files survive retry/crash. The collector
reads only those approved account roots over pinned SSH. It submits at most four
outstanding operations per peer/pass, writes its durable ledger before sending a
receipt, and retains original evidence with an owned digest receipt. A receipt
failure retries receipt delivery without spending another activity submission.
At 8192 events/session or 32768 collector records, it stops rather than deleting
dedup history. Normal unreviewed timers do not infer activity.

The private operator accepts `observed_at` only on trusted-account lifecycle
requests. Public reports/RPCs still cannot submit timestamps. The native UID is
trusted to report observations; this is not cryptographic provider attestation.
Renewal uses that observation plus 86400 seconds, never replay/scan time. A future
observation, clock rollback or observation >=24h old fails closed. The collector
marks old local evidence consumed without contacting the server, preserves it,
and proceeds to newer work. Clock disagreement needs reconciliation; it does not
authorize changing clock/settings. New reports remain a server-observed fallback.

Resume keeps a private candidate until authenticated verification commits it in
place. Helper tool calls verify an existing candidate; they never mint one.
Historical grants, messages, claims and receipts remain. Shared-UID processes
are trusted together. Existing schema1 admission guard remains mandatory.

## Client status

Codex CLI lifecycle and local Claude lifecycle are implemented and tested against
the actual loopback gateway. Global hooks are not installed or natively proved.
Codex fixture results do not prove VSCode/desktop runtimes with different hooks.
Claude wake uses the existing separate channel draft: explicit static Claude
recipient opt-in, authenticated ID-only SSE on `/mcp/v1`, commit-driven hints,
private existing mailbox, claim/read/ACK/reply tools. Lease expiry closes its
stream and does not acknowledge messages. Stream heartbeats do not renew access.
New automatic profiles only send to Ember; channel receive access is for the
reviewed existing Claude mailbox, retaining its existing bidirectional grants.
No blanket reverse route or wake permission is granted to new workers.

Cursor has a startup context parser only; its corrected live driver is another
owner's work. OpenCode/Grok have reviewed legacy migration only, without new
native dispatchers. Muse and hosted contexts remain unsupported here. Do not
describe those clients as verified or activated.

## Exact action-time deltas for the initial pilot

Only after Ember supplies concrete activation approval:

1. Back up private policy/database; deploy the reviewed source at its exact hash.
   Keep admin private, existing MCP discovery public, all old grants/history intact.
   Add the explicit trusted account file with ONLY `mikkel@pop-os`/`work@pop-os`,
   initial clients `codex`,`claude`, bounded capacity16/records4096, reviewed
   infrastructure exclusions. Point gateway/operator/wake worker to that file.
2. Install the reviewed schema1 legacy admission fence and pinned marker BEFORE
   enabling automatic admission. Stop the old schema1 collector, retain its
   pending requests. Install the proposed private wrapper as
   `/usr/local/sbin/agent-babel-trusted-session`; validate actual service user,
   Python/package paths and environment first. No new SSH trust/key is required.
3. Install source/package under each selected account's private
   `~/.local/lib/agent-babel/`; Python3+stdlib suffice for dispatcher. Write
   private `~/.config/255bits/agent-babel/trusted-account.json` with
   `{"schema_version":1,"peer":"mikkel@pop-os"}` (or exact work peer).
   Map ONLY inventory-proven existing native UUIDs in private native-bindings
   as `{"schema_version":1,"bindings":{"codex:EXACT_UUID":"EXISTING_NAME"}}`.
   Adopt those exact server participants; preserve legacy credential location.
   Unknown bindings need their actual runtime ID; do not guess/adopt by project.
4. Merge `deploy/account-codex-hooks.example.json` into the selected user's
   `~/.codex/hooks.json`, preserving unrelated hooks. Review/trust exact hook
   definitions through native `/hooks`; do not bypass trust. Merge Claude
   example into selected `~/.claude/settings.json` only if its lifecycle pilot
   is included. Use installed CLI, not `--bare`, and verify real stdin hooks.
   No shell-wide bearer export or per-workspace token copying.
5. Enable the digest-only operator collector with private ledger and approved
   short bounded schedule (e.g. 15s). This delivers existing native evidence;
   it never emits heartbeat work. Start/stop/cleanup service definitions and
   old scheduler replacement must be reviewed at activation, not assumed.
6. For local Claude wake, select the exact existing participant/native UUID
   (candidate `bits255.claude.spaces-clef_04854f1b46100bc0`, `work@pop-os`, UUID
   still must be obtained from its actual runtime). Add ONLY that participant
   to `BABEL_CHANNEL_RECIPIENTS`. Review/reload gateway only as approved. Load
   its private existing mailbox stdio channel config and the documented
   `--dangerously-load-development-channels server:babel_channel` in the
   deliberately selected interactive Claude session; do not launch another
   session as a substitute or use `claude -p`. No new callback/forward/signing
   key is needed by this outbound stream. Existing grants are sufficient only
   after their exact mapping is verified. After idle expiry the channel stops; a genuine native resume must verify
   the retained credential rotation and reload its owned channel before claiming
   wake is restored. This patch does not silently restart a stopped native wake.
   Native load/restart and possible
   inference are separate concrete approval deltas, not installed by this code.
7. Verify one new Codex session authenticates/reports to Ember, fork isolation,
   same-session reconnect, old-bearer denial after real resume, and preserved
   records. Verify ONE isolated Claude approved message wakes that exact native
   instance, is claimed/read/ACKed and replies once with same conversation and
   reply_to; parent claims/ACKs reply. Dedup must not submit an extra job. Do not
   call queued send or stream emission completion. Production 24h cutoff needs
   observed elapsed time; shortened synthetic tests are code validation only.

Exact Codex lifecycle installation + collector/profile/server changes and exact
Claude native load/test are still awaiting approval. No broad billing/access
approval is inferred from earlier local Cursor or relay-mediated Grok turns.

## Native contracts used

[Official Codex hooks](https://learn.chatgpt.com/docs/hooks) document SessionStart
session_id/source and turn IDs on UserPromptSubmit/Stop, concurrent hook execution
and review/trust requirements. [Claude hook reference](https://code.claude.com/docs/en/hooks)
documents SessionStart, UserPromptSubmit and MessageDisplay final/turn_id. Native
trust review and an actual pilot are required beyond these offline fixtures.
