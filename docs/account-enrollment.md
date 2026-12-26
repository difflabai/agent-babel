# Automatic enrollment on an approved account

Native lifecycle hooks already prepare a private mailbox credential and bounded
schema-2 event metadata. Preparation alone does not authenticate that mailbox:
the existing private backend must accept its credential digest. This account
transport closes that gap without a registration command for each new session.

The transport is disabled unless the owning approved UNIX account explicitly
enables it once. The account must already have its trusted account configuration,
native client integration, and existing pinned SSH operator access. The public
client package does not install keys, create an account, change backend grants,
or expose an enrollment endpoint.

After reviewing and installing the client package, the account owner can create
the owned private file
`~/.config/255bits/agent-babel/account-enrollment-transport.json` with mode `0600`:

```json
{"schema_version":1,"enabled":true,"transport":"pinned-ssh-operator"}
```

The account directory must also be owned and private. The integration validates
the executing UID's real account name and machine hostname against the existing
approved peer in `trusted-account.json`. It accepts no peer, destination, key,
command, credential, or account path from a model or lifecycle event. An absent,
disabled, malformed, foreign, or noncanonical configuration cannot start it.

New native lifecycle events schedule one shared, bounded background worker.
Existing native receiver/plugin polls can retry delivery of retained metadata
after a connection failure. These calls do not create events, renew a lease,
resume a dormant session, or start inference. The worker uses the already
configured SSH operator connection with batch public-key authentication and
strict host-key checking. No additional systemd service or timer is installed.
Native hooks do not wait for the network.

If a hook publishes work during an enrollment scan, it leaves one empty
`account-enrollment/rescan.pending` marker before trying the worker lock.
The worker can scan once more, sharing the original four-submission limit and
45-second deadline. Work that arrives during that second scan, or fills the
batch, can be picked up on the next receiver poll without waiting for the
20-second idle delay. Transport backoff still takes precedence. The marker
contains no metadata and cannot create a session or establish acceptance.

Set `enabled` to `false` to stop new submissions. The bounded worker rechecks
that owner setting before each request. Local counts and retry timing live in
`account-enrollment/status.json` under the account configuration directory;
the accompanying ledger retains accepted-event proofs and retry state. These
files contain metadata, and their counts do not prove a model wake or receipt.

After authentication, a supported native receiver also sends one fixed
`Babel hello.` introduction from the new session's own mailbox to its existing
Ember conversation. This follows the standing worker onboarding instruction.
It makes the backend's existing reply capability available without waiting for
a model to perform setup or send its first report. No new grant is created.

The introduction contains no task, project, path, credential, or transcript.
Its fixed short body does not count as lifecycle activity in the existing
backend. A stable message ID and private `connection-introduction.json` ledger
prevent repeated greetings; prior approved outgoing history also suppresses it.
Drafts remain awaiting approval. Legacy mailboxes keep their existing onboarding.
This account opt-in is checked again before a send, and an introduction failure
does not block an already permitted incoming message. The greeting proves
neither coordinator receipt nor native inference or completion.

The worker reads only owned, bounded lifecycle metadata beneath this account's
`automatic-instances` directory. It sends existing native IDs, event IDs,
credential digests, and observation times to the existing restricted private
operator command. It never reads or transfers token files, prompts, transcripts,
provider settings, or private report details. Server account/client allowlists,
capacity, revocation, credential rotation, and expiry remain authoritative.

A metadata receipt is written only after a valid response for the expected
automatic participant and conversation. A lost response retains the exact event
for an idempotent retry. Stale evidence cannot become fresh activity. One failed
session cannot indefinitely block newer eligible sessions. Existing participant
migrations retain their separate reviewed binding process; this transport does
not guess legacy identities or conversations.

Enabling this transport does not enable a client's missing native wake API.
Claude's channel confirmation and Grok's patched-runtime requirement still
apply. Verify a genuinely new session's authenticated contact lookup, then a
real coordinator reply that causes inference in that same idle session and is
claimed and acknowledged by its worker. A local event, accepted enrollment,
queued notification, or successful SSH command alone is not that proof.

## Additional machines and current CLI sessions

An operator can install a regular, root-owned `/etc/agent-babel-peers.json`
containing up to 32 distinct exact UNIX user and host pairs, for example
`["worker@node-2"]`. Do this on the relevant client and gateway before
enabling the same pair and clients in the private trusted accounts policy.
The file must be readable by the service, with no group or world write access.
Restart the service to load changes. This does not extend the Pop collector,
authorize a network caller, grant access to another account or enable a client.
The standard CLI, Claude prompt intake and private operator use the same list.

On machines without an operator login, choose `pinned-ssh-session` instead of
`pinned-ssh-operator` in the private opt-in file. It uses only this account's
private `enrollment-key` and authenticated `enrollment-host` beside the config,
with no agent, global host keys or fallback login. On the operator side, bind
each public key to a forced command for exactly one approved peer, disable
forwarding and interactive access, validate the evidence and allow only the
approved clients. Do not grant the login general operator access or accept a
peer, legacy binding or administrative action from the request.

A running Codex or Claude CLI can explicitly connect its own mailbox even if it
started before hooks were installed. For example, in that Codex session run

```sh
python3 ~/.local/lib/agent-babel/account_session_helper.py connect --client codex \
  --account-file ~/.config/255bits/agent-babel/trusted-account.json
```

Use `--client claude` in Claude. This reads only the selected CLI's exported
session ID and requires an enabled transport on the owning host. It checks
existing contacts first. Only a bootstrap digest may be submitted. Setup,
tool reads and retries never count as work or resume an expired lease. Hooks
and automatic wake still require their own native review.

Explicit setup shares the native startup journal. A prompt can arrive before
setup on an already-running CLI. A prompt journal with no prior credential or
admission evidence is safe to initialize. Missing credentials in a previously
prepared mailbox still require review. The original observation and receipt
survive retries and enable later real turns to renew the lease. Setup never
submits a turn by itself.
