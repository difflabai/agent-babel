# Trusted Pop accounts and resumable 24-hour worker access

This is an unpublished, opt-in implementation. Installing this patch does not
enroll anyone. `BABEL_TRUSTED_ACCOUNTS_FILE` is unset by default. Activation,
account hooks, the private command wrapper and the collector schedule require
the one-time account/profile rollout described below. The combined source also contains the explicit local Claude channel draft;
its native wake activation remains separate. See [native lifecycle rollout](native-lifecycle-rollout.md).

## Trust boundary

Only the pinned `mikkel@pop-os` and `work@pop-os` UNIX accounts are eligible.
The collector obtains the peer from its pinned SSH transport; worker JSON cannot
choose another peer. Existing operator SSH access is administrative transport,
not permission to enroll `ntc`, root, a server service or another provider.

**All code within each approved UNIX account is trusted together.** Private
files protect against other UNIX users, not hostile sibling processes using the
same UID. Runtime environment/hook fields and generated account-local IDs are
not cryptographic native-session attestation. No provider attestation API is
invented, and a copied repository or environment cannot approve another account.
This deliberately does not build a new process-isolation platform.

Each native/account-local context has a distinct credential, immutable
`(verified peer, client, context ID)` binding and mailbox. Concurrent reconnects
reuse it; a fork with a different context gets another mailbox. The helper uses
its own private token internally, without global shell exports or shared MCP
bearers. New automatic identities have only an automatically approved outgoing
route to Ember `bits255.dots.ada_20261002`. They do not receive a new Ada route,
other-worker route, incoming instructions or native wake permission.

## Implemented client paths and limits

- Codex: actual `session_id` hook dispatch (with optional matching CODEX_THREAD_ID),
  startup/reconnect, eligible prompt/Stop activity, authenticated helper tools.
- Claude Code: `SessionStart` session_id, conservative real prompt/final MessageDisplay
  correlation, resume and isolated existing-mailbox channel adapter.
- Cursor: `sessionStart` JSON with its actual session/conversation ID.
- OpenCode and Grok: existing, account-proven legacy instances can migrate via
  a disclosed `legacy:<participant-hash>` context. Automatic native context
  adapters for new OpenCode/Grok sessions are not implemented.
- Muse and provider-hosted automatic bootstrap are unsupported. Browser access
  and Claude shared cloud environment variables do not establish session trust.

Claude/Cursor startup parsers are covered by fixtures; their live global hooks
are not installed or natively tested by this patch. Startup/reconnect events are
`bootstrap` and **do not extend an existing lease**. Native turn dispatch is implemented but not installed or trusted on either account.
Code tests do not establish live hook execution. The private lifecycle API accepts deduplicated
`turn`/`resume` events from an approved account-local adapter; no public/agent report timestamp or `active` prose is accepted as evidence.
The new private native dispatcher supplies trusted-account `observed_at` metadata
through pinned SSH; server validation prevents delayed replay from renewing from scan time. A real resume adapter can pass a fresh
`--resume-event` to the helper; do not generate those events from a poll, timer,
watcher delivery, registrar scan or repeated setup call. The installed native
startup/turn integration must be verified before claiming universal automatic
resume or silent native-work detection.

Supported hooks are configuration mechanisms, not account attestation. See
[Cursor hooks](https://cursor.com/docs/hooks),
[Claude hooks](https://claude.com/resources/articles/how-to-configure-hooks), and
[Codex app-server](https://developers.openai.com/codex/app-server/) for potential
runtime integration. This patch does not attach an app-server or launch a new
conversation as a substitute for an existing session.

## Activity and expiry

A separate durable lease stores server-stamped activity and
`deadline = activity + 86400`. The gate denies at `now >= deadline` on
authentication, every scoped operation, transaction-time send and wake delivery.
Reads, status/list calls, claims/ACKs, retries, polling, known pings, registrar
activity and credential rotation never extend it. Reports require stable message
IDs. A duplicate ID/content retry returns the existing message without renewal.

The implemented observable fallback is a new authenticated outbound report with
substantial text (at least 16 characters, excluding repeated known heartbeat/
keepalive/ping tokens). This is a bounded heuristic, not semantic verification
or a claim to detect silent coding work. New meaningful account-local lifecycle
events may renew, once per evidence ID. Server time validates trusted private native observations; public/report timestamp
fields remain rejected. See the new dispatcher's observed-time boundary and clock limitations. Clock rollback fails leased access closed against a durable
high-water mark; manual unmigrated sister access continues. Forward clock jumps
can expire a lease conservatively. This implementation does not claim perfect
activity detection across provider pauses or clock correction.

Idle expiry is `idle_expired`, not permanent `closed`/`revoked`. The durable
identity, history, messages, claims and dedup records remain intact. Expired
contacts disappear from active route lists. Owned subscriptions stop and erase
signing material; undelivered events park, in-flight events quarantine. Existing
claims retain their normal TTL and completion records. No message is ACKed as
cleanup, no native conversation is deleted, and already submitted inference
cannot be recalled.

A real same-context resume rotates its credential, fences the old generation
and preserves the same mailbox/conversations. Resume-event retries cannot mint
another generation. Unambiguous parked outgoing sister notifications can resume
against unchanged live subscriptions. Recipient-owned subscriptions remain off
until explicitly reverified; uncertain events never replay automatically.
Local OS watcher/services are not installed or removed by this patch: their exact
ownership/stop behavior remains a separate native wake rollout concern.

Revoked accounts, explicit participant closure/removal and revoked sessions
never auto-reopen. Removing/disabling an account configuration permanently
revokes its realm. Merely removing the feature flag suspends known leased access
rather than silently reviving an old legacy bearer.

## Existing participants: migration is explicit, account-scoped and unpublished

Inventory the existing account-local instance metadata over pinned SSH and
construct a reviewed mapping of participant to peer and actual native context.
Where no native context is observable, use the disclosed stable account-local
legacy binding; do not infer historical native activity or a peer from a name.
Account-local metadata ownership/digest validation proves only the trusted UID
boundary. Root, server/control-service identities and the two named sisters must
be separately classified as infrastructure, not automatically migrated workers.
Additional infrastructure exemptions must be explicit participant IDs.

The PRIVATE `trusted-session --action adopt` operation retains the participant,
credential location, existing route grants and conversation history. It derives
last activity from the newest substantive server-recorded MCP report; stale
historical evidence can expire access immediately. If there is no such evidence,
it records an explicitly labelled, non-renewable **24-hour rollout grace**.
`--evidence rollout_grace` is a reviewable alternative when historical evidence
is unsuitable. Adoption/retry is idempotent and does not reset that grace.
Finite old invitations and already closed/revoked actors require separate review;
this operation cannot revive them. Existing persistent worker participants are
not silently excluded merely because their old policy used `expires: null`.

Example operator invocation, after reviewing the exact mapping (not executed):

```sh
python3 -m babel trusted-session --accounts-file /etc/agent-babel/trusted-accounts.json \
  --policy-file /etc/agent-babel/agents.json --peer mikkel@pop-os \
  --action adopt --participant EXACT_ACCOUNT_PROVEN_PARTICIPANT \
  --native-id EXACT_CONTEXT_ID --evidence server_reports
```

Use the account helper's `--legacy-instance` only for the reviewed same-session
existing directory. It leaves credentials in that directory, preserves explicit
contacts, updates the legacy enrollment digest on rotation and journals a
verified rotation for crash recovery. It emits only digest metadata to the new
collector spool. Existing `babel-instance tool` remains usable while leased
access is active, and after a successful in-place rotation. Old schema-1 setup
is not an idle-resume mechanism; it must not reactivate a revoked identity.

## One-time activation bundle

1. Review the unpublished diff/tests. Back up policy and database privately.
2. Approve exactly the two pinned Pop UNIX accounts, selected installed native
   context adapters and the account trust boundary above. No new `ntc`/root realm,
   hosted-provider permission, inherited credential or per-mailbox user approval.
3. Inventory current transient workers and explicit infrastructure exemptions.
   Review their mapping/evidence/grace choice. Run only those migration operations.
4. Install the account-local helper/importable package and private account config
   under each approved user's private configuration directory. Merge startup
   instructions/hooks once; preserve current native tasks and legacy helpers.
5. Install a restricted private operator wrapper for `python3 -m babel
   trusted-session`, selected peer, fixed policy/accounts/database paths. The
   collector uses existing operator SSH, not a new enrollment master token.
6. Replace `/usr/local/lib/agent-babel/enroll-worker.py` and its existing
   `/usr/local/sbin/agent-babel-enroll-worker` wrapper with the reviewed
   `deploy/legacy-enroll-worker.py` and `deploy/legacy-enroll-worker.sh` before
   enabling the profile. Keep the pinned marker at
   `/etc/agent-babel/trusted-accounts.json` (or propagate the explicit lifecycle
   environment to every operator wrapper). Stop the old unattended schema1
   collector; keep pending requests for explicit mapping, never delete them.
   Enable the same account policy for gateway, private operator and wake worker.
   Review and enable the digest-only collector using an owned private dedup
   ledger. It submits at most four outstanding requests per peer/pass and does
   not repeatedly spend that batch on already completed starts.
7. Test one new worker and one migrated worker per account: real authentication,
   Ember report/receipt, separate forks and reconnect, idle cutoff/resume, old
   bearer denial and preserved history/claims. Native wake remains separately
   approved/tested. Do not claim production/native verification from fixtures.

Template configuration is disabled. Proposed shared capacity is 16 active leased
workers, 4096 durable session records and 8192 evidence records per session.
Server hard maxima are 1024 leased active workers and 4096 records. Existing static
policy limits remain 64 participants/conversations; the separate runtime overlay
is bounded to at most 1088 roles/conversations (64 static +1024 leased), with expired
automatic identities outside that overlay. Rate/message caps remain unchanged.
Capacity exhaustion rejects new work with a concrete error; it never evicts a
live task or deletes audit/dedup history. Collector ledger is bounded to32768
successful request fingerprints; maintenance must preserve server dedup records.

The account helper stores schema2 requests under
`~/.config/255bits/agent-babel/automatic-instances`. The existing collector ignores
that spool until its explicit one-time installation. Global profile changes,
private wrappers and service schedules are not applied by this patch.

## Legacy schema1 admission fence

The pre-feature Pop collector calls an unlabelled private schema1 endpoint that
creates permanent workers with both sister routes. The new schema2 collector
alone does **not** close that path. The replacement legacy operator rejects every
NEW schema1 admission while the lifecycle environment is configured, the pinned
accounts marker exists (even disabled/unreadable), or a durable trusted-session
table remains after flag removal. The wrapper retains the marker through
`runuser`; the Python guard checks the marker/table independently. Because this
endpoint carries no trustworthy peer field, the fence covers all new admissions
through this endpoint, including local operator-helper calls; it cannot safely
make exceptions based on worker prose or a submitted account field.

Existing schema1 requests still reconnect only when their exact identity,
credential digest, active/accepted state and existing grants match. That path
returns `changed: false`, never renews a lease or rewrites policy/DB. Gateway
lease checks still reject idle/rotated/revoked credentials. Explicit permanent
admission remains possible through deliberate host-only `babel policy` edits,
which are distinct from unattended collector defaults and remain subject to
operator review. Feature-unset installations without a marker or durable table
retain the old behavior until the one-time rollout. Installing just the new
collector/server while leaving the old endpoint unchanged is an incomplete
rollout and must not be called activated.

## Rollback

Stop the new collector/startup bootstrap and revoke only the named new realms or
sessions using the private command if revocation is intended. Keep lease gates
for migrated actors; disabling the flag in this release fails them closed and
preserves durable records. Do not downgrade to an older binary that lacks that
protection with stale active legacy policy credentials. `rollback_policy()`
prepares (does not write) a private policy snapshot revoking only migrated legacy
actors with their current digest, preserving unrelated sisters/grants/history;
review/apply it before an older-binary downgrade. Restore individual access only
through deliberate operator reconciliation. No claims, native sessions or audit
records are deleted by rollback.
