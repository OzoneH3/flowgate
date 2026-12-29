# Decisions across requests

The [local daemon API](API.md) has independent, optional controls.
Use the primary socket, a fresh `list`, the daemon generation and
`permissions.can_decide`. Check the dedicated **top-level** fields below.
If a field is missing or unfamiliar, keep single-request decisions available.
Never infer permission from a label or emulate these operations by looping
over `decide`. These controls leave the saved rule inventory unchanged.

| Choice | What it covers |
|---|---|
| Allow once or Block once | One pending request with its usual TCP admission or UDP tuple effect |
| Block N once | One ordinary Block once for each eligible ID explicitly reviewed |
| Until this process exits | Matching pending and future requests from one verified process |
| [Fixed duration](SCOPED-TEMPORARY.md) | Eligible pending requests and future retries within the reviewed process or application, protocol, network, address and service |
| Legacy For a while | Existing timed decision for the process and direction, with its own flow leases |
| Remember | A separately reviewed policy change |

## Block a reviewed group once

Require `block_group_capability` equal to `grouped-block-once-v1`.
The older `request_group` can span several services and destinations.
It is a presentation hint. Within one list response, collect pending rows
with the **same complete** `block_group` token. Require exactly
`block_group_count` distinct IDs, from 2 through 256. Show the count,
owner, direction, protocol, both addresses, destination port, network
and Once effects. Only the source port may vary within this set.

The daemon binds the reviewed set to the caller, role, daemon generation
and common scope. It checks the verified holder generation, application
and revision, runtime and prefix, network and interface, Ask policy,
conflicts and effects. Each member keeps its own socket binding and deadline.
Shared, uncertain, broker-reported and local-pair requests are excluded.
An edit or a process permission change can invalidate a pending offer.

Freeze the reviewed token, generation and IDs when presenting the action.
Send only these fields, substituting the actual values.

```json
{"version":1,"operation":"block-group-once","generation":"GENERATION","block_group":"TOKEN","event_ids":["FIRST_ID","SECOND_ID"]}
```

Changing the set invalidates the submission. A later arrival never joins
it, even if a newer list groups that request with the original members.
After authenticating the whole set, the daemon processes members
independently. The result can be partial. Concurrent operations can each
answer different members. Each ID transitions out of pending at most once.

`block_group_result` returns `blocked`, `skipped` and an ordered `members`
array of `id` and `status` objects. The two counts add up to the submitted
length. Only `blocked` counts as a Block applied by this operation.

| Status | Meaning |
|---|---|
| `blocked` | Ordinary Block once accepted, including the original held-packet effect |
| `expired` | The request deadline passed |
| `unavailable` | Already answered, no longer present or no longer accessible |
| `changed` | Policy, scope or identity check failed. The request may still be pending or may have ended on a binding failure |
| `retry` | No decision from this action because fresh evidence or processing time ran out |

The usual 30-second admission window and any special UDP reprompt
behavior described by `decision_effects` still apply. New tuples receive
no future permission from this operation. Allow once remains individual.

## Until this process exits

For an explicitly enabled Wine server observer see the separate
[Windows lifetime contract](WINE-PROCESS-SESSIONS.md). The Linux
process capability below retains its original ownership requirements.

Require `process_session_capability` equal to `process-session-v1` and
`process_session` equal to `process` on a pending event. An `unsupported`
event has a `process_session_reason`. A valid offer still needs a successful
preview and confirmation. A kernel without usable pidfds cannot pin the
process. Do not offer application-wide or process-tree lifetime.

Start with both choices set to `current`. Each can independently become
`any` through explicit selection. Address means remote IP. Service means
remote destination port on outgoing traffic and local listening port on
incoming traffic. Source ports are free to change where policy permits.
The local address, network namespace, known zone and revision, packet
interface, direction and protocol always stay fixed. Broader options still
require the same Ask policy and matches, including explicit port constraints.

```json
{"version":1,"operation":"process-session-preview","generation":"GENERATION","id":"REQUEST_ID","action":"allow","session_match":{"address":"current","port":"current"}}
```

Use `allow` or `block`. Display the returned `process_session_preview.permission`
and its `description`. The `matching` count includes the selected request.
It estimates matching pending rows at review time. It can change before
confirmation. Both new arrivals and replacement sockets can qualify.
Changing action or scope requires another review. The token expires at
`expires_at`, within 30 seconds and no later than the request deadline
or an applicable earlier rule expiry. This timestamp limits confirmation.
The permission's `description` includes the UTC policy cutoff when one
applies. Display it verbatim. Check the active inventory for retirement.

```json
{"version":1,"operation":"process-session-confirm","generation":"GENERATION","id":"REQUEST_ID","action":"allow","session_match":{"address":"current","port":"current"},"preview_token":"TOKEN"}
```

Confirmation binds the caller and role, request, daemon and policy
generation, owner pin, socket fingerprint, action and exact previewed
scope. It commits the selected request first. `process_session` contains
the permission with the reviewed ID. `settled` reports confirmed results
with `id`, `state` and `rule` (`session:` followed by the permission ID).
Each secondary needs its own successful revalidation. A covered prompt
which could not be settled can remain pending until a retransmission,
timeout or revocation. A stale individual answer cannot override the
installation. A prior completed Once decision keeps its original window.

### Inventory and revocation

`process_sessions` in the control list contains live entries visible to
the owner or administrator. The [wire type](../internal/daemon/process_session.go)
identifies each permission by `id` and its source by `event_id`. It includes
the application key, executable, revision, kind, optional Wine prefix, UID,
PID and start ticks, reviewed network and service, Ask rule, action and
`lifetime` of `process`. A wildcard address is `*` and any service is port 0.
The timed inventory remains separate in `process_leases`.

```json
{"version":1,"operation":"process-session-revoke","generation":"GENERATION","id":"PERMISSION_ID"}
```

Success returns `revoked_session_id`. Reload the inventory even after an
error. A failure invalidating accelerated state can occur during removal.
There are at most 64 active permissions per user and 256 across process
sessions and timed leases. Previews have a separate bound of 64 per caller
and 256 total. Overlapping temporary scopes are refused. Revoke the
conflicting process permission or wait for a timed permission to end.

### Enforcement and lifetime

* One visible leader must exclusively hold the socket. The daemon checks
  the pidfd, process generation, credentials, namespaces, executable and
  revision. A permission can follow a replacement socket only with fresh
  attribution. It applies to verified holders, regardless of which process
  originally created the descriptor. Shared and uncertain evidence cannot
  establish this right. A fresh observation can cover a frozen batch of
  already queued datagrams on the same flow. If a short-lived socket
  closes before the holder check completes, even a permitted datagram
  can drop. A lone UDP datagram that might need a process permission
  can start the check without waiting to collect more datagrams. Traffic
  already queued together can still incur that wait. Every batch needs
  its own evidence. This can cost more CPU than a saved rule.
* Wine requires direct corroboration of the Windows executable, revision,
  runtime and prefix in addition to the Linux process proof. Reports,
  runtime tables, launcher ancestry, sibling processes and persistent
  brokers do not establish membership. A worker or separate browser
  process needs its own decision. Re-executing the identical image with
  unchanged evidence in the same live Linux process can retain the
  permission. A separate launch cannot inherit it.
  In controlled stock Wine and Proton tests, the Windows image could be
  identified even though the game and server shared a UDP descriptor
  or the server alone held a TCP socket. In both cases the daemon
  refused process lifetime. Never substitute the broker's lifetime.
* Sessions fill an Ask outcome only. Configured Allow and Block decisions
  keep precedence. The winner, Ask version, conflict list and scope must
  still match. No session creates an independent socket grant. The
  Decision Log identifies the initial user decision and later
  `process_session` decisions by permission ID and distinct sources.
  An ordinary reply does not create its own process permission record.
* Process exit, loss of required process proof, relevant expiry, revocation,
  daemon restart and network classification resets end the permission.
  Closing the controller leaves active permissions in memory. Creation
  and retirement invalidate older pending group offers and process
  previews. In-flight verdicts can fail closed on this change, including
  the remaining packets of a frozen batch.
* New decisions and retained admissions still check policy and ownership.
  Final Allow writes and retries check exit and invalidation. The final
  pidfd poll alone does not detect an exec between attribution and write.
  Revocation does not disconnect established TCP or retract UDP replies
  already covered by connection tracking. An established reply can
  reach a socket after it acquires a second holder, without another
  daemon ownership check. On paths requiring a fresh
  ordinary reply decision, an expired or evicted send witness can prevent
  delivery even while the process permission remains active.

### Rule edits and expiry

The daemon compares the ordered rules that could affect the entire
reviewed scope before and after each successful rule publication. An
edit to another application's own rule can leave the same permission
active if the relevant rules are unchanged and the process, network
and Ask checks still pass. Each new decision still checks the current
policy and the socket holders.

Changing the triggering Ask, adding a matching Block or deleting an
overlapping restriction retires the permission. Reverting the edit
does not restore it. The comparison is conservative. Shared rules for
root, program presets, broad filters, inactive entries or version changes
can require a new decision even when today's destination is unaffected.

At preview time, the earliest future expiry among enabled rules that
could intersect the scope also limits the permission. This includes
Allow rules and restrictions on other destinations in a wildcard scope.
For example, if a Block on server B expires in ten minutes, a permission
for any address granted from server A ends by then. A permission limited
to server A can continue if the Block applies only to B.

Even when a permission survives, publication invalidates its previous
verdicts, held-packet checks, reply witnesses and pending previews.
An in-flight packet can drop and a reply may require another verified
send. Refresh the list and review any pending decisions again.

## Partial results and recovery

Grouped Block and secondary process settlement stop starting new checks
after a two-second work budget. A check already running may take longer.
The daemon never extends packet or request deadlines. These operations
have no mutation receipt. Refresh after every submission. A lost reply
leaves the outcome uncertain. Never resend automatically or silently
substitute a different action. An acknowledgement alone cannot establish
packet delivery.
