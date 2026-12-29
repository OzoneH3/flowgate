# Temporary decisions for pending requests and retries

Use a fixed timer when a decision should cover matching retries, including
replacement sockets. For example, to block one outgoing UDP service for five
minutes, keep the current process, protocol, remote address, service and
network. A new local source port can qualify. A different server, service,
protocol or process gets a separate policy evaluation. The timer never
renews on use.

The [local API](API.md) requires the primary socket, decision authority, a
current generation and a fresh list. The top-level capability must be
`scoped_temporary_capability: "scoped-temporary-v1"`. Use the offered
`scoped_temporary_durations` in seconds. Supported values are 15, 30, 60,
300, 600, 1800 and 3600. Each pending event can carry `scoped_temporary`
with the following arrays. An absent offer, empty identities, an unavailable
choice or an unsupported version leaves this action unavailable. Show
`reason` when present. Never substitute a legacy timed or saved operation.

| Offer | Match field | Default | Explicit alternatives and limits |
|---|---|---|---|
| identities | identity | process | application includes independently verified concurrent instances and later launches. Require explicit selection and display this consequence. |
| protocols | protocol | current | The actual triggering protocol, tcp or udp, can be named explicitly. Only both can add the other protocol. |
| addresses | address | current | any within the original address family and network constraints |
| ports | port | current | any applicable service. Outgoing uses the remote port. Incoming uses the local port. |
| networks | network | current | The current zone, classifier revision, local address and interface stay fixed. Broader selection cannot preserve this evidence. |

Direction is fixed. Continue to enforce explicit local and remote port
filters in policy. Selecting both protocols or any service does not bypass
those filters. A broader selection always needs a new review. A published
offer is informational. Preview and confirmation can refuse after checking
live evidence.

## Review and confirmation

Send one request per connection. The following example uses illustrative
identifiers. The selected values must all be present exactly once.

```json
{
  "version": 1,
  "operation": "scoped-temporary-preview",
  "generation": "generation-from-list",
  "id": "0123456789abcdef0123456789abcdef",
  "action": "block",
  "duration_seconds": 300,
  "temporary_match": {
    "identity": "process",
    "protocol": "current",
    "address": "current",
    "port": "current",
    "network": "current"
  }
}
```

Choose `allow` or `block`. Check the returned `scoped_temporary_preview`.

* A `token` authorizes at most one successful commit. A malformed submission
  can leave the review outstanding. The outer `expires_at` is the review limit,
  at most 30 seconds and bounded by request and policy deadlines.
* `matching` counts currently eligible pending IDs, including the trigger.
  The count is an estimate. Only [grouped Block once](PROCESS-SESSIONS.md#block-a-reviewed-group-once)
  binds a closed set of reviewed IDs.
* `permission` is the proposed record. Its `id` is the permission ID and
  `event_id` identifies the triggering request. Check the action,
  `duration_seconds`, `identity_scope`, `lifetime` equal to `fixed`, application
  key, executable, revision, kind, UID, optional prefix, trigger PID and
  start ticks. Check `wine_execution` for a verified Windows application.
  For application scope the process fields identify the trigger for display.
* Review `direction`, resolved `protocol`, `local_address`, `remote_address`
  (an asterisk means any), `service_port` (zero means any), `interface_index`,
  `network_zone`, `network_revision`, `rule` and `description`. The optional
  `policy_expires_at` is an earlier policy ceiling. A proposed permission
  has no fixed `expires_at` or `remaining_ms`.

Confirm by changing only the operation to `scoped-temporary-confirm` and
adding `preview_token` with that exact token. Submit the same duration,
action and match. The daemon binds the review to the caller, role,
daemon generation, policy epoch, trigger, socket evidence, execution,
network and complete choice. Losing the trigger before commit invalidates
even an application preview. Another permission change or policy publication
can invalidate a review. Review again after any conflict.

On success check `scoped_temporary_permission` against the proposed record.
It now has `expires_at` and `remaining_ms`. The trigger is settled at commit.
The daemon resolves each remaining candidate independently. It starts
these checks only within two seconds of entering confirmation, including
installation time. A check already underway can finish later. Its packet
and permission deadlines still apply. New arrivals can qualify under the
installed permission. Each `settled` item contains a request `id`,
`state` of `allowed` or `blocked`, and `rule` equal to `session:` followed
by the permission ID. The optional `scoped_temporary_unsettled` lists other
commit-time candidates whose settlement was not confirmed. Refresh the
list and leave uncertain requests alone. A settled request is a decision.
Packet delivery still depends on ownership at release, the packet deadline
and the receiver. A discarded first UDP datagram may need a retry.

## Inventory and ending a permission

Read `scoped_temporary_permissions` on each authorized list, including when
empty. Show the remaining milliseconds with the projected expiry. Times
use RFC 3339 with optional fractional seconds. The daemon sets a single
Linux CLOCK_BOOTTIME deadline during commit, including time spent suspended.
The wall-clock projection can change with clock corrections. Earlier
applicable policy expiry still applies. The daemon checks the deadline on
admission, held release, final Allow writes and retries. A failed clock
check denies use. Refresh after resume.

To end a timer send `scoped-temporary-revoke` with only `version` 1,
`generation` and the permission `id`. Expect `revoked_session_id` to match.
The generation-local `scoped_temporary_ends` array reports `id`, `uid`,
`ended_at` and `reason`. History retains the last 64 retirements across the
daemon with caller filtering. Cleanup time can follow the decision cutoff.
An interrupted write has an unknown outcome. Reconcile by the reviewed ID,
generation, active list and recent ends. An absent entry alone cannot
establish failure. Do not retry automatically or use another operation.

Closing the popup or losing the controller does not extend or revoke a
committed timer. End now, loss of required identity, process exit for
process scope, relevant policy or network changes and daemon shutdown can
end it early. Restart always clears the inventory. No rule is saved.
Ending a right prevents future authorizations. Established TCP and
connection-tracked UDP replies can continue.

## Authority and conflicts

The process choice retains a verified process pin. The explicit application
choice releases the trigger pin after validation. A new execution must
independently prove the same current executable revision, application key,
boot, UID, credentials and namespaces. This requires a host-visible image.
Native sockets need one verified leader. The [Wine and Proton provider](WINE-PROCESS-SESSIONS.md)
also requires the same prefix object, client runtime, broker generation and
active observer. Each qualifying Windows execution needs its own live
Linux client and exact Windows socket handle proof. A stock runtime table,
a launcher, a helper or a matching filename supplies no such authority.
An ambiguous observation cannot authorize a packet. These are snapshot
checks with the ordinary same-user trust boundary.

The daemon applies the selected action to the same eligible Ask outcome
only. A configured Allow or Block wins. An unrelated policy edit can
preserve the permission after [revalidation](PROCESS-SESSIONS.md#rule-edits-and-expiry).
An overlapping edit or the natural expiry of a relevant policy can only
narrow or end this permission. It cannot broaden it. The matching test
includes the Ask version and conflict set.

Overlapping process lifetime and fixed rights are refused, including
intersections between application and process scope and between opposite
actions. An overlapping legacy For a while permission or machine UDP
permission must be resolved first. Machine overlap is checked conservatively
across interfaces and zones, including potential same-socket replies.
A prior Once or legacy tuple admission retains its independent semantics.
A fixed permission creates no new independent tuple lease or acceleration
grant. History for eligible retries can be evicted even while the timer
continues. The audit source is `user` for direct settlement and
`scoped_temporary` for subsequent logged decisions under the timer. The
scope is `scoped-temporary`. Ordinary replies and established traffic can
use existing connection state without a separate scoped decision record.
If only a newer observation qualifies, the earlier unverified pending ID
can close as a Block even when the new request is allowed. Check request
IDs and ownership evidence before comparing the two outcomes.
The shared active limit is 256 including legacy process leases, with at
most 64 active process-lifetime and fixed permissions per UID combined.
