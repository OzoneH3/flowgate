# Temporary unidentified outgoing UDP API v1

The daemon exposes this optional service on the existing authenticated Unix socket. It starts blocked. Watching, inspecting and previewing cannot open a port. A permission is short-lived, machine-wide, and subject to a fresh check for each packet. It creates no ordinary decision, application identity, rule, remembered choice or automatic retry.

See the [desktop integration contract](temporary-udp/README.md), [wire types](../internal/temporaryudp/model.go), [22 recorded responses](../electron/test/fixtures/temporary-udp-v1.json), [single-interface snapshots](../electron/test/fixtures/temporary-udp-desktop-v1.json), [packaged service settings](temporary-udp/ETHERNET.md) and [two-guest test](../scripts/integration-acceptance/temporaryudp/README.md).

## Availability and migration

1. Read the ordinary `list` response. Require envelope `version: 1` and capability `temporary-udp-v1`. A daemon missing the capability has no supported API. Leave ordinary decisions enabled. Never try an experimental control path.
2. Use `temporary-udp-status`. The wire protocol can be present without a usable enforcement build. Distinguish `supported`, `authorized` and `available`. When compiled in, `features` describes the full v1 surface. Only the current `attachments` and `actions` describe what is usable now.
3. The server checks the Unix peer credentials, configured API UID or root, primary writable daemon endpoint, administrator role, machine rule authority and protection control. Monitor clients can learn availability restrictions only. They receive no review, permission, endpoint, receipt or history data. Every other operation requires authorization.
4. Subscribe only if `temporary-udp-wakeup-v1` is present. Otherwise refresh status when presenting a review. Rebuild the client from `list` on reconnect. Cancel old waits. In Go use `WaitContext` for a cancellable read. Discard old selections and previews. Only an explicit receipt read against the **same** daemon generation can resolve an uncertain submission.

5. Negotiate `temporary-udp-auto-review-v1` and `temporary-udp-interactive-preview-v1` independently. Omit their commands and request fields on older daemons. Neither is required for the existing watch, advance, receipt, decline or End flows.

A supported build uses Linux, cgo, generated libbpf skeletons and the existing `socketprototype` tag. Generate them with `sh scripts/build-socket-authorization.sh` before the tagged build. The ordinary untagged build advertises the protocol and reports `unsupported_build` to an authorized operator. Both builds keep the old IPC version, ordinary operations, rule store and default startup behavior. Old clients can ignore the extra capabilities. No deployment, installer or service configuration change is implicit.

Privileged daemon startup needs `--administrator --allow-protection`, `--udp-receiver-interfaces <first>` or `--udp-receiver-interfaces <first>,<second>` and a separate `--temporary-udp` opt-in. The receiver can run without temporary permissions. Enroll one supported wired Ethernet device or two distinct devices. The program checks names, link type and device ownership and excludes wireless, enslaved and unbacked virtual links. Only continuous active protection of both directions can issue a permission. Missing kernel hooks, invalid ownership journals, conflicting packet metadata or failed readiness checks must prevent use. There is no fallback to another interface, profile or enforcement mechanism.

Network names in v1 are the enrolled kernel interface names. They do not identify a Wi-Fi SSID, VPN or trusted physical location. Each comes with a current opaque attachment generation tied to observed link, address and routing evidence. Re-read it after changes. Never select by display name alone. Only IPv4 unicast original outgoing UDP and controlled replies qualify. This API has no incoming-service grant, IPv6, multicast, broadcast, link-local, tunnel enrollment, unrestricted interface or port range. Other ordinary traffic stays subject to its own policy.

## Frames

Use one newline-terminated JSON request and one response per connection, within the daemon's 16 KiB request limit. Both version numbers are required. The envelope contains `version`, `operation`, `generation` and `temporary_udp`. Only status may omit `generation`. The envelope also carries `preview_token` on confirm and receipt. The daemon issues that opaque token only in a preview response. Do not log, persist, give to a renderer or invent it.

```json
{"version":1,"operation":"temporary-udp-status","temporary_udp":{"version":1}}
```

Every operation below uses the prefix `temporary-udp-`. The fields column omits nested `version: 1`. Unknown members, duplicate or case-aliased keys, nulls and ordinary decision fields are invalid. No request accepts an owner, program, UID, socket identity, enforcement result, delivery claim or eligibility flag. Error responses use the ordinary root `error` and `error_code`. Preserve an accompanying snapshot or refusal receipt when present. A malformed envelope may instead be rejected at ordinary IPC decoding.

| Suffix | Fields in `temporary_udp` | Successful result |
|---|---|---|
| `status` | None | Availability, compiled features when supported, full authorized state |
| `auto-review` | Snapshot and service fields, `mode`. Omit the port. | Enable questions on this attachment. No permission or initial question. |
| `stop-auto-review` | `auto_id` as a decimal string | Stop this setting and dismiss its unanswered automatic question. Existing permissions are independent. |
| `watch` | Snapshot and service fields, `mode`, either `port` or `first_observed_port: true` | Live review in `waiting`, no permission |
| `wait` | `after` | Snapshot plus next `notification` if available |
| `review` | `review_id` | `inspection` for that ID, including a recently closed question |
| `preview` | Snapshot and service fields, `kind`, `port`, `reply`, target selection, optional `duration_ms`, `interactive` and answer ID | `preview` plus root `preview_token` |
| `confirm` | Only explicit acknowledgement booleans | `receipt` and live inventory |
| `receipt` | None | Original decision by token, even after End or expiry |
| `decline` | `review_id` | Closes this live watch or question, no preview necessary |
| `permissions` | None | All current `permissions` with their actual lifetimes |
| `end` | `permission_id` and `epoch` from the same permission | Revokes exactly that live generation, returns current inventory |
| `outcomes` | `after` | Up to 32 ordered outcomes, `next`, optionally `more` or `gap` |

The snapshot fields are `session`, `revision` and `at_ns` from the latest state plus `interface` and `attachment` copied from one offered attachment. Service fields are `zone` (`local` or `internet`) and `policy` (`positive-clearance` or `informed`). Include an integer UDP service `port` from 1 through 65535. For `auto-review` omit both port fields. A manual watch can instead explicitly select the first observed eligible service port. Once observed, that watch is fixed to it.

`generation` is the opaque daemon generation. Boot timestamps (`*_ns`), session, revision, auto ID, review ID, item ID, sequence, cursor, attachment and permission epoch are **decimal strings** without signs or leading zeroes. A clock or identifier may exceed JavaScript's safe integer range. Compare opaque identifiers by equality. Only cursors and timestamps are ordered. Slot IDs are `s0` through `s7` and can be reused. Counts, ports and durations in milliseconds are bounded JSON integers.

## Opt-in review notifications

The default is off. An authenticated administrator can request questions about eligible unidentified sends on one current attachment in one zone, using `retained` or `retry-only` and a selected policy. This is a shared machine setting for the current protection session. An enabled subscription is `auto_review` with `auto_id`, `network`, `interface`, `attachment`, `zone`, `policy` and `mode`. It has no service port or artificial watch countdown. Do not select or restore it on behalf of the operator.

The first eligible observation creates a live `pending` review with `automatic: true` and `decision: "block"`. Its two-minute review clock starts at that point. The destination port is fixed by that observation. The subscription alone does not choose a destination or grant. Use the existing `wait` cursor and `review_created` event. Inspect the live question, then explicitly decline or preview and confirm as for a manual question. An ordinary permission, restriction linked to the current flow, mandatory prompt or processing failure cannot be promoted to an automatic exception.

A manual watch has priority. Only one watch or question is live at a time. A different service cannot replace it. A declined, expired or refused automatic question suppresses the same service for 30 seconds (`features.auto_cooldown_ms`). Eight occupied cooldowns suppress all new automatic questions until one expires. A manually requested watch remains possible. An explicit stop requires the current `auto_id`, preventing a stale client from disabling a replacement. It leaves independent permissions and manual watches alone. Stop protection, attachment retirement, loss of enforcement health and daemon restart cancel the setting. Merely closing a frontend does not.

## Reviews and permissions

There is one shared outstanding watch, with up to 32 observed distinct flows. `mode` is `retained` or `retry-only`. Each review starts with `decision: "block"`. Watching never chooses an application or approves traffic. The first qualifying missing-owner event moves the watch from `waiting` to `pending`. Flow entries contain numeric `local` and `remote` endpoints and a reason, one of `no_socket_observed`, `socket_changed`, `multiple_candidates` or `process_visibility_incomplete`. These categories require a successful bounded observation. The string alone cannot authorize anything.

`positive-clearance` refuses any unresolved potentially applicable restriction. `informed` permits a reviewed exception for incomplete attribution after successful checks. It requires explicit acceptance that a hidden application restriction could apply. Both enforce known and linked restrictions, explicit rule Blocks, mandatory Ask, runtime consent, contradictory evidence, operational errors and resource limits. A late identification cannot inherit an unidentified decision. An ordinary permission still requires ordinary evidence. A review does not satisfy an ordinary prompt.

Preview with `kind: "answer"` and the live `review_id` to answer the observed question. Its zone, policy, service port and attachment must match. Preview with `kind: "advance"` and no review ID when there is no watch or pending question. Both require `reply: "same-socket"`. There is no direct approval endpoint.

| Selection | Meaning |
|---|---|
| Omit `target` or use `exact` | Require one numeric IPv4 `peer`. For an answer the peer must have been observed. The server checks its zone. |
| Explicit `one-port` | Omit `peer`. Allow changing addresses within the same zone, attachment and service port. Requires extra acknowledgement. |
| Omit `duration_ms` | Two minutes from actual activation. |
| Explicit `duration_ms` | 1,000 through 900,000 milliseconds. Any non-default duration needs separate confirmation. |

Every preview contains the expanded `scope`, `notice`, `warnings`, `requires`, `expires_ns`, `original`, `first_cutoff_ns`, `retained`, `retry_required` and `future: "eligible_unidentified_sends_only"`. Display all of them before confirmation. The warning codes `machine_wide`, `current_attachment_only`, `same_socket_after_send`, `no_resend` and `delivery_unconfirmed` always apply. Also show `hidden_restriction_possible` or `positive_clearance_required` and, if present, `changing_addresses` and `original_not_assured`.

| Confirmation member | Required true only when |
|---|---|
| `machine_acknowledged` | Always, because every account is in scope |
| `hidden_risk_acknowledged` | Policy is `informed` |
| `changing_acknowledged` | Target is `one-port` |
| `duration_chosen` | Non-default duration |
| `future_acknowledged` | The first original cannot be assured on this answer |

Collect each required choice from the user. Never populate the booleans automatically from `requires`. Unneeded checks must be absent or false. A confirmation binds the authenticated operator, daemon generation, protection session, revision, review, attachment, selected scope and reviewed effect on held traffic. A change or timeout requires a new preview and human review. Flags cannot change a stored scope. A valid consumed token has one decision, including refusals. An identical submitted token can return `replayed: true` without creating or extending a grant. Clients must use **receipt**, never retry confirmation. An unknown receipt leaves the outcome uncertain. Reload inventory and history.

The daemon reserves capacity for receipts before issuing previews. At most 64 previews and 128 total previews plus unexpired receipts coexist. Receipts stay in memory for five minutes. Up to 16 closed reviews remain inspectable for five minutes. Restart forgets all of them. Refusal receipts contain `code: "permission_refused"`, `reason`, `at_ns` and an optional `review_id`. Activation receipts contain `code: "permission_activated"` and the original permission. A historical receipt alone never means the permission is still active.

## Time and current state

The root `server_time` is useful for human display. All temporary timestamps are Linux `CLOCK_BOOTTIME` nanoseconds in this daemon's boot domain. Subtract the response's `at_ns` with integer arithmetic. Charge the elapsed time since request dispatch conservatively. Never compare with a JavaScript wall clock. Refresh on suspend, loss of focus, reconnect and before acting on stale data. Do not accumulate time across generations.

| Clock | Authoritative value | Meaning |
|---|---|---|
| Watch | `review.created_ns` to `review.end_ns` | Up to two minutes to observe and review. A watch grants nothing. |
| Original | `review.first_cutoff_ns` and `original` | Earliest retained item's own opportunity, bounded by the queue and watch. `"0"` supplies no countdown. No extension during human review. |
| Preview | `preview.expires_ns` | Three seconds by default. With the interactive capability, `interactive: true` requests up to 30 seconds. A held original or expiring review can shorten either window. Input snapshots still expire after three seconds. |
| Permission | `start_ns` to `end_ns` in each `permissions[]` entry | Starts at confirmation. Use `permission_id` and `epoch` together. |
| Reply | `reply_idle_ms` is a limit, 30,000 in v1 | Requires an actual permitted send, exact reverse flow, live corresponding socket and unexpired permission. There is no client-side reply countdown. |

`state` prioritizes `unavailable`, then a live `waiting` or `pending` review, then `active`, otherwise `idle`. Independently render the full inventory. A watch may coexist with earlier permissions. A displayed permission is subject to live enforcement, including suspensions and restrictions. `available: false` disables new authority. End and decline remain separate operations wherever offered. Terminal reviews are returned in `inspection` with `approved`, `declined`, `expired`, `superseded` or `refused`. They are never presented as live questions.

The review includes `review_id`, scope, `mode`, `decision`, `flow_count`, `flows`, `peers`, aggregate `retained`, `original`, `retry_required`, deadlines and `actions`. Admission is bounded by the ordinary five-second attribution budget, potentially earlier event and watch deadlines, four packets and 64 KiB per UDP flow, and 64 packets and 1 MiB across the retainer. No payloads are copied to the API. Answering can affect only still-held matching traffic on that question after fresh checks, in order. Discarded packets are never resent.

| Original state | Display |
|---|---|
| `listening` | Waiting for qualifying traffic |
| `first-window-open` | First original might still be inspected and released. No guarantee. |
| `no-held-original`, `no-longer-held` | No evidence the first item is still held |
| `original-window-ended` | First opportunity ended. Later held items may remain. |
| `retry-required` | Retry-only watch. Application must send again. |
| `peer-window-unknown` | Exact peer in a multi-peer review. Hide the aggregate timer and seek explicit future confirmation. |
| `no-live-question` | Advance or closed question |
| `delivery-unconfirmed` | Closed approval without independent delivery evidence |

Only an explicitly armed subscription or first-observed-port watch may select an observed port. A scope cannot overlap a live permission on the same attachment, zone, port and destination set. There are eight slots. End retires the matching slot and epoch before a successful response. Completed releases and queued remote data cannot be recalled. Losing an enrolled attachment retires its dependent permissions. An unrelated attachment may survive, but stale previews do not. Stop, failed inspection, an expired enforcement heartbeat and restart cannot renew authority. After replacement, a matching tuple cannot transfer its socket binding. End and reauthorize when needed, then send afresh. A socket identity does not identify a reader of a shared descriptor, revoke buffered data or establish freshness of indistinguishable remote payloads.

## Notifications and history

`wait` is a native one-shot daemon long poll. Pass `after` equal to the last consumed `sequence` in this daemon generation. With no change it returns after about two seconds with a snapshot and no notification. The server registers the waiter and reads state under the same lock. Four idle waiters share the existing daemon pending-wait budget. Use one listener per frontend, apply backoff on `busy`, and never hold the decision path open awaiting a notification.

On a wake, `notification` is one event, and the snapshot may already be newer. `review_created` is a prompt hint. Inspect the live review again before showing it. `review_updated` or `traffic_retained` can follow. Read `outcomes` with `after: "0"` for the retained history or use the last consumed cursor. Continue from `next` while `more` is true. `gap` means a prefix was evicted. Refresh live state and disclose incomplete history. Never mistake the latest snapshot sequence for the next page cursor. Deduplicate events by daemon generation and sequence.

Each event has decimal `sequence` and `at_ns`, a stable `code`, and optional `reason`, `review_id`, `permission_id` with `epoch`, `item_id` and `direction`. Item IDs are opaque and local. The ring holds 256 outcomes. Final kernel correlation is also bounded to 256 samples. Missing, reused or overwritten evidence cannot establish delivery. Neither wakeups nor history contain packet payloads.

| Event codes | Interpretation |
|---|---|
| `auto_review_started`, `auto_review_stopped` | Administrator notification setting changed, independent of grants |
| `watch_started`, `review_created`, `review_updated` | Observation only |
| `traffic_retained` | Queue admission succeeded |
| `original_expired`, `original_discarded` | Original refused at its deadline or otherwise discarded |
| `review_approved`, `review_expired`, `review_superseded`, `review_refused` | Terminal question state |
| `permission_activated`, `permission_refused`, `permission_declined`, `permission_expired`, `permission_ended` | Permission or review decision, independent of packet handling |
| `future_send_required` | No assured first send. Reason mirrors the reviewed original state. |
| `ordinary_decision`, `packet_refused`, `verdict_failed`, `verdict_submitted` | Ordinary authority, refusal, write failure, or verdict submitted for a final check |
| `packet_released`, `socket_verified` | A correlated kernel sample proves the indicated local check only |
| `delivery_unconfirmed` | Independent receipt unavailable. Never label this delivered. |
| `state_changed`, `protection_changed` | Refresh state and discard stale previews |

There is no general remote receipt source in the daemon. A client cannot submit one. The independent guest suite records actual receiver observations separately. They do not prove application-level success or establish a production acknowledgement channel.

## Error and reason codes

Clients should preserve an unfamiliar code for diagnostics, disable confirmation, and refresh. Never turn a refusal or a missing response into approval.

| Category | Codes |
|---|---|
| Negotiation and access | `unsupported_version`, `unsupported_operation`, `unsupported_build`, `forbidden`, `not_enrolled`, `disabled` |
| Runtime | `protection_inactive`, `network_unavailable`, `attachment_unavailable`, `heartbeat_expired`, `inspection_failed` |
| Invalid request | `invalid_request`, `invalid_watch`, `invalid_review`, `invalid_snapshot`, `invalid_scope`, `invalid_duration`, `invalid_permission`, `invalid_cursor`, `invalid_token`, `unsupported_destination`, `zone_mismatch` |
| State changed | `stale_generation`, `stale_state`, `stale_review`, `stale_auto_review`, `stale_permission`, `snapshot_expired`, `attachment_changed`, `review_not_found` |
| Resolution | `acknowledgement_required`, `preview_unavailable` (expired, unknown or wrong subject), `receipt_unknown`, `activation_failed`, `review_busy`, `review_updating`, `overlap`, `capacity`, `busy` |
| Lifecycle | `operator_approved`, `operator_declined`, `operator_ended`, `operator_stopped`, `duration_elapsed`, `watch_elapsed`, `superseded`, `policy_changed`, `scope_changed`, `state_changed`, `protection_started`, `protection_stopped` |
| Admission and processing | `admission_capacity`, `fairness_displacement`, `census_capacity`, `retention_capacity`, `kernel_capacity`, `shutdown`, `deadline`, `retry_only`, `destination_excluded`, `verdict_write_failed` |
| Evidence and policy | `restriction`, `positive_clearance_required`, `ordinary_refusal_or_pending`, `runtime_consent_required`, `identity_changed`, `inactive_binding`, `ordinary_authority`, `ordinary_decision`, `no_current_authority`, `ticket_refused`, `zone_changed` |
| Kernel and receipt | `bad_header`, `bad_ticket`, `flow_mismatch`, `off_scope`, `no_socket`, `pin_mismatch`, `no_original`, `reply_idle`, `changed_socket`, `replacement_socket`, `no_listener`, `no_arrival`, `wrong_receiver`, `closed_receiver`, `no_send`, `old_arrival`, `gate_refused`, `verification_unavailable`, `no_correlated_sample`, `no_independent_receipt` |

Read the [examples and executable contract](temporary-udp/README.md) for client integration.
