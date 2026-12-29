# Local daemon API

FlowGate uses Unix stream sockets. The installed primary endpoint is
`/run/flowgate-api/daemon.sock`. Its `.monitor` companion provides read-only
observations. The daemon checks the connecting process via `SO_PEERCRED`.
[Access and visibility](AUTHORIZATION.md) depend on the caller, endpoint
and service configuration.

Send **one** newline-terminated JSON request per connection. Keep the line
below 16 KiB. Read the single JSON reply and close. Start with this request.

```json
{"version":1,"operation":"list"}
```

Read `generation`, `permissions`, `capabilities`, `read_only`, `server_time`
and the returned state before offering controls. Check `error` and
`error_code` on every reply. A capability describes support. The server
also checks the caller’s authority and the current state.

## Operations

These are names for the `operation` field. Availability varies by endpoint.
The [Go request and response types](../internal/daemon/api.go) define the
wire fields. The [terminal client](../internal/tui/client.go) and
[desktop backend](../electron/src/backend.ts) show how clients consume them.

| Purpose | Operations |
| --- | --- |
| Read current state or wait for a new prompt | `list`, `pending-wait` |
| Inspect connections and current policy | `connection-analyze`, `policy-view`, `policy-explain` |
| Review or answer a request | `decision-preview`, `decision-status`, `decide`, `decide-pair` |
| [Block a reviewed group once](PROCESS-SESSIONS.md#block-a-reviewed-group-once) | `block-group-once` |
| [Manage a process permission](PROCESS-SESSIONS.md#until-this-process-exits) | `process-session-preview`, `process-session-confirm`, `process-session-revoke` |
| [Review an opt-in Windows process permission](WINE-PROCESS-SESSIONS.md) | `process-session-wine-preview`, `process-session-wine-confirm`, `process-session-revoke` |
| [Set a fixed permission for pending requests and retries](SCOPED-TEMPORARY.md) | `scoped-temporary-preview`, `scoped-temporary-confirm`, `scoped-temporary-revoke` |
| Authorize a legacy temporary process decision or specific Wine retries | `request-for-a-while`, `wine-retry-consent` |
| Look up a write receipt | `mutation-status` |
| Read [decision history](DECISION-LOG.md) | `decision-log`, `decision-log-get`, `decision-log-outcome` |
| Edit a rule or create one from a basis | `rule-preview`, `rule-save` |
| Change rule state or delete conditionally | `rule`, `rule-delete`, `application-rule-delete` |
| Create a rule from observed Activity | `observed-rule-preview`, `observed-rule-save` |
| Save future policy from a request | `request-rule-preview`, `request-rule-save` |
| Edit or migrate zone policy | `zone-rule-preview`, `zone-rule-save`, `zone-migration-preview`, `zone-migration-save` |
| Manage a remote endpoint rule | `endpoint-rule-preview`, `endpoint-rule-save` |
| Review and manage [essential networking](ESSENTIAL-NETWORKING.md) | `essential-status`, `essential-preview`, `essential-apply`, `essential-remove-preview`, `essential-remove` |
| Control continuous protection | `protection-readiness`, `protection-start`, `protection-stop` |
| Control bounded incoming evaluation | `evaluation-readiness`, `evaluation-start`, `evaluation-stop` |
| Check or configure connection checks | `connection-check-status`, `connection-check-configure` |
| Read or set the decision timeout | `decision-timeout-status`, `decision-timeout-configure` |
| Control [UDP measurement](DAEMON-UDP.md) | `traffic-status`, `traffic-start`, `traffic-stop` |
| Read or change traffic limits and priority | `upload-status`, `upload-configure` |
| Read [usage](TRAFFIC.md) or configure durable history | `observed-usage`, `usage-history`, `usage-history-configure` |
| Run diagnostics | `diagnostic-status`, `diagnostic-start` |
| Manage a [daemon profile](DIAGNOSTICS.md#profiling) | `profile-status`, `profile-start`, `profile-stop`, `profile-fetch` |
| Stop a supported monitor as root | `monitor-stop` |

## Refreshing state

`list` returns a caller-scoped snapshot. With `request-list-snapshot-v1`,
keep `snapshot_revision` and `snapshot_at` with the daemon generation.
When `pending-wakeup-v1` is available on the primary socket, send
`pending-wait` with the current `generation` and `after_snapshot` set to the
revision string. The [one-shot wait](../internal/daemon/pending_wait.go)
returns a hint or times out after two seconds. Fetch a fresh `list` for
content. Limit concurrent waits and back off on `busy`.

After a generation change discard cached targets, previews and edit authority.
A socket disappearing during a write leaves the result unknown.

After a rule edit, refresh `list` even if the daemon generation is unchanged.
An active [process permission](PROCESS-SESSIONS.md#rule-edits-and-expiry)
can keep its ID across an independent edit. Discard old process previews
and grouped Block offers. Obtain new ones from the daemon before deciding.

## Submitting changes

- Bind edits to the returned generation, exact target and current version.
  Use `id` and `expected_version` for existing rule edits. For bulk removal
  use the [conditional application selection](../internal/daemon/delete.go).
- Use the preview matching the operation. Check the returned scope. Where
  required, submit the unchanged fields and `preview_token` together. Review
  again on conflicts. An Activity rule and a pending decision are
  [different operations](RULES.md).
- For a live single-request decision, send its `id`, `generation`, `action`
  (`allow` or `block`) and explicit `scope`. Use `once` for one request.
  `for-a-while` takes `duration_seconds` from `for_a_while_durations`.
  Use `decide-pair` only for a verified [local pair](../internal/daemon/local_pair.go).
  Wine has [separate consent requirements](WINE.md).
- Settings such as decision timeout and connection checks use their own
  `expected_revision`. The timeout accepts whole seconds from 2 through 60.
- Stop operations have controller-specific identities. Use the identifiers
  from current status. Never substitute an old session or collector ID.

## Remember previews and receipts

Pending application events may include `decision_effects`. Its
`once_window_seconds` is the TCP admission window or UDP flow window.
The event `deadline` is the deadline to answer. The window does not
describe a remembered rule's lifetime. Use the reviewed rule's expiry
and process binding for that. The fields `allow_once`, `block_once`,
`allow_remember` and `block_remember` describe packets still held when the
decision is accepted.

| Value | Meaning |
|---|---|
| `recheck` | Held packets may proceed after final checks. |
| `discard` | Held packets are discarded. |
| `discard_future_only` | Only future sends on the flow are eligible. The application must send again. |
| `discard_may_reprompt` | Drop held packets. The next datagram can prompt again. |

These fields grant no authority and do not report delivery. A complete
effect can be paired with `once_scope`, the target description common to
both actions. Treat missing or unfamiliar effects as unknown and keep
the original `scope_previews.once` explanation available in that case.

With `decision-impact-v1`, clients can send `review_impact: true` on
`decision-preview`. The returned `matching_pending` counts visible,
unexpired requests matching this proposed rule against captured evidence,
including the reviewed ID. No additional ownership or network lookup runs
for the count. Final policy evaluation, ownership and packet checks still
apply. Only `decide` reports the other requests actually settled.

The preview token binds the matching set. A changed set at confirmation
invalidates the token with `impact_changed` before the rule is written,
even if the total is unchanged. Request another preview and obtain fresh
confirmation. Committed receipts remain replayable. Clients that omit the
option keep the original preview behavior. A missing count means unknown.

`decision-preview` and `request-rule-preview` each allow 16 open reviews
per caller UID and 256 across callers. The Allow and Block options use
separate reviews. Completing a decision releases the other reviews for
that request and principal. Saving a rule for an ended request releases
the competing reviews of the same filter. Each operation separately keeps
up to 256 completed tokens for up to five minutes. The oldest completed
receipts can be evicted first. A decision still settling counts as open.

The daemon budgets saved rules by the size of their JSON documents. Each
document may use up to 16 KiB and all documents together may use up to
4 MiB, including disabled and retained expired rules. This preserves the
previous worst-case storage budget while allowing more than 256 rules.
An exact reviewed replacement counts only the updated document. Save
rechecks version and scope. A failed transaction leaves the previous
inventory intact. The daemon never evicts rules to make space for a save.

Clients reading larger inventories should allow for target states and
other metadata in addition to the stored documents. Electron accepts
up to 16 MiB for `list`, `policy-view` and `policy-explain`. Policy
explanations themselves are bounded to 12 MiB. The limits on pending
requests, open reviews and individual mutation batches are independent.

Older daemons refuse to load databases containing more than 256 rules.
Keep a backup before upgrading and use a compatible daemon for recovery
once the inventory crosses that threshold.

## Process targets

For process targets, `target_state: unavailable` means the daemon cannot
currently verify the pinned instance. An enabled, unexpired Block can
still participate when ownership is uncertain. Its reference can have
`active: true` and the direction summary reports `configured: conditional`
without a definitive action. Show the reason and keep application policy
separate. A retired target reports `inactive`.

## Lost replies

On a writable primary endpoint with `mutation-receipts-v1`, supported
mutations accept a unique `mutation_id` of 32 lowercase hex digits. Keep the
same generation and identity for `mutation-status`. Reusing an ID with
different fields conflicts. The daemon bounds receipt capacity and lifetime.
The `once-mutation-receipts-v1` format is specific to one-time decisions.
It uses `once:<request-id>:<action>:<nonce>` with lowercase hex IDs.
See the [supported operations and receipt formats](../internal/daemon/mutation_receipt.go).

A missing or pending receipt is inconclusive. Reload authoritative state
before taking further action. A saved rule, an acknowledged decision,
a submitted kernel verdict and delivery to a receiver are distinct results.
