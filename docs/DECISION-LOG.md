# Read a firewall decision

Use **Window → Decision log** on the desktop or **4** in the terminal.
Start with the exact request ID when available. Otherwise match the time,
daemon generation, application, direction, protocol and both endpoints.
Retries can have identical addresses and different outcomes.

## Follow one request

1. A **pending** record marks a request awaiting review or an attempted
   hold. Check the verdict to see whether it was actually held.
2. Open the linked **final** result. Read the decision source, action and
   rule ID and version when present. A timeout, policy edit, identity
   change, queue limit or shutdown can end a request.
3. Check the **verdict** separately. An Allow action can coexist with a
   submitted drop. Current Activity shows present policy, which may have
   changed since the attempt.

| Recorded verdict | Meaning |
| --- | --- |
| `held` | Packet retained pending a decision |
| `accept_submitted` or `drop_submitted` | The corresponding kernel verdict call succeeded |
| `submission_failed` | The verdict call failed |
| `deferred` | Handling is deferred to a queue flush or subsequent packets |
| `none` | No packet verdict attached to this record |

Even a submitted accept leaves remote delivery unknown. Verify the receiver
when delivery matters. A **gap** indicates missing history. Aggregated
capacity observations can include repeats of the same flow.

## Storage and access

The installed daemon uses `decisions.db` alongside the rule database.
Recording health and [caller visibility](AUTHORIZATION.md) affect what you
can see. Retention uses a 30-day window and a 20,000-record limit with
incremental pruning. Log entries can contain application identities and
network endpoints. Protect them when sharing diagnostics.

The [API](API.md) reads history with `decision-log` and `decision_query`.
Pages default to 50 records and allow up to 100. Keep cursors with their
log ID. Use `decision-log-get` for a record or `decision-log-outcome` with
the pending record’s `decision_id` to find the corresponding final result.
See the [query fields](../internal/decisionlog/query.go) and
[record types](../internal/decisionlog/record.go).
