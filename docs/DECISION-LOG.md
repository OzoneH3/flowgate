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

## Wine UDP checks

For a restricted-descriptor UDP check, the local API can include
`attribution.wine_udp_check`. Read `stage` and `code` together. For example,
`file_time_at_or_after_cutoff` at `initial_image_proof` means the file’s
modification or metadata change time fell at or after the conservative
process-start cutoff. Both an installation just before launch and a change
during execution can produce this result. The executable needs fresh
verification. After an update finishes, relaunching the program provides
another opportunity to verify it. Missing evidence, an inaccessible file,
a scan limit and an unsupported broker build are separate outcomes.

`elapsed_ms` is the upper edge of a time bucket for this check, capped at
60,000 ms. When available, `broker_sha256` identifies the observed runtime
build. The diagnostic omits filenames and descriptor numbers. Other fields
of the record can still identify the application and endpoints. Even a
`verified` check leaves the final decision and delivery to be checked
separately.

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
