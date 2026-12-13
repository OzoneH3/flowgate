# Durable observed usage history

Open **Observed usage → Durable history** in the desktop. Recording is
**off by default**. An administrator can enable machine-wide recording
with 1, 7 or 30 days of retention. The terminal’s **Statistics** tab can
read the available history without changing collection.

Consider other users before enabling this. The private `usage-history.db`
beside `rules.db` includes user IDs, application names, keys, revisions,
measurement sources, intervals and totals. The ledger does not store packet
contents, command lines or socket endpoints. Ordinary users see their own
aggregates. Unattributed data and global storage diagnostics require
administrator access.

## Interpreting a chart

The daemon normally checkpoints sampled deltas every 30 seconds. A new
interval needs a baseline. Recording begins with that interval and cannot
reconstruct earlier traffic. Restarts, missed samples and unavailable sources
can leave gaps. An empty interval cannot prove zero activity. Compare the
same [measurement source](TRAFFIC.md) across the same time range.

Shortening retention prunes older records. Disabling recording leaves
existing history until it expires. Capacity or storage errors can pause
recording while in-memory accounting and protection continue. The
[history store](../internal/accounting/history.go) bounds the database
at 32 MiB plus a separate rollback journal, 128 intervals and 50,000
bucket rows.

## API

With `usage-history-v1`, send `usage-history` with the current generation
and `history_query`. Choose `1h`, `24h`, `7d` or `30d` and one source,
`tcp-transport-payload` or `udp-api-reported`. An optional `entry_id`
selects a recorded identity.

The writable primary administrator can use `usage-history-configure` with
the current generation and `history_options` containing `enabled`,
`retention_days` and `expected_revision`. Check the returned settings.
After an uncertain reply, refresh the revision before making another change.
