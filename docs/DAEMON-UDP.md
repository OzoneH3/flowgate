# Extended UDP monitoring

Use the desktop’s **UDP** menu to inspect or change collection. The daemon
owns this optional collector. Closing a client leaves it running. Stopping
measurement leaves TCP observation and firewall protection separate. Check
the status after a service restart because the standalone service can restore
collection.

A compatible kernel, BPF support and the matched helper are required.
When collection is unavailable, inspect the reported reason. A UDP socket
can still appear in Activity without a measured rate. A collector warning
is different from a queue drop or a firewall refusal.

## Counters

Upload counts successful send-operation return bytes. Download uses
receive-operation return bytes, excluding peeks and the error queue.
A truncated receive can report fewer bytes than the datagram or its full
length depending on the flags. Batching, offload and missed operations
limit comparisons to packet counts. See the [collector](../collectors/udp)
and [accounting](../internal/accounting/raw_udp.go).

## Controller

With `daemon-udp-monitor-v1`, check `traffic-status` and the current
permissions. A writable authorized controller uses `traffic-start` or
`traffic-stop` with the daemon `generation` and `collector_generation` from
current status. Refresh on a generation conflict. The companion endpoint
cannot change the controller. See the [API](API.md).

## Isolated checks

From a development checkout, `scripts/checks/check-daemon-udp.sh` exercises
the denied-BPF path in disposable namespaces. The separate `--kernel` mode
uses sudo for the isolated kernel test. `--hold` keeps the test daemon
available for a development desktop. Add `--traffic` to run the collector
in that fixture. See the [wrapper](../scripts/checks/check-daemon-udp.sh)
before running a privileged check.
