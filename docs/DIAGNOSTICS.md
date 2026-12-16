# Troubleshooting FlowGate

## Check the installed service

Run the read-only doctor as your desktop user. The example explicitly
selects the installed primary socket and checks both directions.

```sh
/usr/local/lib/flowgate/current/flowgate doctor --json --profile both \
  --controller-socket /run/flowgate-api/daemon.sock
```

Omit `--json` for text. Use `--profile incoming` to check incoming only.
The [doctor command](../cmd/flowgate/doctor.go) reports findings in its
output. A successful exit can still include a refusal or an incomplete check.
Insufficient privileges can leave checks unresolved. Keep the existing
socket permissions. **Check readiness** runs the live protection checks
before activation.

## Identify a connection

The desktop’s **Analyze connections** panel can recheck unidentified sockets
or watch for ten seconds. For a terminal report use the installed binary.

```sh
/usr/local/lib/flowgate/current/flowgate connection-analyze --watch 10s
```

Omit `--watch` for one recheck. Add `--local-port` with a port number to
narrow the result. The command uses the authenticated observation socket.
A visible holder can explain a socket without supplying enough evidence to
authorize a future connection.

## Common symptoms

| Symptom | First check |
| --- | --- |
| Desktop offline | Compare **Help → About FlowGate** with `/usr/local/lib/flowgate/current/flowgate version`. Inspect `systemctl status flowgate.service` and the configured account. |
| No popup | Open **Pending requests** with `flowgate-ui --show`. Check the deadline, notification settings and [desktop limitations](../electron/PROMPT-PRESENTATION.md). |
| Repeated prompts | Compare request IDs, directions and endpoints. Once can be followed by another request. Check [Wine scope](WINE.md) when applicable. |
| Allowed but no connection | Find the [final verdict](DECISION-LOG.md) for the exact request. Check the receiver and other network controls separately. |
| Traffic rate missing | Check the selected source, collection state and [UDP requirements](DAEMON-UDP.md). |
| Protection cannot start | Read the refusal, desired mode, current mode and cleanup status separately. Confirm local access before retrying. |

An `unsupported_established_tcp` refusal can occur when an established
connection cannot be preserved through activation. Check which connection
is affected. If it is safe to close it, do so and request a fresh check.
For an ownership conflict or incomplete cleanup, preserve the error and
use [managed recovery](STANDALONE-RELEASE.md#recovery-and-removal).

## Protection changed to degraded

Open **Continuous protection** and compare **Requested**, **Actual** and
**Cleanup**. For example, **Requested** can still say `both` after a runtime
check has stopped interception. New connections may be blocked while
existing connections continue. The decision log can stop advancing.

If a runtime firewall inspection failed, record the check name, its detail
and the time before running another check. For example,
`firewall.mark_compatibility` can indicate that FlowGate could not read
the IPv6 routing policy. A failed inspection alone does not establish a
conflicting rule. A later doctor report describes the machine at that
later time.

For an interface or ruleset inspection, a command can exit successfully
while FlowGate is still reading its output. The command and its output
share a two-second deadline, shortened by any earlier caller deadline.
FlowGate requires the complete result and limits combined standard output
and standard error to 1 MiB. A timeout or incomplete result cannot certify
that protection can continue. Keep the inspection error separate from any
packet queue counters recorded at the same time.

If **Cleanup** says `unconfirmed`, keep local access available and follow
the [recovery instructions](STANDALONE-RELEASE.md#recovery-and-removal).

## Queue diagnostics

The toolbar reports queue issues recorded in roughly the last 30 seconds.
**Held packets expired** means a decision came too late for those packets.
The application may need to retry. **Packet hold refused** means the queue
could not keep another packet. **Recent queue issue** appears when the
daemon reports an issue without a specific cause the client can show.

Open the warning to compare the captured counters with the live status.
The live status can recover while the snapshot stays open. Administrators
can inspect `queue_health` for counters and the queue generation.
Rejection counts describe packet attempts. An overflow notification
does not tell you how many packets were lost. Check the log at the time
of the symptom.

### Measuring a slowdown

Use an isolated machine with local recovery access and a separate receiver.
Compare the same paced traffic at idle and under CPU contention. Repeat with
bursts as a separate experiment. Include an explicit Block as a control.
Record sequence numbers at both ends and compare the received payloads.

Start the measured traffic after protection becomes active. After a
monitoring-only control, use fresh connections for both test streams.
For UDP, a new socket can still reuse a flow that the kernel tracked
before activation. Use a fresh source port within the reviewed scope or
wait for the old connection tracking entry to expire. Confirm that the
Block control stops arriving and that the queue sees the new traffic
before interpreting the load results.

Capture the following on a common time base, including a quiet interval
before and after the load.

- Record CPU utilization and `/proc/pressure/cpu`, the exact protection
  state and reason, queue generation and `queue_health` counter deltas.
- For the matching queue number sample `/proc/net/netfilter/nfnetlink_queue`.
  In [Linux 6.12](https://github.com/torvalds/linux/blob/v6.12/net/netfilter/nfnetlink_queue.c)
  column 3 is current depth. Columns 6 and 7 count full-queue drops and
  failures to deliver to userspace respectively. Compare counters within
  one queue lifetime. Sampling can miss short peaks.
- Record the daemon's actual inspection commands and elapsed times, including
  failed checks. In a disposable Linux lab, scheduler fork, exec and exit
  events can identify the daemon's `nft` and `ip` children and bound their
  runtimes. Also check interface and receiver socket drops.

A full queue can lose packets before the daemon sees them. A transition
to degraded protection is a separate observation. Preserve the first
failed check, its timestamp and the independent receiver log.

## Profiling

For sustained CPU load, an authorized administrator can compare a quiet
interval and a busy one with the [bounded daemon profiler](DAEMON-PROFILING.md).
Keep the build and settings fixed and record workload times. Protect the
resulting files and redact private identifiers before sharing.
