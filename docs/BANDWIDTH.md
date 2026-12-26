# Checking a bandwidth limit

Select an application in Activity. Check the user, direction, network
scope and units, then save. An administrator can also edit limits in
the terminal. The daemon accepts existing connected sockets without
requiring an application restart. Saving starts reconciliation. A saved
value alone doesn't tell you whether packets have reached the queue.

| State | What to check |
| --- | --- |
| Off | The direction has no limit or shaping has stopped. |
| Applying … | The controller is reconciling the edit or verifying sockets. Traffic may still exceed the limit. |
| Active | All known eligible sockets in this direction and scope were covered at the last fresh check. |
| Idle · | The setting is configured. No eligible connection is currently known. |
| Partial ! | Check the uncovered or unsupported count, then the reason. |
| Unavailable ! | Check the selected adapter, runtime support and whether the setting is saved only. |
| Error ! | Check the controller failure before trying again. |
| Unknown ? | Wait for a fresh observation. Check discovery gaps and unidentified connections if it persists. |

Inspect the direction in the terminal panel, or hover over its Activity
control and open the limit editor in Electron. The **socket** percentage
counts connections. One uncovered connection might carry most of a
download. The Activity traffic measurement and kernel counters do not
provide aligned byte coverage. Bypass throughput is unavailable.
Older daemons can expose saved values without per-direction verification.

**Known sockets** in the terminal inspector and Electron editor details
summarizes the configured directions and priorities. Check each direction
for the actual class rate and missing connections. A shared budget alone
can be running while application classes are idle. A saved priority
requires a budget in that direction before it can affect service.

Administrator clients can read `enforcement.current_state` and
`current_reason` on `upload-status`. Discovering means the initial sweep
or binding publication is pending. Recovering means the daemon is checking
existing infrastructure. Active expires after `valid_for_ms` measured
conservatively from request start. Never promote an absent summary to
Active. The legacy top-level Partial includes the possibility of traffic
before discovery. It can coexist with complete current coverage. A worker
failure invalidates coverage. Resolve the cause and use explicit verified
reconciliation or a supervised daemon restart. There is no automatic
retry of a controller with an unknown fault.

## Scope and units

An application key and user share one aggregate budget across verified
sockets and processes on the selected interface. Upload and download are
independent. Local and Internet ceilings subdivide the all-network
budget. Unclassified traffic uses the all-network setting. A parent
budget can constrain the class further. Priority affects competition
under that budget. Other adapters are outside this scheduler.

One MiB/s is 8,388,608 bit/s or 8.388608 Mbit/s. A class ceiling describes
network traffic. Protocol overhead, scheduler bursts, TCP buffers and
already queued bytes can change application readings. Compare sustained
rates as well as startup. Download shaping requires supported TCP traffic.
Native ownership must be unambiguous. The special Wine path needs its own
fresh outgoing TCP proof. Wine bindings are limited to 64 per application
and 128 total inside the normal pool. These are admission bounds. Slow,
unavailable or ambiguous runtime evidence can reduce actual coverage.
Wine UDP remains unsupported in both directions. The observer can
attribute specific packets on supported runtimes, but cannot independently
recheck all Windows handle owners of a UDP socket for admission and renewal.
Even a connected socket or a previously allowed packet lacks that proof.
Only supported local traffic can use the default network budget.

Each Wine TCP renewal still needs a matching process, executable, account, prefix,
socket and Windows owner before the five-second deadline. Check the
directional state on the actual Wine or Proton runtime before relying on it.
Ambiguous initial ownership does not qualify a socket. Once verified, a
native socket keeps its class across fork, exec or descriptor transfer.
The class follows that socket until close or removal. It does not grant
permissions to a new holder or cover the holder's other sockets. A fresh
socket needs a fresh proof. See [the ownership contract](UPLOAD-SHAPING-API.txt).

## Timing, capacity and recovery

Editing a rate wakes the worker to update an existing class. Enabling
shaping from Off first creates the verified queue hierarchy and download
adapter with durable recovery checkpoints. This can take seconds.
Attribution events can prompt new binding work. Connected socket discovery
also runs about once a second when enabled. Bounded groups of up to 128
drain without a fixed pause between groups. Each binding still needs a
fresh identity, route, generation and socket check. Early bytes can escape.

The controller can start the route batch alongside native ownership
verification. If routing finishes late, a second proof must agree. The daemon
buffers at most 512 nominations. It starts at most four proof groups before
a full status read and stops taking more groups once 40 ms has elapsed.
An individual proof may finish later. An overflow marks discovery incomplete
and relies on a fresh census. Each socket still needs its own live cookie
and exact descriptor check. Opening connections creates no new rate credit.

The controller can maintain 2,048 bindings across up to 16 class nodes.
Each potential application has 64 protected places and there are 1,024
additional shared places. No application may exceed 1,024 sockets.
A zoned application can require four class nodes. Free global slots
may be reserved for another application. A live idle socket keeps its
place so a resumed transfer retains its binding. Closing sockets frees
places during successful maintenance. The next census retries eligible
connections automatically. Never rely on this as a firewall or quota.

The census retains up to 4,096 connected candidates. Listeners and TCP
TIME_WAIT entries no longer use this budget. The current controller checks
again about a second after an incomplete dump. If capacity is exhausted,
a fresh targeted search can still discover native sockets. Its process
and descriptor hints cannot authorize shaping or prove complete coverage.
Unknown remains appropriate until a complete sweep succeeds.

When upload and download run together, reverse TCP acknowledgements,
headers and retransmissions also consume the upload ceiling. The duplex
upload queue allows extra space for packet metadata, bounded to a 64 KiB
floor at most, without increasing the rate or burst budget. Traffic already
in flight or received before a binding can still cause short overshoot.
Changing sockets does not entitle an application to an additional class.
If a warning persists, inspect the connection count, competing limits,
interface and discovery diagnostics. Reducing the number of open sockets
may help. Do not remove foreign queues or recovery files. After a fault,
use the supported disable operation for verified cleanup. Resolve any
reported ownership conflict before re-enabling. Existing five-second
kernel leases expire when renewal stops. This returns traffic to default
shaping and leaves firewall authorization separate.

If the selected adapter disappears, the controller can retire its own
download adapter and pins after checking the boot, namespace, original
name and index absence, journal, kernel object identities and surviving
queue topology. A renamed or reused adapter, changed topology or missing
proof can prevent recovery. Preserve the journal and diagnostic messages
for operator review. Never delete the journal or pinned files by hand.
Verify the selected adapter before enabling again.

## Interpreting historical startup measurements

With an already running 24 MiB/s synthetic download, a disposable Debian
guest running `89df7a12` took 1.36 seconds from submission to observing
164 of 164 covered sockets. The same test took 21.25 seconds on
`b75c7175`. Both settled around 3.82 MiB/s of application data under
a 4 MiB/s network ceiling. The newer run read about 31 MiB before the
first binding observation. That includes buffering and observation delay.
It is not a measured bypass count. Results depend on storage, CPU,
adapter and socket activity.

Changing an existing rate avoids most of the initial setup. After full cleanup,
adding the first limit requires setup again. After an application
restart, traffic can arrive while new sockets are being verified. Use the
directional state and a sustained transfer to check results. A momentary
Unknown at high load means the freshness check could not confirm coverage.


## Download competition and connection changes

An application limit starts with a verified binding. A new TCP connection
can already carry payload while FlowGate checks its holders. Replacing
many sockets can exceed an application limit even when the class counter
tracks that limit accurately. Configure a shared download budget as well
when the total load on the selected interface matters. It covers supported
local traffic during discovery, including exact connected UDP replies.
It cannot cover forwarded traffic, unsupported packet formats or packets
without a matching local socket. Wine UDP still has no application limit.

During upload or download competition each default class can split its guarantee
between two normal-priority FQ-CoDel queues. Both sit under the same HTB
budget. One serves established flows with sustained low demand. This
reduces waiting behind bursts of new traffic. It does not choose a game,
raise application priority, bypass the ceiling or change any firewall rule.
New flows, sudden bursts, an overloaded link, large TSO/GSO packets and a
busy host can still produce jitter. Changing queues can affect ordering.
Qualified flows share a 2 Mbit/s admission clock with an 8 KiB burst per
direction across all CPUs. Excess traffic goes to the ordinary queue
under the same budget. This is a queue selection threshold. Application
ceilings and the parent scheduler still determine the available bandwidth.

Changing a cap in place avoids replacing the root queue. When shaping
is switched off, a supporting controller withdraws both directions first
and allows queued data a brief drain period. During rapid edits it keeps
the neutral topology for up to 650 ms after withdrawal and class cleanup.
A new enable during that interval must reapply policy and verify bindings.
The final Disabled state requires verified cleanup. Wait for that state
before changing the adapter or other traffic controls.

## Attachment and recovery

On capable kernels the native controller worker holds unpinned TCX links.
Both hooks must be free. Attachment uses the observed revisions, and the
worker checks each program, link ID and revision. Closing the worker releases
only those links. Never delete filters by name or remove an ownership journal
to clear an error. On older kernels the existing clsact path is used when
the initial capability query explicitly indicates lack of support.

When TCX and isolated template generation are available, a download-only
policy leaves the physical root alone. The helper creates a temporary IFB
in a fresh, empty network namespace to measure the detailed queue templates.
The real IFB still requires durable intent and exact verification at every
setup step. The first upload class or upload budget installs the physical
scheduler under the same ownership checks. The scheduler stays in place
while other shaping remains enabled. If the private template is unavailable,
the original paired setup supplies the templates. Administrator snapshots
expose `kernel.tcx` and `kernel.upload_deferred` when true.

Linux can briefly deactivate transmit queues during a physical root or
clsact change. Draining queued packets cannot protect a packet arriving
during that interval. For sensitive sessions, configure upload before
starting traffic, edit rates in place, and wait until transfers finish
before removing the last setting. Confirm Disabled and restored topology
before performing unrelated traffic-control work.

## What happens during a live edit

Priority controls how backlogged application classes compete for spare
bandwidth. High, Normal and Low use different byte allowances per service
round. Editing a priority updates that allowance in place. Active priority
means eligible sockets have a scheduled class under a directional budget.
The receiver may see a different proportion because of caps, other active
classes, offloads and protocol overhead. See [traffic priority](TRAFFIC-PRIORITY.txt).

A bulk replacement can still exceed an application cap. The first payload
can arrive before the established socket has a verified owner. The controller
queries the route separately for every socket, normally through RTM_GETROUTE.
Unrecognized replies use the ordinary iproute2 checks. No route response
supplies ownership. Until publication a matching connected flow can use the
existing shared budget, if configured. There is no implicit machine cap.
Known connection coverage has no byte denominator.

During download setup, the attached classifier can observe packet spacing
before redirection begins. That observation does not redirect packets,
identify an application or issue bandwidth credit. It lets an already
sparse flow use the existing bounded allowance when the budget takes effect.
A congested queue can still lose or reorder packets during transitions.

## Automatic worker recovery

A daemon that loses IPC to a ready controller can retry after it confirms
an external SIGKILL. It must reap that process first. The replacement
checks the exact ready generation against the completed journal, boot,
namespace and adapter, then performs normal object and topology validation.
It reads the latest policy and rebuilds bindings from fresh evidence.
Coverage can lapse during this operation. The API exposes `recovering`,
`recovery_attempts`, `recovery_cause` and `failure_age_ms` when available.
The attempt count describes retries since the last reset. Past failures
alone do not change current coverage.

Retries wait 250 and 500 ms. A third failure stops retries. A gap of more
than one minute between crashes resets the counter. Protocol faults,
controller refusals, ambiguous setup and changed ownership require inspection.
Keep the journal, confirm the adapter and other traffic-control owners,
and use verified cleanup before retrying. Never remove a pin by name.

## Interpreting a replacement wave

A rate belongs to an application and user on the selected interface. Each
verified socket selects the same application class for its direction and
scope. Opening a connection does not allocate another rate bucket. New
sockets can still receive data before the independent established-socket
checks finish. A firewall nomination can start work, but cannot select a
class. Existing connections after a disable need discovery again. While
coverage is incomplete the unbound portion can use the configured shared
budget, or the ordinary path when there is no such budget.

To investigate a reported excess, keep these observations separate.

* Measure the receiving application's payload over the entire interval.
  Keep reading during connection establishment. Reads can catch up after
  a pause even if the network rate has been steady.
* Compare TCP receive counters across the same socket generations. Preserve
  the final count of each closed socket. Sender writes can wait in a buffer.
  Retransmissions consume network service without delivering new payload.
* Track the application's actual traffic-control class, its parent and the
  default class independently. A parent counts its children too. The default
  class can contain unrelated traffic. Do not join across a counter reset
  or a recreated device.
* Record the last absent and first present map samples for each new socket.
  A visible entry alone does not establish a classifier hit. Coverage of
  every currently known connection cannot account for earlier bytes.

A cap or priority edit can reuse an existing class. In the default layout,
splitting a class into zones withdraws the affected direction before
changing its queues. Traffic can escape that cap during the change.
TCP retransmission, an expired reporting snapshot and an expired map entry
are three distinct events.

## Reading the coverage report

The administrative report describes known connections. A scoped row stays
Unknown if the application has a verified socket whose zone is undetermined,
unless another problem already requires a more specific warning. The
connection may still have an aggregate application limit. A different
user's socket does not count towards this row. Active can describe all
currently known sockets even when a new one is still being identified.

* `discovery.nominations` counts relevant offers. The pending and bound
  cookie counters include early skips. `exact_duplicates` counts a later,
  more restrictive check in the experimental queue. The counters have
  different decision points. Their sum need not equal nominations.
* `discovery.published` counts acknowledged rows across offers and census
  work, including repeated publications. A batch can have individual
  `failed_rows`. A call without a usable acknowledgement contributes to
  `unconfirmed`, which can include a single rejected request.
* `kernel.new_bindings` counts additions in this controller generation.
  A re-entry counts again. `kernel.expired_bindings` samples expired
  entries at observation time. An expiry and renewal between samples can
  be invisible. An absent field means the count is unavailable.

If a controller stops reading requests, a large scope update can fill the
pipe. The command deadline covers writing and reading together. A policy
has 45 seconds and other requests have 20 seconds. A timeout ends the
controller and requires inspection. Automatic crash recovery excludes
local timeouts. Neither deadline extends the five-second kernel leases.

## Isolated shaping experiments

These options default to off. The installed host trial excludes them.
Results from isolated trials with these options enabled do not describe
the installed application. They provide no additional firewall permission.

* `FLOWGATE_EXPERIMENTAL_SHAPING_ITERATOR=1` requests a kernel-assisted
  holder walk in the independent proof worker. Check the source and table
  counts to distinguish actual use from fallback. Neither the ordinary
  descriptor walk nor the experimental results establish coverage of
  references held only in an io_uring registered file table or in transit
  via SCM_RIGHTS. Those cases remain unqualified.
* `FLOWGATE_EXPERIMENTAL_SHAPING_QUEUE=1` enables conditional suppression
  of duplicate native nominations and a rotating renewal order for Wine.
  It cannot establish eligibility or extend a deadline.

* `FLOWGATE_EXPERIMENTAL_SHAPING_STABLE_LEAVES=1` also requires
  `FLOWGATE_EXPERIMENTAL_SHAPING_RETARGET=1` and support in the kernel
  helper. One application parent and its default leaf persist through a
  change in scope. Extra leaves are prepared before moving selectors.
  Reassigning a selector preserves its existing deadline. A route change,
  first activation or loss of the controller can still interrupt coverage.
  Scoped rates can take time to settle. Queued packets may reorder or be
  discarded when a retired leaf fails to drain. Inspect
  `kernel.service_drain_samples` and `kernel.service_drain_timeouts` for
  evidence of backlog. The samples alone cannot prove delivery.
* The service layout preserves the policy admission limit. It can require
  inspection of 36 classes including the four reserved classes. Its journal
  records the layout for cleanup even with the options off. Complete and
  verify cleanup with a compatible controller before downgrading. Older
  controllers may refuse an otherwise valid tree above 20 classes.
* `FLOWGATE_EXPERIMENTAL_SHAPING_READERS=1` allows one replacement across
  the two read helpers per minute when SIGKILL is observed between commands.
  The replacement uses the same validated executable identity. Iterator
  mode must complete a new handshake. In-flight failures, ambiguous
  responses and kernel worker loss still abort. Check
  `kernel.reader_restarts` and `kernel.last_reader` when available.
