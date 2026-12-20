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
fresh outgoing TCP proof. The controller admits up to 64 per application
and 128 total inside the normal pool. These are admission bounds. Slow,
unavailable or ambiguous runtime evidence can reduce actual coverage.
Each renewal still needs a matching process, executable, account, prefix,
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

## Interpreting startup measurements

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

Changing a cap in place avoids replacing the root queue. When shaping
is switched off, a supporting controller withdraws both directions first
and allows queued data a brief drain period. During rapid edits it keeps
the neutral topology for up to 650 ms after withdrawal and class cleanup.
A new enable during that interval must reapply policy and verify bindings.
The final Disabled state requires verified cleanup. Wait for that state
before changing the adapter or other traffic controls.

Installing or detaching root and clsact queues can briefly interrupt
transmission on Linux. For sensitive interactive sessions, prefer editing
a rate in place and avoid switching the entire scheduler on or off.
