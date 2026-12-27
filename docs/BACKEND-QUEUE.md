# Packet admission and the UDP ordering barrier

## Which component owns a packet?

The kernel retains the packet until a verdict or queue teardown. Consuming a
notification alone does not return a slot to the 128-packet NFQUEUE. An
unread notification and its kernel packet describe the same work. Charging
a new queue of copied packet IDs as free capacity would hide outstanding work.

```text
NFQUEUE packet and notification
            |
        one callback ---- invalid or no capacity ----> Drop
            |
      parse and order
            |
     charged endpoint FIFO ---- displaced or stopped -> Drop
            |
     active worker and fresh ownership proof
            |
       current policy ---- denied or expired --------> Drop
            |
            +---- Ask ----> bounded retainer ----> Flush checks
            |                    |                     |
            |                  expired                 |
            |                    v                     |
            |                   Drop                   |
            +---- Allow and final validation ---------+
                                                       |
                                  prepare verdict and validate guard
                                                       |
                                      verdict write or safe Drop
```

The diagram shows the attribution path. Existing special packet handling
and conservative unknown-owner processing still apply. The receive callback
owns a submission until acceptance. It can wait until the earlier of the
original deadline and the admission limit. On failure it publishes the
refusal. On success the scheduler tracks the queued or active work. A worker
owns its batch until completion. Only waiting work can be displaced. An Ask
can transfer responsibility for publication to the existing retainer. Any
overlap in the charges during transfer is conservative. Neither queue
stores a second copy of the original packet payload.

* Attribution charges at most 48 packets and 1 MiB. The endpoint and census
  restrictions apply within these totals. The 16 shared slots are included.
* The retainer separately limits total work to 64 packets and 1 MiB and
  enforces flow limits. The queue order ledger cannot grant permission.
* A guarded Allow checks validity again after verdict preparation, including
  on the first write. This covers cancellation during preparation. Retry
  remains limited to the existing retryable write errors and cannot upgrade
  Drop. An unguarded retained Allow uses the independent checks in Flush and
  cannot survive a write retry as Allow. A send and a subsequent policy
  change are separate operations. No cross-kernel transaction is implied.
* Stop cancels further admission, wakes waiters and drains charged work.
  Retained decisions keep their original deadlines. Queue teardown also
  resolves packets whose notifications never reached the callback.

The worker guard compares the event's policy epoch to the current
`QueuePolicyEpoch`. Rule edits, network reclassification and decisions that
save policy can invalidate an unwritten Allow on an unrelated endpoint.
The epoch can veto publication but cannot authorize it. A simple one-time
decision does not itself advance this epoch. The first-write check has no
separate rejection counter, so avoid attributing individual retries to a
concurrent edit from the time of the edit alone.

## Experimental pressure feedback

Default admission still uses the Phase 4 opening scheduler. In an isolated
qualification guest only, starting the daemon with
`FLOWGATE_EXPERIMENTAL_HANDOFF=1` selects pressure feedback for a queue with
a routed ordering barrier. The setting is read when the queue starts. Omit
it for the reference behavior. This is a scheduling experiment and carries
a risk of increasing TCP retries.

```text
UDP route waiting for order confirmation
            |
            v
query owned NFQUEUE outside order and worker locks
            |
            +---- busy at start ----------------> barrier remains closed
            +---- head mismatch ----------------> barrier remains closed
            |          |
            |      occupancy 112..128 and unsigned gap 1..128
            |          |
            |      wake admission, one bounded recovery window
            |          |
            |      outgoing TCP during its initial 20 ms grace
            |          +---- available room ----> normal charged proof
            |          +---- full --------------> explicit refusal
            |
            +---- matching head and idle ----> recheck order under lock
```

A busy route can produce a pressure sample but cannot pass the drain check
on that observation, even if its final packet completes during the read.
The pressure state stores two counters, one flag, one deadline and one
sequence boundary. It retains no packets and starts no goroutines. The
window spans at most the sampled head and 127 following sequence positions,
with unsigned rollover, and expires after 250 ms. Subsequent samples cannot
extend it during that period. Observed catch-up or a missing sample clears
active recovery. Stop prevents admission. There is no promise of continuous
nonblocking reception.
Ordinary endpoint waits, worker stalls and synchronous verdict I/O remain
possible. One worker wakeup cannot make the kernel release a packet.

The sampler runs under the routed kernel mutex and can also run under the
grant store mutex on installation or restriction. Reading procfs can delay
other grant operations. A full retainer and full attribution together
account for 112 kernel packets even before a large unread burst arrives.
The threshold alone cannot distinguish that case from a stalled reader.
Recovery may also outlast a burst if there is no further drain check.
These are reasons to keep the experiment disabled in ordinary builds.

## Reading the evidence

Admin queue health exposes optional fields inside each session's gauges.
Older clients may ignore them.

| Field | Interpretation |
| --- | --- |
| `kernel.sampled_at`, `kernel.packets` | Time and occupied slots in the last successful owned row, sampled approximately once a second. Absence means unavailable. Short peaks can be missed. |
| `kernel.sequence` | Kernel packet sequence, subject to wrap. It does not measure successfully published verdicts. |
| `kernel.queue_drops`, `kernel.user_drops` | Separate kernel counters for queue overflow and notification delivery failure. They are scoped to the live queue. |
| `handoff_recoveries` | Recovery windows started, as a decimal string. Starting a window does not imply successful delivery. |
| `handoff_refusals` | Full-capacity opening refusals in recovery. Already included in global refusals and attribution capacity rejections. Never add them twice. |
| `admission_waits`, `admitted_after_wait` | Waiting and successful admission after waiting. Neither is a loss count. |

The opt-in daemon profile separates callback start intervals, callback
execution, parsing, scheduler lock acquisition and blocked admission.
Intervals include idle periods. Nested stages overlap. A histogram bucket
with index k covers integer microseconds below 2^k, with the final bucket
saturating. A callback timestamp alone cannot recover a packet's kernel
enqueue time. Aggregate counts cannot label individual missing datagrams.

## Ownership boundary

The [shaping contract](OWNERSHIP-SHAPING.md) remains unchanged. The native
batch resolver streams unrelated rows through validation before dropping
their payloads. Both families, all relevant states, independent holder and
socket observations, and current application checks remain required. An
invalid unrelated attribute, interrupted dump or missing family invalidates
the result. Each family and protocol query has its own read deadline.
A dump is subject to concurrent socket changes, including changes behind
the traversal cursor. It is not an atomic system snapshot. The independent
second pass remains essential. Streaming reduces allocation in a proof
operation. It provides no
authority over a subsequent socket generation, no guaranteed first-byte
classification and no renewable [Windows UDP proof](WINE-UDP-SHAPING.md).

## Phase 11 continuous Both mode

When the daemon has the initial opening resolver described below, it
tries a second exclusive binding for TCP. This applies to continuous Both
in the ordinary receiver, outside Phase A and the retry or handoff
experiments. An occupied or unavailable optional queue keeps the existing
single queue rules. Failure of the required binding prevents cutover.
After activation either listener's fatal error cancels the session.
The normal shutdown and guard recovery paths still apply.

The atomic ruleset adds one terminal TCP queue rule in the inspect chain
before the unchanged queue 101 rule. No rule requests bypass. Each binding
has one serial callback and a kernel limit of 128 retained packets, so the
combined kernel ceiling is 256. A TCP wave can occupy only its own queue.
A smaller UDP partition could run out of space just holding pending
decisions. A smaller TCP partition dropped SYNs in the 128-opening test.
The two readers still compete for CPU and the same attribution and Ask
budgets. Overload within either queue can still cause loss.

- Queue 101 owns UDP ordering and the publication fence. Only its packet
  IDs and kernel sample reach that fence. The TCP binding uses queue 102.
- Pending decisions, failures and verdict retries keep the original binding
  because the same packet number can exist on both queues. Each receiver
  has its own capacity notification. A notification grants no admission.
- Outgoing TCP openings on the second queue may hold at most 32 of 48
  attribution slots and two thirds of the byte budget. The callback
  waits for room under the existing deadlines. One of the eight general
  workers remains available for other traffic. First proof pacing can
  lower the normal opening target from seven to five.
- Queue health reports the shared scheduler and pending decision gauges
  once, under 101. Read the live generations separately for kernel samples
  and packet rejection counters. A drop count cannot identify an application.

### Threaded holders

A matching file tag from a live multithreaded leader used to discard
all negative evidence for the group of simultaneous openings. A grouped
outgoing TCP scan now keeps unrelated singleton negatives when complete
task inventories on both sides identify that leader with the same raw
birth and consistent thread counts. Worker tags, incomplete counts and
changes still force fallback. The matched process always receives full
inspection. No inference about shared descriptor tables follows from a
matching leader. The change applies only to initial grouped scans with
the second independent inventory. A solo observation still uses the
original resolver, even when it follows a group withdrawal.

## Phase 10 initial TCP observations

With both development switches unset, the regular daemon can share the
first native observation of simultaneous outgoing TCP attempts. This
requires the verified holder iterator with task roster support in the
initial PID namespace. Each caller needs a current network namespace,
a local port and a live output interface from the queue. The worker
selects this path only when attempting the initial observation. Later
census work, Wine rechecks, interactive decisions and socket grants
retain their independent resolution paths. UDP is unchanged.

The ordinary SYN dispatch target on such queues is seven of eight
general workers. On the single queue the last worker may still be borrowed during a stall.
Queue, per-endpoint and time limits stay fixed. A caller waiting for
the next round occupies its original slot throughout.

The [group protocol](#grouped-tcp-discovery) checks eligibility for
iterator exclusions separately for each member. Any ambiguous target
forces the strict reader for the group. Shared dump errors and exhausted
proof budgets can affect several callers at once. Incomplete evidence
stays incomplete. The ordinary Wine observer can still check a scoped
report against its current saved-choice requirements. The older explicit
grouping experiment keeps its temporary-only unreadable-table restriction.
A denied grouped diagnostic request (for example EPERM) can refuse a
group on a restricted kernel even where a solo full dump might work.
For a guest comparison with independent scans, set
`FLOWGATE_EXPERIMENTAL_OPENINGS=0` before launch.

## Phase 6 development gates

Both switches default to off. Use disposable guests. Each can be selected
independently. The distribution still uses Phase 4 admission.

| Setting at launch | Effective behavior |
| --- | --- |
| `FLOWGATE_EXPERIMENTAL_RECEIVER=1` | Header copies, capacity check before the next netlink read, one immediate admission attempt per callback, and routed handoff pressure feedback even if the Phase 5 variable is unset. |
| `FLOWGATE_EXPERIMENTAL_OPENINGS=1` | Initial PID namespace only. Eligible outgoing queued TCP lookups can share fresh raw discovery. Other cases use independent resolution. |
| Both | In the initial namespace the ordinary SYN dispatch target becomes seven of eight general workers. The existing stall escape, endpoint, census and aggregate limits still apply. In a nested PID namespace only the receiver changes. |

### Reception and lifecycle

```text
128 retained kernel packets at most, including unread notifications
    |
    +-- before read, no job or reservation
    |       |
    |       +-- capacity hint, pressure, stop or timer -> reevaluate or exit
    v
read -> validate prefix and length -> order ledger -> one admission attempt
    |                                                      |
    +-- malformed or refused -> Drop                        v
                                   charged endpoint FIFO -> worker
                                            |                  |
                                            |           fresh evidence
                                            |                  |
                                      displacement          policy
                                            |                  |
                                           Drop         guard or Ask
```

The existing publication and cancellation paths above still apply. A
queued worker job counts against both packet and byte budgets until its
charge is released. Neither a read pause nor a pending group owns an
extra job. Callback-local metadata lives only for the current submission.
An unread notification remains in the original socket buffer. Every
message returned by a read must pass admission individually. A malformed
notification without a packet ID supplies no target for a verdict.
Unresolved kernel work remains subject to teardown.

The receiver checks count, byte headroom and the existing opening
watermark under the scheduler mutex. A coalesced wake conveys no credit.
The receiver rechecks the predicate, with a single 20 ms timer per read
pause. Handoff pressure can end the pause even when all workers are busy.
No delay is added to a packet's authorization deadline. Scheduling can
still overshoot a timer. Reading can stall behind earlier TCP traffic
in the kernel FIFO. Lock acquisition, validation and refusal publication
can also take time. Zero callback admission waits alone cannot establish
independent reception or successful delivery.

The socket adapter preserves the netlink port ID. In the pinned libraries,
receive and verdict sends may hold concurrent read locks. Keep exclusive
`Execute` calls outside the serving loop. A pending writer could otherwise
stall new verdict sends while reception waits for capacity. Recheck this
on dependency upgrades. Cancellation, worker stop, the library's past
read deadline and close all interrupt the pause.

The copy range is 80 bytes, enough for the supported IPv4 options and
fixed TCP header or supported IPv6 transport headers. Unsupported headers
stay unsupported. Linux supplies the original packet length in
[`NFQA_CAP_LEN`](https://github.com/torvalds/linux/blob/master/net/netfilter/nfnetlink_queue.c).
The receiver charges the original packet size and rejects inconsistent
length evidence. Only metadata verdicts are safe with prefix copies.
Never send the prefix back as replacement packet data.

### Grouped TCP discovery

```text
charged worker -> solo leader or wait behind an active scan
                                     |
                       freeze up to eight live callers
                                     |
                 all TCP states, both families, union of ports
                                     |
                   current holder inventory and rechecks
                                     |
                         fresh closing socket dump
                                     |
              per-flow attribution -> separate policy and guard
```

Membership freezes before the first observation. A waiting worker can
withdraw after 20 ms only if the next leader has yet to claim it. A
claimed worker waits for the synchronous scan. No new goroutines or
permission cache are involved. A solitary caller takes the solo path.
A worker retains its own original endpoint, eligibility and deadline.

The filter uses the local port alone. Linux
[validates jumps along the yes chain](https://codebrowser.dev/linux/linux/net/ipv4/inet_diag.c.html#630).
A successful comparison reaches an unconditional jump. A miss reaches
the next comparison or falls past the program. Tests must inspect the
direct dump because comparing final owners alone can hide a rejected
filter. The kernel still traverses population-dependent tables.

Bulk exclusions require positive witnesses for every target, singleton
task inventories bracketing the file walk, and the ordinary visibility
and generation checks. A file tag alone cannot associate a transient
private worker with the correct leader. An uncertain witness invalidates
the shortcut for the entire observation. The complete reader remains
available. No opening evidence becomes a bandwidth binding.

### Interpreting the counters

The receiver gauges `receive_pauses`, `receive_pause_total_ns` and
`receive_pause_max_ns` are per-session cumulative decimal strings for
timed pauses before reads. The profile separates `receive_pause` from
callback admission. Gaps include quiet periods.

The optional fields below live in `holder_enumeration`. They are
process-lifetime counts with independent atomic reads. Zero fields are
omitted. Verify the binary version first. Older versions can omit the
entire capability.

| Fields | Meaning |
| --- | --- |
| `opening_groups`, `opening_members` | Started multi-member groups and total included callers. Solo lookups and withdrawals are outside these counters. |
| `opening_filtered` | Successful decoded filtered dumps, including closing passes. An early return can omit the second pass. |
| `opening_invalid`, `opening_unsupported`, `opening_capacity` | Full-discovery fallback attempts due to EINVAL, unsupported operations or census capacity. These say nothing about fallback success. |

Other diagnostic and decoding errors can end a group without increasing
these dump counts. The fields cannot reconstruct every attempt. For a
quiescent comparison expect at most two filtered dumps per started group.
Record actual activity and reader fallbacks alongside the selected gates.

### Completeness under socket churn

A single-owner result requires agreement across two independently started
receiver observations around the holder census. This applies to grouped
openings and each shaping resolution too. The native proof helper requires a
further independent resolution. A changed candidate fingerprint yields
`socket_changed` and cannot provide fresh proof. A missing required socket
cannot establish ownership or prove that a socket died.

A successful multipart diagnostic dump does not guarantee an atomic snapshot.
Under unrelated UDP churn, two consumers of one raw observation both missed a
live IPv6 socket. An immediate fresh observation saw it. The failing capture
did not record a kernel cursor, so the exact cause remains open. Missing the
same competing receiver in both observations could conceal ambiguity. Never
infer statistical independence from the separate calls.

The paths have different exposure to unrelated rows.

- Single-flow UDP resolution with a concrete port filters by local port in the
  kernel for both families. Outgoing single-flow TCP also has a port filter.
- Grouped openings request the union of TCP local ports in the kernel. A
  rejected filter may trigger full discovery. Incoming TCP uses the full
  census.
- Generic batch discovery reads a full census. The shaping path that produced
  the diagnostic miss requests each relevant protocol and family without a
  kernel port filter, then selects ports while decoding in userspace.

Filtering at the source reduces returned rows. Neither approach guarantees
atomicity. An exact endpoint lookup alone still misses competitors.

## Phase 7 development gates

Ordinary protection still selects Phase 4 admission. The bounded socket
diagnostic decoder now validates the sender, truncation flags, sequence,
message framing, family, interruption flag and final multipart terminator.
A proof caller must discard partial rows on any error. Activity may report
an incomplete sample with an error. The unrestricted legacy socket census
and the Unix broker query use different readers. On Go 1.27 with jsonv2,
nested attribution JSON can stream the same projection used by MarshalJSON.
Permission-target binding still takes place in that shared projection.

| Switch in an isolated guest | Requirements and effect |
| --- | --- |
| `FLOWGATE_EXPERIMENTAL_LANES=1` | Requires the Phase 6 receiver and effective grouped openings in the initial PID namespace. Changes read pacing and selection among ready endpoints. |
| `FLOWGATE_EXPERIMENTAL_CENSUS=1` | Independent of the queue switches. Changes generic Internet socket discovery and shaping batch discovery. |

Omit both switches to roll back the experiments. A requested flag alone
does not demonstrate activation. Check the running executable and helper
hashes, the PID namespace, queue copy range, the session's `mixed_lanes`
gauge, `holder_enumeration.census_enabled`, and the counter deltas below.
A fresh daemon resets its counters.

### Worker selection and read pacing

```text
default      receive -> callback admission wait if needed -> charge or refuse
Phase 6      before read, pace opening bursts from 32 -> immediate submission
Phase 7      before read, borrow to 46                 -> immediate submission
                           |
              full or low byte headroom can still pause the next read
                           |
              handoff pressure, stop, capacity hint or 20 ms timer

charged work -> endpoint FIFO -> choose a ready head -> general worker
                   |                     |                    |
                   |          up to two overtakes             +-> proof lane
                   |          then take oldest head           |
                   +---------- completion or transfer <-------+
```

The two slots at 46 are a pacing threshold. A pressure wake or elapsed
timer can still permit admission through 48. The byte limit, endpoint
limits, census lane and original packet deadlines remain binding. A
pause owns no job, credit, copy or extension of a decision. A train of
pauses may exceed one timer. Notifications still share a kernel FIFO.
The kernel retains at most 128 packets, including those charged to
attribution (48 packets and 1 MiB) and Ask (64 packets and 1 MiB).
A read never releases a packet. There is no second queue or verdict path.

With seven general workers on outgoing TCP and only more openings ready,
the eighth waits even during a stall. A completion, a ready mixed key or
shutdown wakes it. A cold proof still reduces the opening target to five
with timed probes at five and six. A ready UDP head can use the existing
priority turn without a prior completion. Two consecutive overtakes force
a FIFO pick. That pick can occupy the eighth worker with TCP. The reserve
therefore cannot guarantee service time. Dispatch changes neither order
within an endpoint nor the route watch, queue head, idle and under-lock
checks. Policy, generation, guard, retained verdict and retry checks are
unchanged.

`lane_holds` counts evaluations of the hold predicate, including repeat
wakes. `lane_udp_overtakes` counts non-head UDP picks. `lane_fifo_turns`
includes uncontested returns to FIFO after exhausting the allowance.
Zero counters can be absent. Use the activation gauge before interpreting
an omitted counter.

### Independent Internet socket observations

The experimental generic discovery path opens a fresh diagnostic socket
for each family and protocol. A request with no port constraint first
receives a strictly checked NOOP acknowledgement into a 64 KiB buffer.
This can increase the first data batch on the tested guest kernel. A
different kernel may size it differently. An invalid acknowledgement
fails the observation. Concrete single-port requests need no priming.
Outgoing TCP and grouped TCP keep their existing specialized readers.

The shaping batch path shares only a query plan between its two observations.
Up to 64 distinct local ports use a kernel bytecode union. Both families,
all states, wildcard addresses and every eligible holder still matter.
Rows suppressed by the kernel cannot be validated in userspace. Every
returned row must name a requested port. Larger sets select ports during
decoding, validating unrelated rows too. A clean initial EINVAL or
EOPNOTSUPP on the filter can select that same full query with the remaining
time. Malformed replies, partial results and unexpected ports fail closed.
Each observation has one two-second budget across requests and fallback.
Each dump caps retained row data at 3 MiB and rows at floor(3 MiB / 72).
An observed repeat of a known inode or usable cookie invalidates the
observation. Distinct sockets on the same tuple remain distinct.

A successful multipart dump remains eligible under the existing two-pass
contract. The experiment counts it and makes no stronger completeness
claim. Even one data batch can span concurrent changes in separate
buckets. No enumeration proves socket death by absence. In particular
the same competitor could be missed twice. A query plan supplies no
permission, lease or historical owner. Holder discovery, process checks,
the fresh receiver recheck and publication validation still apply.
The binding API and the [Windows UDP limitation](WINE-UDP-SHAPING.md)
remain unchanged.

Use `census_requests` as denominator for `census_failures`. Prime,
capacity, duplicate and filter failures are diagnostic subsets. Never sum
them into the total. `census_primed`, `census_multipart` and
`census_filtered` count successful component dumps, so several can occur
per request. Multipart counts each primed dump with more than one
data-bearing datagram once, before userspace selection. A separate DONE
does not contribute. `census_fallback` counts a switch
from rejected bytecode to a full dump. These counters do not measure silent
omissions. Correlate them with the independent opening and holder counters.

### Reserved mixed dispatch experiment

With the experimental receiver and grouped openings active, setting
`FLOWGATE_EXPERIMENTAL_LANES=reserved` applies the Phase 7 read pacing
and limits outgoing TCP to seven general workers during normal operation.
The remaining worker takes the oldest ready non-opening, including incoming
TCP. An overtake leaves the oldest ready head due for the next unrestricted
turn. Serving the head while restricted does not consume that obligation.
A cold proof target of five does not lower the threshold of seven.

The cost is explicit. Seven stalled openings prevent another opening
from starting until one worker completes or transfers to census.
`lane_reserved_turns` counts restricted dispatches, including a pick
at index zero. It does not measure packet delivery. This mode cannot
bypass unread notifications, create admission credit or release a retained
Ask packet. Shutdown drains without a reservation. The value `1` keeps
the Phase 7 borrowing behavior. Omit the variable to disable both modes.
