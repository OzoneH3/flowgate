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
