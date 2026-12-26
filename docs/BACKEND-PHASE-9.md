# RC27 backend qualification boundary

**HOLD.** The guest candidate is `ec90939ecbb22c5a984ec308e469295d315b2cd8`.
No change to the installed service or promotion of experimental settings
is authorized by this record.

## UDP ordering

Under routed socket authorization, a packet selected for inspection can
be in the output hook before NFQUEUE allocates its identifier. It is
invisible both to userspace and to the queue watermark. This affects
ordinary handoff as well as retry. A quiet interval or an empty queue
cannot establish that all earlier packets have drained.

For an eligible grant, first snapshot the exact closed publication and its
slow counter. The [fence worker](../internal/socketgrant/fence.go) detaches
a batch of references before waiting for a kernel grace period. A
replacement needs another wait. The worker retains no packet payload.
After waiting, check the queue identity and head, pending route work,
publication identity, epoch and deadline again. Only the sampled counter
can be committed. A later slow increment keeps the fast path closed.

The [Linux implementation](../internal/socketgrant/grace_linux.go) depends
on two details of the audited kernel. A successful map-in-map replacement
waits for readers. The netfilter read section spans the hook through
queue processing. Neither timing nor a version string demonstrates those
facts. Check the kernel sources and repeat the controlled interleavings
inside and after the gate on each proposed kernel before considering a
new build. The notes digest cannot attest to live patches, modules or
site-specific hook changes.

Only the tested Debian 6.12.121+deb13-amd64 build is recognized. Other
builds, including the tested CachyOS kernels, retain queue inspection.
Loaded rules and a configured helper do not establish a successful
handoff. Check status and actual publications. A failed barrier stops
new handoffs for the session. Shutdown can wait on an in-flight grace
period. Sustained sends can invalidate successive snapshots and prevent
handoff even on the recognized build.

## Ownership and the shaping interface

A descriptor inventory matching a socket outside the confirmed holder
set vetoes the observation. It never grants authority. A closing process
listing also checks newly visible groups under the original resource and
time budgets. The [holder recheck](../internal/identity/holder_recheck.go)
is shared by packet and shaping discovery. A new holding group, incomplete
closing scan or unresolved conflict prevents proof. Snapshot boundaries
remain for later forks and transfers into already scanned groups. A task
list cannot enumerate references held outside visible descriptor slots.

Keep complete competing-socket discovery, generation checks, credentials,
executable and namespace validation and final policy checks. A socket
with multiple owners cannot use an ordinary application grant, even if
the owners run the same executable. Reviewed temporary access has its own
scope, independent confirmation and unchanged expiry.

The firewall's early Offer nominates work. Before publishing a binding,
shaping must independently establish the socket generation, all relevant
holders, application revision, network namespace, configuration and fresh
deadline. Renewals still require new evidence. A firewall Allow supplies
no renewable shaping authority. Existing sockets after reactivation need
rediscovery. Unbound traffic lacks a guaranteed application cap. Report
default and bypass service, retransmissions and application observations
separately.

## Measurement limits

The dedicated guest with five explicit backend switches ran 7,216 seconds.
It delivered 75,776 TCP payloads and all voice exchanges, but missed 612
of 1,069,969 game sends and recorded 3,263 retransmissions. Mixed traffic
also missed first datagrams. Inspect per-stream observations before
interpreting global publication counts.

Every completed mixed overload case at width 128 lost gaming traffic.
Nine cases completed the recovery probe. The tenth ended early. At 128
Wine sockets, the ordinary build reached full download coverage in only
122 of 158 second-half samples, with 21 expired snapshots across the
full measurement windows. The grouped build performed more work and
missed the aggregate CPU target.

The nine-switch shaping profile and the installed host-trial profile have
different runtime settings. No qualification transfers between them.

Keep experimental retry, scheduler variants, grouped Wine verification
and ownership batching out of default activation. A candidate must show
both complete work and acceptable cost. Retain the queue limits, deadlines,
negative controls, failures and explicit outcomes on unsupported kernels.
