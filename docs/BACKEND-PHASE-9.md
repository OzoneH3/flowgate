# RC27 backend qualification boundary

**HOLD.** The guest candidate is `ec90939ecbb22c5a984ec308e469295d315b2cd8`.
No change to the installed service or promotion of experimental settings
is authorized by this record.

## Startup under storage pressure

**EN-1 in the original campaign.** If the daemon cannot persist guard ownership metadata
during restore, protection can be degraded with no filtering. In five
isolated trials a blocked application connected in that state. When copying
the controller failed after guard installation, the guard remained and
the application could not connect. A failed Stop can also leave the prior
mode and guard in place.

Commit `1acf11b8` corrects the service warning. Commits `43b93360` and
`aa2a88a8` distinguish uncertain protection, failed cleanup and confirmed
cleanup in the API. The first-write enforcement failure reproduced in all
five trials on each of the four builds. These reporting changes received
separate test coverage and no endurance credit. Check the actual state and
the result of each recovery step.

### Local master follow-up

Starting with `20c6a571`, a guard record write that runs out of data
blocks or quota can store the same JSON in the `user.flowgate.guard`
extended attribute of the private, empty temporary file. FlowGate verifies
the attribute before syncing and renaming the file. The nonce, network
namespace, owner, mode and ruleset checks still apply. A nonempty file
always uses the ordinary JSON path. Do not remove an empty `guard.json`
or copy it without its attributes. Older versions cannot recover this
form of the record. Complete a verified Stop with the current version
before downgrading.

The attribute path requires writable storage, free inodes and user
attributes. On installed systems with the EN-1R correction, if the first
record still cannot be published because of capacity, quota or a
read-only runtime filesystem, the guard can instead use
`/var/lib/flowgate/guard-recovery/<hex network namespace>/guard.json`.
This requires a trusted root-only data directory and durable storage for
the record. A lock on that directory precedes the runtime cleanup lock.
Only guard operations can proceed with the common lock alone when the
runtime lock cannot be created and is verified absent.

The recovery comment selects a single store. A random private token, boot
ID and network namespace bind the initial publication. A successful
installation also verifies the ruleset digest and kernel table handle.
Returning storage never switches an existing guard to another record.
The next new installation prefers runtime storage. A failed final write
still requires the exact-owner, zero-exception rebuild on retry. Do not
discard either record, even when it appears stale.

If both file stores run out of space, inodes or quota, or are read-only,
installed root services can publish the same two-stage proof in the Linux
root user keyring. Rejection of the attribute write after a capacity
failure also qualifies. With no live table, a damaged unused secondary
record is preserved in place and the kernel can hold the new generation.
Directory safety checks and the common data lock still apply.

The user key is directly linked to UID 0's user keyring, with owner-only
permissions and no timer. It is shared across private service sessions.
One slot per boot and network namespace holds a fresh nonce before the
atomic create. The guard verifies the key and link, then records and
checks the installed handle and ruleset digest. A pre-record without a
table can be reused with a new nonce. A pre-record with its matching live
table requires the same atomic rebuild as an interrupted file publication.
No other proof can substitute for the one selected by a live table.
Neither a comment nor a key name authorizes cleanup.

Restart and handover verify that same proof even after capacity returns.
Verified Stop and handover retire the key after deleting the exact guard.
A crash between deletion and unlink can leave a reusable slot. Reboot
clears both the kernel table and key. No installation secret, persistent
migration or running key holder is required.

This last path requires Linux user keys, root access to the user keyring
and available key quota. Unsafe paths, unavailable locks, a foreign table,
denied key operations or failed kernel transactions can prevent protection.
When no proof can be published, new traffic may pass. Loss of proof with a
live table prevents automatic cleanup. Check both unit logs and follow
[local recovery](STANDALONE-RELEASE.md).

One isolated Linux 6.12 guest run at `2e51c70c` filled the runtime tmpfs
before restoring saved protection. The guard survived the subsequent
controller copy failure. None of four new inbound and outbound TCP and
UDP probes arrived. All four arrived before restoration and again
after freeing space and explicitly stopping protection. Restart restored
the saved HTTP allow and block decisions. A single established download
delivered 3.83 MiB/s under a 4 MiB/s limit and 12 MiB/s with the limit
removed. All 448 gaming-style UDP echoes returned in order. This short
virtual-link check excludes live games, physical adapters and rapid
connection turnover. The earlier campaign results remain specific to
their original builds.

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

At 240 Hz, three of ten single-stream trials lost replies. All nine completed
mixed overload cases at width 128 lost gaming traffic and eight lost voice
traffic. Each completed a smaller recovery probe. Recovery of a later probe
cannot erase delivery failures. The tenth case ended early.

In the separate TCP-only series, identical candidate arms delivered 33,280
verified payloads with one setup retransmission. Eleven of 175 scheduled
trials across all arms could not start because the guest disk filled.
The supplemental storage recovery results remain separate.

At 128 Wine sockets, the ordinary build reached full download coverage in only
122 of 158 second-half samples, with 21 expired snapshots across the
full measurement windows. The grouped build performed more work and
missed the aggregate CPU target.

The original eight-wave serial workload reached 122–204 active openings
per second across four layout medians, below the target of 675. Total times
including 47 seconds of intentional waits were 215–325 seconds. One
identical-build control stopped at a connection timeout. Its separate
repeat completed and leaves the original failure unexplained.

The first integrated attempt stopped early. The repeat ran 7,248.821 seconds
across 78 cycles. Its full journals show 189 missing game replies, one
missing voice reply and 77 game reply inversions. The observations cannot
locate the cause of the inversions. Fourteen parallel connection attempts
failed and another 90 slots were never attempted. The primary download
met the application-read screen in all 78 steady windows. During replacement
77 windows exceeded it and one was inconclusive.

The nine-switch shaping profile and the installed host-trial profile have
different runtime settings. No qualification transfers between them.

Keep experimental retry, scheduler variants, grouped Wine verification
and ownership batching out of default activation. A candidate must show
both complete work and acceptable cost. Retain the queue limits, deadlines,
negative controls, failures and explicit outcomes on unsupported kernels.
