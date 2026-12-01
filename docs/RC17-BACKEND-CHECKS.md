# RC17 backend receiver checks, 2026-12-01

RC17 delivered 1,249 of 1,250 allowed Wine datagrams in the steady window and 1,250 of 1,250 in the burst window. Native traffic saw full delivery in both windows. The blocked executable and the unruled copy of the allowed executable under another Wine prefix delivered zero. In two separate QEMU guests, RC17 enforced both applications' TCP caps across a daemon restart and reversed their relative throughput when the priorities were swapped.

## Matched UDP measurements

The helper used packaged daemons and Wine observers from RC16 (`a0a9faa929c5`) and RC17 (`ce6c54c23595`). Independent SHA-256 checks matched the tested executables to each package's files and manifest. The common fixture checkout supplied the Git source field in both result files. Package hashes in the audit identify the binaries under test.

Each private network/PID namespace ran a 20 packet/s native sender alongside two synthetic Windows senders, using DW-Proton 11.0-15 and 120 unrelated processes. Each Windows sender attempted 1,250 datagrams on a single socket at a nominal 125 packets/s, either evenly spaced or in groups of eight. Round 1 paired allowed Alpha/A with unruled Alpha/B. Round 2 paired blocked Beta/A with unruled Alpha/B. A and B here designate separate Wine prefixes. Each run used matched options and fresh prefixes. Times below are milliseconds for packets actually received.

| Release and load | Allowed Wine received / sent (round 1) | Wine p99 | Native round 1 received / sent, p99 | Native round 2 received / sent, p99 | Daemon CPU seconds / wall seconds, rounds 1 and 2 |
|---|---:|---:|---:|---:|---|
| RC16 steady | 1,250 / 1,250 | 158.962 | 204 / 204, 6.222 | 204 / 204, 3.440 | 26.24 / 10.21, 27.63 / 10.18 |
| RC17 steady | 1,249 / 1,250 | 170.567 | 204 / 204, 6.146 | 204 / 204, 2.736 | 27.59 / 10.19, 27.19 / 10.16 |
| RC16 burst | 1,250 / 1,250 | 90.643 | 201 / 201, 2.164 | 200 / 200, 1.695 | 19.76 / 10.05, 19.10 / 10.02 |
| RC17 burst | 1,250 / 1,250 | 77.450 | 201 / 201, 1.643 | 201 / 201, 1.669 | 18.11 / 10.04, 19.07 / 10.02 |

Every Wine sender reported 1,250 successful sends. RC17 steady sequence 1186 was absent from the receiver. Across the four runs Beta/A delivered 0 of 5,000, and Alpha/B delivered 0 of 10,000. The pending Alpha/B application key differed from both ruled keys in every run. When the fixture changed the active Alpha/A rule to Block, Ask, then Allow, the RC17 receiver counted 0, 0, then 312 packets in each run's 2.5-second windows after a 500 ms settle.

Queue counters below are the outgoing queue's after-minus-before snapshot deltas in each round. They cover all its traffic, including pending and blocked flows. They cannot identify the cause of the one missing Alpha/A datagram. All other queue reason counters had zero delta.

| Release and load | Retention capacity, R1 / R2 | Attribution capacity, R1 / R2 | Fairness displacement, R1 / R2 |
|---|---:|---:|---:|
| RC16 steady | 1,241 / 1,232 | 0 / 15 | 0 / 4 |
| RC17 steady | 1,239 / 1,242 | 1 / 0 | 0 / 0 |
| RC16 burst | 1,244 / 1,244 | 0 / 0 | 0 / 0 |
| RC17 burst | 1,244 / 1,244 | 0 / 0 | 0 / 0 |

The audit used per-token receiver sequences for delivery and matched them to the per-packet Wine latency file. Native window boundaries were reconstructed from the first Wine arrival, reported time since barrier release, the relative barrier file times and recorded round durations. All eight native counts and p99s matched. CPU is the daemon's user and system time over about ten seconds, across threads. Its final tick sample includes the end-of-window API snapshot. These are single runs per release and load on a shared host.

## Competing TCP shaping in RC17

Two native executables each sent and received simultaneously over a private netdevsim link in a KVM guest. Rate measurements used byte counts at the receiving end and four-second windows after settling. The daemon, controller, probe, kernel helper and classifier matched the RC17 package. One guest checked per-application limits, then restarted the daemon against the same settings database and opened fresh sockets.

| Application | Configured upload / download (Mbit/s) | Before restart | After restart |
|---|---:|---:|---:|
| A | 8 / 12 | 7.544 / 11.388 | 7.544 / 11.374 |
| C | 4 / 6 | 3.750 / 5.671 | 3.749 / 5.675 |

The new daemon had a new generation and restored both configurations. The blocked probe delivered 0 of 8 attempts in each phase. Disabling shaping restored the original root qdisc. The egress filter list, IFB list, BPF pin list, ownership journal and shaping worker inventory matched their initial state.

A second guest applied 40 Mbit/s budgets in each direction and swapped High and Low on the same live upload/download connections. High initially won for A at 34.272 / 34.357 Mbit/s against C at 3.769 / 3.772. After the swap, C received 34.067 / 34.236 against A at 3.814 / 3.901. The blocked probe delivered 0 of 8. After disable, the original root qdisc and pre-existing IFB `keep0` were present and FlowGate's IFB, egress filters, pins, ownership journal and workers were absent. This exercises the packaged daemon API with synthetic native TCP traffic inside the guest.

## Allowed traffic outside a shaping rule's zone

A third RC17 guest applied a single 4 Mbit/s upload and 6 Mbit/s download cap to one zone for one permitted native executable. That executable opened TCP connections to both fixture peers and transferred data in both directions concurrently. The fixture mapped the IPv4 peer to Local and the IPv6 peer to Internet. It then moved the cap to Local and opened fresh connections to the same peers. Each value range below spans two settled eight-second receiver windows.

| Only zone with a cap | Capped upload (Mbit/s) | Capped download (Mbit/s) | Other zone upload (Gbit/s) | Other zone download (Gbit/s) |
|---|---:|---:|---:|---:|
| Internet | 3.629–3.630 | 5.556–5.561 | 42.761–43.916 | 23.712–24.083 |
| Local | 3.287–3.623 | 5.402–5.620 | 5.251–5.328 | 5.282–5.340 |

The cap followed the selected zone in both directions. The high out-of-scope rates are payload transferred across a netdevsim link entirely inside one guest. A separate denied executable delivered zero of eight probes in each configuration. The verified receipt includes the single configured cap and application key for each phase, both peers' receiver byte counts and elapsed times, and independent rate calculations.

## Evidence

Local bundle under the shared project: `.workspace/round-dec01/evidence/fg-backend/rc16-17-backend-receipts.tar.gz`. SHA-256: `21217610a938b74a23074c540247c8454e215c8025e294b010b2ee9627fd506a`. It includes receiver records, send traces, queue snapshots, CPU measurements, package identities, guest console logs, rate numerators and denominators, and audit and staging scripts. The original UDP run directories are under `.workspace/rg01`.

Scoped exclusion bundle under the shared project: `.workspace/round-dec01/evidence/fg-backend-scope/rc17-scoped-shaping.tar.gz`. SHA-256: `d64762c356b7dc3ead9981b0caad444d37ffa52b3c582b85b5b3fa451d14dc93`.
