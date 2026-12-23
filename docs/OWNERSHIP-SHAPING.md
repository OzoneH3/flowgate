# Ownership and traffic settings

## Before the handoff

```
inet_diag + holders + optional Windows table
       -> Engine.ObserveResolved -> firewall evaluation -> verdict
             -> Manager.Offer (native nomination only)
Activity + saved firewall inventory -> traffic editor
separate socket census -> native proof or Wine ResolveFresh -> controller
```

The packet observer calls Offer **before** policy evaluation. No verdict is
available to share. A native single-holder observation nominates a cookie.
The controller checks that the socket still belongs to the expected executable.
A server and client holding one Wine descriptor cannot satisfy that native
predicate. Even a verified Windows table result took the separate census path.
Editors could consult saved rule metadata for Wine but had no independent
signal that a live Windows application key was suitable for settings.

## Shared handoff and validation boundary

```
socket + holders + Windows table -> daemon attribution -> firewall only
                       |                  |
              Activity identity       one decision
              (settings key)         /            \
                      |        native hint      fresh established Wine TCP
                      |             |                 |
admin preferences -> manager -> controller proof or checked Wine lease
independent census ----^            |
                         route + generation + topology + class -> map
Activity counters -> accounting and display only
```

Only the daemon can mark the result of a fresh, complete outbound TCP
observation. A dispatch hint, cached opening, reported image, display fallback,
an M3 decision and client JSON cannot carry this authority. The observation
must match the exact socket, UID, namespace, flow, image revision, prefix,
broker generation, sole Windows owner and fingerprint. Consume once. Start
the five-second deadline **before** discovery, never at publication. Recheck
expiry, cookie, descriptor, route, current preferences and topology in the
normal controller path. An opening SYN cannot authorize a future established
socket. Independent discovery and each Wine renewal still need a fresh census.
Keep native socket lifetime distinct from renewable Windows ownership.

The settings identity is weaker. It selects a persisted account, kind, prefix
and executable key, with the current revision checked when selecting a live
target. No socket identity or authorization comes from a setting. A configured
priority only competes in directions with a parent budget. No UDP permission
establishes ongoing Windows handle ownership for a class.

## Eligibility on the experimental controller

| Socket | Upload | Download | Priority |
| --- | --- | --- | --- |
| Native established TCP | Socket cookie | Reverse tuple to local receiver cookie | Either budget |
| Eligible native UDP | Locally generated, verified cookie | Unsupported | Upload budget only |
| Supported Wine or Proton outbound established TCP | Renewable cookie | Same connection's receiver | Either budget |
| Windows UDP, unknown owner, M3-only evidence | Unsupported | Unsupported | Neither |

Priority uses the same class and proof as a limit. High, Normal and Low
compete under the configured directional budget. A zone override otherwise
inherits its parent. Without a budget the preference has no scheduling effect.
A kernel class ceiling includes headers and ACKs. It cannot guarantee payload
throughput. A socket-level class cannot express different simultaneous
destination zones on an unconnected UDP socket. A verified UDP opening or
reply does not establish a renewable Windows handle lease for every datagram.
Read Active as coverage of known eligible connections within the supported
subset only. Check unsupported traffic and stale observations separately.

In Activity choose the verified Windows executable and account, check the
prefix, and use the traffic editor as administrator. A live target needs no
firewall rule. Saved eligible application metadata can also select a target
before launch. Display labels, stale rows and broker process names alone
cannot select a new live target. Preferences use UID, executable path, kind
and prefix. A new process or updated executable needs fresh evidence before
receiving a binding. A different prefix has a different key. The observer
has to support the actual runtime ABI. A reported Windows owner, even when
shown for troubleshooting, may lack corroboration for the settings key.

Each group of up to eight Windows connections freezes its membership before
the two descriptor observations. Runtime evidence and the exact application
must match for each member. Failure to acquire a complete proof cannot renew
a lease. New candidates yield between groups to renewal and configuration.
This reduces repeated Linux enumeration without assuming that one verified
process owns another handle. The 64 per application and 128 global Wine
limits are ceilings. Slow inspection may reduce coverage below them.
When Partial, inspect the reason and compare the number of eligible and
covered sockets. Even one uncovered socket can carry most of the traffic.

## Scope of a native binding proof

The controller's proof worker groups at most 128 nominations. It requests
every state of the protocols in that batch, across IPv4 and IPv6. Each
full dump validates the returned rows before omitting unrelated local
ports from the materialized socket list. A listener, wildcard address,
mapped IPv6 peer or another holder can still prevent a binding.

Between the two independent ownership passes the worker reads each
distinct leader once. Every row must match that observation, including
the process generation, namespaces and executable revision. Failed reads
remain failures for that batch. The observation expires with the request.
The second ownership pass, socket cookie, application checks, route and
topology checks remain required. Generic firewall decisions use their
existing resolver. No firewall verdict is delegated to the scheduler.

The spacing table tracks transient congestion separately by direction.
Upload splitting requires the matching helper and classifier capability.
Without it, the original single upload queue remains in use.
It is an LRU map with 4,096 tuple entries, released with the program.
Only exact local flows already eligible for the aggregate can consult it.
A flow begins in the ordinary queue. Its virtual serialization time at
2 Mbit/s accumulates a bounded debt. A burst above 4 KiB resets a 100 ms
qualification period. A gap of at least one second resets the observation.
These thresholds affect queue choice only. Both default queues have the
same normal borrowing priority and share the original floor. The sparse
queue takes the lesser of half the floor and 2 Mbit/s. If either queue
would fall below the existing minimum floor, the original queue handles
both. Bound application classes are selected first.

## Runtime evidence still needed for Windows UDP

The current shaping interface, `ResolveShapingTCP`, accepts a frozen
group of outbound TCP flows. The daemon orders the renewal round by
application so that interleaved connections can share image and server
inspection inside each group of at most eight. Every socket must still
match its own proof. Changing the sort key cannot authorize a binding.
The controller checks each old deadline again after topology verification.

Packet-specific Windows UDP attribution and denied-packet rechecks cannot
answer who holds every live Windows handle at a later publication or
renewal. Even a connected socket can acquire a second holder without a
change to its cookie or peer. A temporary machine permission says nothing
about that relationship.

A future internal resolver could expose a bounded `ResolveShapingUDP`
operation with the following contract. This is a proposed interface.

* Accept an immutable group of kernel-observed socket identities, including
  namespace, cookie, inode, family, protocol, account, local address and
  connected peer. A client cannot supply or replay these observations.
* Return one ordered result per input. Distinguish exclusive verified owner,
  multiple owners, incomplete evidence, retired socket, stale generation and
  unsupported runtime. Require a supported ABI and a complete inventory of
  current handle holders, including duplicated and inherited handles.
* Bind each positive result to the verified Windows executable and revision,
  prefix identity, UID, server and client process generations, holder set,
  Linux socket evidence and observation start. Check the inventory on both
  sides of resolution. Invalidate changed or incomplete observations.
* Recheck the exact socket at publication and obtain a fresh independent
  proof for every renewal. Reject an expired prior or proposed deadline
  even if verification began in time. Revoke on uncertainty. Never turn
  the diagnostic result into a firewall grant or a reusable client token.

Start with connected unicast upload only after those checks exist. Download
would also need an independently validated inbound socket match through
peer changes and address reuse. Unconnected and multi-peer sockets require
a destination-specific classifier and zone proof. An upload observation
cannot establish that every future datagram has the same owner or peer.

## Isolated bandwidth experiments

The following switches default to off. They are for disposable guests and
are excluded from host trials. None changes firewall admission, the socket
ownership contract, or the five-second maximum lease.

| Switch | Effect when set to 1 | Evidence and limits |
| --- | --- | --- |
| `FLOWGATE_EXPERIMENTAL_SHAPING_ITERATOR` | Negotiate an independent holder iterator for the native proof worker before accepting nominations. | Check `kernel.native_proof_source` and the deltas in `kernel.native_proof_tables`. Readiness alone cannot demonstrate iterator use. |
| `FLOWGATE_EXPERIMENTAL_SHAPING_QUEUE` | Preserve a Wine renewal scheduling cursor through edits. Skip a queued duplicate when fresh native TCP coverage for the same version, endpoints and required classes is already present. | The cursor contains only the last acknowledged application key and cookie. The next group needs current evidence. Zoned, uncertain and Windows nominations still require processing. |
| `FLOWGATE_EXPERIMENTAL_SHAPING_RETARGET` | Change class selections in the existing map without creating bindings or replacing their deadlines. | `kernel.retarget` reports negotiated support. Inspect actual map entries across an edit to verify use. |

The standalone build embeds the digest of the packaged loader in the
probe. The loader must be the trusted sibling of the probe in the flat
backend directory. A separate 250 ms startup exchange carries no socket
evidence. Failure there discards that process and selects the ordinary
proof worker. The existing provider may use its own conservative fallback
during enumeration. A failed proof is never retried with weaker checks.

The class edit helper reads the current value under the controller's
single writer, retains its absolute deadline, and updates only an existing
key. Maintenance and fresh admission have separate publication paths.
An unexpected missing key is a fatal consistency error. Losing the kernel
worker can detach its TCX links immediately. Stop relying on shaping and
inspect the controller error and ownership journal before recovery.
Firewall protection runs independently. No automatic takeover of unknown
objects is permitted.
