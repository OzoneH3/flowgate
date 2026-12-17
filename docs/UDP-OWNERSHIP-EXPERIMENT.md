# UDP ownership experiment — decision contract at 92a61bec

```
RunConfigured → packetWorkers (endpoint order, original admission budgets)
  → Observe / TryObserve / PrepareUDPBatch → native reuse or full attribution
  → ordinary policy / pending Ask / refusal
  → PreparePhaseA → ordinary receiver check OR independent publication Resolve
  → policy + attachment + deadline recheck → Issue → kernel ticket checks
```

* `cmd/flowgate/serve.go` wraps the Wine observer with `identity.UDPAttributionReuse`.
  `internal/daemon/engine.go` uses one initial observation per frozen UDP batch.
  Unavailable work moves to the bounded census lane, not a missing-owner grant.
  An ordinary native hit requires the same fresh port/cookie and live verified
  process facts. Refresh (10 s) cannot extend the 30 s hard window on its own.
  Shared/ambiguous results do not qualify. Retention and accelerated socket
  grants have independent ordering, policy, generation and retirement checks;
  a temporary release must never populate them.
* `identity.Resolve` verifies network namespace and selected sockets before
  and after `resolveHolderIdentities`. No visible socket has a distinct result.
  For a visible candidate `holderProc.censusBudgetFor` discovers all tables,
  including private workers and foreign-netns holders. Generation, membership,
  table partition, matched descriptor links and per-member inspection are
  separate proofs. `HolderCensus.recheckWith` repeats topology and link checks
  and searches for new groups. `finalizeAttribution` still distinguishes
  changed, incomplete, ambiguous, broker and single verified ownership.
  This is snapshot security: an unchanged topology alone cannot prove no
  same-process FD transfer since the last table observation.
* `identity.reviewObservation` has one narrow inaccessible-table exception;
  linked errors, exhausted limits, failed inspection or failed descriptor
  verification are not temporary permission evidence. `daemon.eligibleMissing`
  excludes applications and runtime/association claims. Ordinary Block/Ask
  and busy states are not interchangeable with unsafe attribution.
* `daemon.PreparePhaseA` requires the original disposition or a reply token,
  current binding and time, then a **new** `identity.Resolve` per publication.
  A late identified sender cannot spend an earlier missing-owner decision.
  Under the engine lock, recheck zone, queue policy epoch and deadline.
  Initial, current and remembered holders can veto, never grant. Replies also
  check the original outgoing direction. `daemon.prepareReceive` and
  `phasea.receiverLive/Permit` retain ordinary receiver and cookie checks.
* `phasea.TemporaryUDP`, `pruneLocked`, `endLocked`, `Issue` and the BPF
  gate remain authoritative for permission and reply identity, session,
  attachment, time, ticket, cookie and direction. No observer state survives
  a resolution or alters attachment suspension, controller independence,
  revocation, restart, admission, acceleration or final verdict ordering.

## Alternatives

Socket cookies, pidfds and start generations protect different objects.
None is a generation of the complete reverse FD graph. A file reference
count includes non-FD references, and CLONE_FILES can introduce a holder
without a file reference increment. Targeting old holders misses SCM_RIGHTS,
duplication into another table, fork, exec, unshare and descriptor replacement.
Syscall/event observation lacks a complete synchronous linearization point
across these transitions, initial synchronization, loss, partial hooks,
namespace boundaries, map exhaustion and restart. No TTL, asynchronous
invalidation, reference-count heuristic or persistent positive index.
Joining an already started scan would predate a later request. Existing
batching already amortizes simultaneous admissions. No publication batching.

## Experimental negative filter

```
fresh task roster → fresh all-files traversal → fresh task roster
  → corroborated single-task negative → recheck topology
  → otherwise existing per-group scan → inspect + recheck
```

Only complete streams may contribute. No positive holder is established by
this filter. A new task, a match, ambiguous topology, a missing capability
or failure falls back to normal verification. All original limits remain.
The traversal is still O(tasks + descriptors) in the kernel. It is a
reduction in individual scans, **not** elimination of global discovery.
The historic 504 process-wide reads outside directional budgets are unassigned.
