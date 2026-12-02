# FlowGate project audit and roadmap

22 November 2026 · Source reviewed at `6df60ab3dab378899ce1323cf34103b2deb78071`

RC17 follow-up (1 December 2026). Ten API profiles passed the process Block
receiver case. Xubuntu’s unrelated zone Allow preview refusal and rerun are
recorded separately. RC16 decision 204 remains historically unexplained.
The table below describes the 22 November audit. [RC17 results](COMPATIBILITY.md)

### December verification

The numbered RC17 archive shipped Electron 44.11.5. On Debian 13.7 the
RC8 → RC17 upgrade restored both protection directions and preserved the
tested Block. The receiver counted zero matching TCP deliveries. The UDP
fixture counted twelve requests and twelve replies with matching payload
counters. Rollback restored RC8 in Monitoring. The separate reverse-mount
test verified collector cleanup after SIGKILL and SIGTERM.

The follow-up checkout provides `make ci` for the standalone, focused Go
and Electron checks. It packages Go and collector notices. Project-wide
licensing remains a maintainer decision. The measured native/Wine UDP and
experimental shaping results include receiver counts, tail latency, CPU,
exclusions and recovery. [Backend measurements](RC17-BACKEND-CHECKS.md)

## Audit findings

| Area | Observed state | Work to close |
| --- | --- | --- |
| Release integrity | Standalone packages carry source and version metadata, pin helper bytes, and have separate archive and installer receipts. The reviewed `8338adf2` archive passed the Debian 13.7 upgrade from RC8, UDP accounting on stock `/run` with `noexec`, collector start and cleanup on the reverse mount layout, and rollback. COSMIC run `063496d36be5` passed Next and Allow once on those exact bytes. | Keep those receipts as a baseline. Record candidate SHA, asset hashes, runner SHA, profile, scenario, and run outcome together for the next release. [Release procedure](STANDALONE-RELEASE.md#maintainer-release-handoff) |
| Shipped runtime | Both retained archives, `8338adf2` and `6df60ab3`, contain Electron `44.9.0`. npm reports the upstream eMudhra certificate advisory, fixed in the 44.x line at `44.9.1`. The advisory requires an interceptable TLS connection. FlowGate-specific exposure remains unverified. | Move to a patched runtime and check the runtime actually shipped in the new archive. [Electron advisory](https://github.com/electron/electron/security/advisories/GHSA-jr5w-w6x2-84p9) |
| Desktop confidence | `6df60ab3` fits the action rows in an 848×480 native Wayland fixture and passed a synthetic Pending-to-Decision-Log journey on KWin. Archived runs show GNOME footer clipping or movement, and some lab attempts stopped on ambiguous request or control selection. | Verify the candidate on the stock guest profiles. Record product layout failures, verifier stops, and terminal receiver results distinctly. [Compatibility record](COMPATIBILITY.md) |
| Policy and attribution | Rules use executable, user, direction, and supported runtime/prefix evidence. Ambiguous holders remain explicit. Established TCP disconnect is limited to a newly winning Block on an eligible socket. Prior Wine UDP receiver measurements still show loss under concurrent flows or overload. | Preserve these boundaries and measure current throughput with receiver counts and queue/attribution counters on the same workload. [Attribution](ATTRIBUTION.md) · [Established TCP control](ESTABLISHED-TCP-CONTROL.md) · [UDP capacity evidence](UDP-ATTRIBUTION-CAPACITY.md) |
| Test and distribution maintenance | Local checks passed at the reviewed checkout. `make check` covers 32 installer, freshness and version tests. The Electron build and 457 unit tests passed, as did focused Go packages for the CLI, daemon, readiness, policy, store, UDP collector, firewall and accounting. The snapshot has no tracked CI workflow or project-level license file. The font has a separate tracked license. | Add a versioned check entry point for routine development. Record the maintainer’s licensing decision and review notices for the shipped payload before wider distribution. [Make targets](../Makefile) · [Electron checks](../electron/package.json) · [Font license](../electron/assets/fonts/LICENSE-Selawik-OFL.txt) |

## Roadmap

### Permission review on Wayland

Automatic RC17 permission windows interrupted typing on stock Fedora GNOME,
Pop!_OS COSMIC and CachyOS Hyprland. Development build `2cd1d6a2` uses a
desktop notification on native Wayland without the KWin placement hook.
In native checks on all three desktops, typing continued in the editor and a
deliberate notification click opened the exact request. Window placement
remains compositor-controlled. The qualification steps below originated in
the November audit and apply again when new numbered bytes are built.
[December desktop results](COMPATIBILITY.md#development-build-2cd1d6a2--1-december-2026)

RC20 closed the Fedora GNOME and Pop!_OS COSMIC investigation. Neither
stock compositor automatically placed the interactive review in the bottom
right or kept it above a refocused editor. Per-window compositor controls
did both on each desktop. Notification arrival preserved typing, and the
installed launcher provided a keyboard route to Pending. A separate
COSMIC layer-shell experiment positioned a noninteractive copy.
[Placement and operator routes](COMPATIBILITY.md)

Hold the numbered RC20 archive. Source changes after RC20 correct a
duplicate X11 instance across equivalent display names and a disappearing
KWin review when terminal request metadata arrives late. The next numbered
archive must include and qualify those changes. The per-state report
records the original matrix and same-byte repeats.
[RC20 desktop qualification](RC20-DESKTOP-QUALIFICATION.md)

The RC21 follow-up verified both stock and optional permission-window routes
with live traffic. GNOME's opt-in Shell extension uses the existing Electron
window. COSMIC's opt-in layer helper hosts the original review renderer in a
second web engine. Both optional components require a separate maintenance
and distribution decision. Stock notification review, Pending and the manual
window controls remain available. RC21 also verified the two presentation
fixes that kept RC20 on hold. [RC21 qualification](RC21-DESKTOP-QUALIFICATION.md)

### RC23 audit follow-up

RC23 qualified the compact stock review on Fedora GNOME and COSMIC,
request-scoped desktop IPC and one-shot receipt recovery. The installed
upgrade checks now include RC20→RC21, RC21→RC23, RC22→RC23 and interruptions
on either side of the durable snapshot. A successful rollback retained the
newest compatible rule and required explicit re-arm. One earlier RC22
refusal reported Monitoring without enough evidence to explain why.
Preserve operator intent and capture active hooks, receiver counts and
persistent intent whenever a refusal changes the displayed protection mode.

The maintainer decision covers first-party source, binaries, installer and
artwork, redistribution authority, and delivery of notices and corresponding
source. Stock GNOME and COSMIC qualification uses the shipped notification
and Pending routes. Keep GNOME Shell window identity and the COSMIC helper’s
successor-request handoff as separate prerequisites for adopting either
optional integration. Matched-load UDP performance, broader shaping and
NetLimiter parity remain open. [RC23 evidence](../.workspace/rc23/REPORT.md)
· [Distribution decision packet](../.workspace/rc23/distribution/DECISION.md)

### RC24 follow-up

RC24 keeps managed background startup hidden on Fedora without a tray host.
Stock application search raises the original process. The refused-upgrade
comparison measured persisted intent, active hooks and new receiver traffic
through a collector change, deliberate Stop and re-arm. If a refusal reports
an unexpected mode, capture the protection request IDs and intent-write
timeline before re-arming. The operator can verify enforcement with a fresh
blocked connection and an independent allowed control.

For Ubuntu keyboard tray access, record the first failed transition alongside
completed trials. The installed launcher has separate physical keyboard
evidence. The rights holder still needs to record the first-party terms and
source and notice delivery choice for these bytes.

Stable performance work should set loss, latency and service CPU budgets
before testing representative Proton workloads. Direct-Wine matched
trials at nominal 125 packets/s lost 7/1,250 allowed datagrams steady
and 21/1,250 in bursts. At 25/s the two trials delivered all allowed
datagrams with a 176–209 ms protected p99. A per-sequence diagnostic
needs the tuple, queue ID, submitted verdict and receiver observation.
[Qualification](../.workspace/rc24/REPORT.md) · [Decision packet](../.workspace/rc24/distribution/DECISION.md)

### P0 · Qualify the next release

1. **Patch Electron and select one candidate.** Update the lockfile to a patched
   version, build from a clean commit, verify the packaged runtime version, and
   retain the archive, installer and both SHA-256 receipts. Re-run the dependency
   advisory check. Finish when the candidate carries the same version and source
   in its manifest, CLI, installed path and About view. Record project licensing
   and shipped notices in the release checklist.
2. **Re-run the installer and policy gates on those bytes.** Use the committed
   Debian lifecycle and capture the install, upgrade and rollback identities.
   Require automatic restoration of both protection directions, unchanged saved
   Block ID/version and zero matching TCP deliveries. Recheck both mount layouts
   and anonymous helper cleanup after forced and clean exits. Require the 12 UDP
   requests and 12 echoes to match the probe’s expected 14,400 uploaded and 4,800
   downloaded payload bytes. [Debian lifecycle fixture](../scripts/acceptance/standalone-lifecycle/README.md)
3. **Close the native desktop gaps.** Run the chosen archive first on COSMIC and
   a short GNOME output, then on KDE and Hyprland where recent fixtures stopped.
   Confirm the footer stays reachable during handoff. Require the exact request
   and both endpoints before clicking, one enabled Once action, a linked final
   decision, unchanged saved rules, and the expected terminal delivery count
   with the competitor still pending at zero. Exercise keyboard focus and the
   Pending → Decision Log journey. Report results by candidate and profile. [Desktop pass criteria](COMPATIBILITY.md#what-counts-as-a-desktop-pass)

### P1 · Make regression checks repeatable

- **Add a clean, unprivileged check job.** Run the standalone checks, focused Go
  tests and Electron build/tests from a single documented entry point. Record
  toolchain versions and keep dependency advisory results with the package
  evidence. Keep native/kernel and VM checks in the guarded lab workflow.
- **Give operator docs one current release record.** Refresh the README and
  compatibility matrix from the selected manifest and verified runs. Put older
  deployment and profiling results behind their historical links. Keep the
  standalone workflow prominent and document the pinned checkout workflow for
  developer use. [Status](STATUS.md) · [Developer deployment](DAILY-DEPLOYMENT.md)
- **Reduce desktop verifier ambiguity.** Replay stale geometry, same-app
  different-dial, and ambiguous rule-control cases before sending input. Use the
  selected rule ID, version and scope to verify edits and deletion. Promote a
  fixture result to the compatibility record after a matching native run.

### P2 · Measure before widening coverage

- **Profile native and supported Wine UDP under load.** Compare a pinned baseline
  and candidate with the same steady and burst workloads. Record allowed
  delivery, tail latency, CPU and the reason counters for queue or attribution
  loss. Require zero delivery for denied probes and negative checks across two
  Windows executables and two prefixes. Keep inconclusive ownership explicit.
  [UDP capacity method](UDP-ATTRIBUTION-CAPACITY.md) · [Wine support](WINE.md)
- **Keep traffic shaping experimental until recovery and coverage are measured.**
  Exercise eligible upload and download sockets separately, scoped exclusions,
  competing traffic, service restart, and owned-state cleanup. Keep observed
  usage separate from delivery and billable totals. Defer quotas and schedules
  until there is a defined accounting and restart contract. [Shaping coverage](ZONE-SHAPING.txt) · [Usage history](USAGE-HISTORY.md)

Audit scope includes repository inspection, local build and test results, both
retained archive receipts, and earlier lab evidence. Fresh guest runs and a
full security review of the daemon and its dependencies remain outside this audit.
