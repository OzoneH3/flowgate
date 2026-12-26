# Development handoff for RC27

Use local `master`. Start with `git status --short --branch` and
`git rev-parse HEAD HEAD^{tree}`. Follow [AGENTS.md](../AGENTS.md).
Record commit, tree, build tags, helper and executable SHA-256 for each
qualification. Release approval is separate.

See the [Phase 9 backend qualification boundary](BACKEND-PHASE-9.md)
for packet ordering, holder checks and the scope of the guest measurements.

## Integrated paths

- The standard path includes the queue, receiver and startup work through
  f7a8e9c6, queue diagnostics at 59122048 and Phase 1 holder scans through
  92a61bec. The descriptor iterator still requires a trusted matching helper.
- Phase 2 (3264f17c, 76b3d00a) is **off by default**. For isolated tests
  add the Go build tag `ownershipbatch` to `socketprototype`, rebuild the
  helper, pin its SHA-256 and explicitly configure `--holder-iterator-helper`.
  Verify the task roster capability and successful bulk scans in the run.
  A configured helper alone proves neither. Use the initial PID namespace
  and a single matching UDP socket. See the [decision contract](UDP-OWNERSHIP-EXPERIMENT.md).
- Only fresh complete negative observations can save individual scans.
  d8f60acc restores normal discovery if final roster evidence disappears.
  Keep per-holder generation, descriptor and publication checks, ordinary
  Block and Ask, independent M3 eligibility, Same socket, expiry and End.
  No helper means the existing scanner. Unsupported roster means no bulk
  exclusion. Continue refusing inconclusive ownership where required.
- Wine mapping prechecks, a second pinned server ABI, bounded optional
  diagnostics and bounded process stat reads are integrated. The broader
  Wine prefix discovery experiment (b5ea2142) requires the separate
  `wineprefixprobe` test build tag. A candidate still needs independent
  verification. Neither experimental tag belongs in the default package.

## Evidence still needed before enabling Phase 2

The following data compare 92a61bec and 76b3d00a in earlier disposable
guests. Recheck the integrated revision independently.

- Shared temporarily authorized UDP with helper, five 61-second pairs per
  rate. Receive medians fell from 5.19 to 2.76 ms at 64 Hz, 7.91 to 2.79
  at 144 Hz and 22.93 to 4.06 at 240 Hz. CPU at 144 Hz fell from 154%
  to 95% of one core. All 73,200 replies at 240 Hz and the separate
  24,480 reply follow-up arrived. CPU and tail latency remain concerns.
- Without the helper, 240 Hz losses rose from 2,512 to 4,647 of 73,200.
  Neither direct build executed a bulk scan. Two pairs worsened and three
  improved. One pair contributed 2,353 extra misses. Rebuild both controls
  with identical tools, alternate order, measure scheduling and fallback
  reasons. Explain the disparity with the historical Phase 1 run (16
  helper and 528 direct misses in 87,840 each) before attributing a cause.
- Trace the 8 missing replies among 576 with 24 workers, ordinary bursts
  losing packets from position 33 and zero replies for two ordinary
  same-executable holders. Separate deliberate refusal from unexpected
  loss using fresh independent receivers and terminal reasons.
- Measure full task and descriptor traversals including retries. The
  filter still scans globally. Repeat malformed and incomplete streams,
  task churn, ownership transfers, revocation and unrelated traffic under
  saturation. Preserve conservative fallback and resource limits.

No guest result establishes physical desktop or game compatibility.
