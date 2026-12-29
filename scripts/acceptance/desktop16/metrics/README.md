# Replay desktop evidence

Use Python 3.10+ and existing synthetic lab files. This tool reads JSON Lines offline. It has no desktop, host or guest control operations. Run from this directory in a private test copy.

```bash
python3 -B test_metrics.py
python3 -B analyze.py --out "$D/metrics" \
    --run base-contended "$D/baseprobe/status" "$D/baseprobe/windows" "$D/u8/events.jsonl" \
    --run base-repeat "$D/refseries/status" "$D/refseries/windows" "$D/uref/events.jsonl" \
    --sync base-repeat "$D/ref-sync"
```

Add one `--run LABEL STATUS WINDOWS EVENTS` per arm. Use a unique label and a new output directory. STATUS is observe.py output. WINDOWS accepts workload.py network records or the full sustain.py stream with window, network and checkpoint records. The latter preserves the decision-only windows and distinguishes cleanup, initial idle and recovered idle. EVENTS is client.mjs output. For workloads without sustain.py, an optional `--phase LABEL FILE` adds nonoverlapping guest intervals with fields phase, start, end in epoch seconds. A workload interval takes precedence over an extra phase.

Use `--sync LABEL FILE` with clock probes containing offset and uncertainty in seconds, or `--offset LABEL HOST_MINUS_GUEST` with an estimated constant in seconds. The default assumes the host is 0.55 s ahead of the guest for this lab only. Sync uses the median offset. INPUTS.csv records file digests and probe dispersion. Visibility-to-guest timing stays approximate even with probes.

Open index.html locally. No network resources are required. The report links to the CSVs.

## How to interpret the tables

- RUNS contains source and daemon identities, policy fingerprints, valid API exposure and combined counters. CHECKS flags discontinuities, missing coverage, fresh adverse events and intervals with 10% or greater guest steal. This threshold flags possible contention, without establishing cause. Preserve every run, including failed attempts. Empty cells indicate missing or inapplicable observations.
- GUEST and ELECTRON use successive timestamps. Service CPU includes daemon CPU and may include helpers. One logical core is 100%. The Electron main process and all Tab renderers use cumulative CPU deltas over unchanged PID sets. Renderer RSS sums working sets that may include shared pages. Live heap uses the most recent natural GC. UI latency measures one renderer evaluation. Focus and creation events span all instrumented windows, with no inference about human interaction.
- QUEUES gives fresh counters by queue generation. Aggregate causes across both queues. Read shared admission reasons only from queue 101. Omitted reasons mean zero under this version of the control API. The reasons may overlap. Kernel sequence is progress, never a delivery denominator. Crossing a daemon, policy, queue or clock discontinuity invalidates the interval. Spans over 7.5 s retain deltas with the full denominator and a missing-window flag.
- PHASES uses complete intervals inside planned exposure. Window zero denotes a transition or unassigned interval in the raw tables. RUNS includes valid unassigned intervals. Check duration, recorded seconds and gap fields together. A gap field reports time without coverage by any valid pair. An irregular pair may still cover a span with unknown internal timing. Means are time-weighted. Percentiles use nearest rank on valid per-read values. The Hz field is the configured game setting. Voice, web and turnover have independent rates.
- DELIVERY reconciles UDP offers, unique peer receipts and unique echoes. Missing counts include any sender errors and finite drain effects. MaxGapUS describes observed interarrival gaps. MaxMissing counts consecutive missing sequence numbers including edges. HTTP peer counts are requests handled. Completions require a full response. TCP connect times use successful dials, which can differ in number from requests under multiplexing. Receive, RTT and dial percentiles come directly from each measured chunk. Never pool chunk percentiles.
- VISIBILITY reports states observed on the main BrowserWindow. Hidden does not prove a system tray item was registered. Samples with uncertain transitions remain separate. COOLDOWN compares equal-length tails from the first and final idle phases within the same observed state, using up to 24 samples per side. Inspect unequal exposure, missing records and brief tails before interpreting resource trends.
- Short experiments and one long run cannot establish hardware performance, human perception or commercial application compatibility.
