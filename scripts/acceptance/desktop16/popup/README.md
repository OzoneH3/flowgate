# Automated permission popup qualification

This driver runs the extracted production Electron app and its real main process, preload,
IPC serialization and renderer. Two **synthetic** Unix peers supply observer and
controller replies. The simulated controller accepts only the caller's explicitly
declared snapshot, records every submission, and never opens a FlowGate socket.
This proves what the GUI submits, displays and stages. Use the independent
guest receiver harness for ownership, service behavior, actual blocking, delivery,
session lifetime and persistence.

## Requirements and replay

Use Bash, Node with Playwright Core as shipped by the project's Electron test
dependencies, bubblewrap, D-Bus, virtual KWin with qdbus6 and a working graphics
render node. Python 3.10+ and FFmpeg with libx264 handle reporting and optional clips.
The run script requires an extracted private release inside the repository's
`.workspace`, with `gui/runtime/electron`, `gui/electron/` and
`gui/matched-manifest.json`. Check the package against the release manifest first.
Set `PACKAGE`, `DEPS` and `OUTPUT` to absolute paths for the package root,
Electron node_modules and a new private output folder under `.workspace`.
Choose `legacy` for pre-group clients, `group` for group-only revisions or `session`
for revisions also supporting process lifetimes. Use the CPU reservation allocated to
the test, one run at a time.

```bash
P=scripts/acceptance/desktop16/popup
node --test "$P/fixture.test.mjs"
bash "$P/run.sh" "$PACKAGE" "$DEPS" "$OUTPUT" session
python3 "$P/report.py" "$OUTPUT" --csv "$OUTPUT/replay.csv" --movie
```

Append case names to the run command to limit the campaign, e.g.
`queued storm retry-50 repeat-enter change-during-press`. Include `queued` when
rendering a movie. A successful role expectation can include adverse behavior.
For example, the legacy case **requires** eight manual-equivalent actions on
eight existing eligible requests and a separate action on a fresh ninth.
A grouped client must issue one exact Block once command, then independently
answer the fresh request. The unit tests check the harness itself.

Optional environment variables extend the matrix with synthetic backend test
captures only. Never pass real administrative lists.

- `SYNTHETIC_LIST` selects the backend's eight-member plus unrelated request
  JSON list. Review timestamps and ordering are projected onto the runtime
  clock. The issued token and IDs are retained while replies are simulated.
- `SYNTHETIC_SESSIONS` selects the B0 synthetic backend session capture directory
  with `allow` and `block` records 15, 16, 19, 21 and 24. The run selects the two
  pending events, adjusts review times, representative order and generation, and
  supplies an opposite-action preview for paired review. It checks submitted
  confirmation and revocation fields against those recorded by the backend.
  These captures belong to their original backend build, regardless of which
  renderer replays them. An equivalent projection from isolated guest responses
  must identify synthetic request envelopes and excluded members explicitly.
  Preserve the source hashes and normalization steps next to the run.

## Boundaries and interpretation

Each run creates a private home, controller, D-Bus session and Wayland display
inside isolated network, process and IPC namespaces. The host desktop, session
bus, daemon, devices for input and external network are unavailable. GPU render
nodes, read-only system libraries and system configuration are available.
The passive KWin script observes only that private compositor. Chromium sandboxing
stays enabled. D-Bus, KWin and Electron exit with the bubblewrap namespace or
its bounded timeout. Use the logs for diagnosis if the compositor fails.
A surface screenshot without native confirmation is insufficient.

- `events.jsonl` holds timed inputs, controller requests, review states, frames and
  native transitions. `cases.jsonl` holds scripted expectations. The campaign
  exits nonzero after failures and preserves intermediate evidence.
- `queued` drains the initial backlog. `size-N` submits **one** action and
  leaves any remainder pending for reset by the fixture. The 256-row bound
  tests the protocol and GUI only. Sizes do not establish live admission limits.
  `interleaved` gives one visual group to eight offered IDs and fifteen other
  requests spanning ownership, revision, process, direction, protocol, port,
  address, Wine prefix, rule and zone variants.
- `retry-N` injects one distinct new request N milliseconds after the mock
  controller receives a Block once. Each independent pair measures actual
  injection delay and time to the next enabled card. `storm` sends ten fresh
  attempts 50 ms apart. Retries are new IDs. They must never be silently
  decided. `arrival`, `partial`, `disconnect` and `stale` model a late arrival,
  skipped member, missing acknowledgement and explicit rejection.
- The script records keyboard, pointer, held-input, dismissal, native close
  and manual-equivalent reopening paths. Playwright delivers input to
  the page and does not establish physical game focus or compositor behavior
  on the user's display. Count KWin activations separately from reveals,
  navigations, BrowserWindow focus and renderer focus. A warm surface can
  be revealed repeatedly without another foreground activation.
- CSV `actions` counts logged high-level gestures, excluding setup such as
  opening a selector or choosing an inventory tab. `writes` includes rejected
  attempts and revocations. Dispatch runs from the Playwright call to observed
  controller request, including actionability waits. It excludes validation,
  network delivery and persistence. Unsampled values remain blank.
- The initial enabled-card check records monotonic elapsed time. It flags waits
  of 5.5 seconds or longer and stops waiting at 12 seconds. This diagnostic
  ceiling does not extend the permission deadline. When the driver is pinned
  to one CPU, per-case boundaries also sample that CPU's cumulative scheduler
  ticks. Busy percentage excludes idle and I/O wait and includes other jobs.
  It cannot be interpreted as Electron CPU or time stolen from the renderer.
- The optional movie samples the renderer surface at best effort. A warm
  surface can retain its image while KWin hides it. Consult the private KWin
  transition log for visibility. Recording gaps and IPC warnings are separate
  observations and need review even when the expected decision count passes.
- To recount existing evidence, omit `--movie` and pass one or more run
  directories followed by `--csv` and a fresh destination. The replay checks
  queued IDs, writes, card loads and retry ordering against the event stream.
  Treat test output as private and omit generated homes, caches and runtime
  sockets from any evidence bundle.

## Scope controls on the popup

For builds that expose matching directly on the prompt, use the `scope` role.
This includes the session suite. Four extra checks record the active fieldset,
field values, keyboard focusability, center hit tests and action geometry.
Run `scope-switch scope-next-request scope-remember-wire scope-press-change`
to isolate these four cases. Changing a duration alone must never submit a
decision. A wider process match must never silently become the default for
another request or a saved rule. A pointer held while Playwright changes an
address selection must not confirm that changed review. A subsequent explicit
keyboard action must submit the reviewed match exactly once. The receiver
and real policy effects are outside this fixture.

The offline report checks the active fieldset, preview shape and action order
against the event stream. Include `queued` alongside `scope-switch` for
`--movie` to write both popup.mp4 and scope.mp4.

Use the `short` role without case names to constrain virtual KWin to
960×540 with Chromium at 200%. The driver checks the duration selector
and both action centers at each duration, then follows Tab to the process
service selector or remembered expiry and checks the footer again. Review
scroll offsets, clipping and rendered footage separately from reachability.

Run `python3 -B short_report.py "$OUTPUT"` to replay the short role.
The check correlates ten renderer and native-window samples with the
latest passive KWin event for the popup, and rejects hidden or off-screen
samples. A native UNCONFIRMED followed by RESIZED can show settled
visibility while still failing the full campaign's initial placement gate.
Always report the three compositor markers separately. A CSS hit test
alone cannot reveal whether a tooltip obscured another control.
