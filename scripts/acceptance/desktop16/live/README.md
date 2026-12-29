# Isolated Electron and receiver checks

Use a disposable FlowGate measurement guest only. These tests seed real rules and make real decisions inside it. The guest has no path to a physical network. Its private SSH stream is the only control link. Do not mount a host service socket. There is no host installation step.

1. In a private build copy run `python3 -B test_guest.py` and `go test ./traffic/*.go`. Build the static workload with `CGO_ENABLED=0 go build -trimpath -o peer ./traffic/main.go`.
2. Use the measurement KVM with the hostname, account, home directory and NIC checked by guest.py. Create an isolated guest veth named fgdesk paired to fgpeer in the far network namespace. The addresses are 10.79.0.1/24 and fd79::1/64 on fgdesk, 10.79.0.2/24, 10.79.0.3/24 and fd79::2/64 on fgpeer. Bring both ends and the remote loopback up. The workload never resolves an Internet name.
3. Put the Python files and peer executable in /home/lab/bench. Copy peer to a separate file for each name in workload.ROLES. Install the pinned package in the guest and verify Both. Run as the enrolled administrator lab. The Python driver remains outside the allowed workload rule set.
4. Forward only the guest control and monitor Unix sockets to a private directory at `$D/bridge/{control,observer}`. Set D to the private workspace, X to the project root, S to this directory and PLAYWRIGHT_MODULES to the directory containing playwright-core. Extract an unmodified standalone bundle into D/base, D/grouped or D/candidate. Run `bash "$S/ui" base run1` from the workstation. The adapter starts a private Wayland compositor and bus, with a bound render device and Chromium sandbox. The render device list in ui is specific to the qualification machine. It uses no existing login session. Wait for run1/ready.
5. For a live single-action reference write `45028 single` to run1/target, then run `python3 -Bu challenge.py single 45028` **in the guest bench directory**. Use `group` at both ends and an unused lab port for a group-capable build. Require the verified record and inspect events.jsonl for exactly eight versus one click and no errors. The last two permitted controls are answered by guest API. Use `python3 -Bu retry.py 45031` with the target file removed for independent policy offsets from the first Once response. Click pacing is deliberate.
6. In a clean guest, run `python3 -Bu workload.py seed` once. Run `python3 -Bu observe.py 180 finish` in parallel with e.g. `python3 -Bu workload.py mixed 144 60`. Create finish to end sampling. A separate far receiver reports unique UDP IDs and HTTP request counts. The sender reports echoes and full HTTP bodies. UDP receive and RTT times share the guest clock. TCP times measure connect, without the HTTP transfer. Only compare matching roles and rates. MaxGapUS describes observed interarrival gaps. Leading and trailing misses are covered separately by MaxMissing.
7. Write visible, tray or minimized to run1/mode. Observe the actual visible/minimized and focus events. Write run1/stop by creating an empty file, wait for exit and power down the disposable guest. Retain all errors. A stale or visible card is not an implicit authorization.

Run the fixture and the live paths separately. Never infer delivery from an API acknowledgment. See ACCEPTANCE.md for scope and failure criteria.

## Process permission tests

Build player independently with `CGO_ENABLED=0 go build -trimpath -o player ./player/main.go` and place it in the guest bench directory. Leave player subject to Ask. Run the offline receipt checks with `python3 -B test_sessions.py`. Never use the session harness to change a real policy.

For a real UI confirmation, write `45204 session allow current-current` to the UI target file. Run `python3 -Bu sessions.py 45204 allow current-current gui full` in the guest. Use a fresh destination port for each scenario. Keep both arguments in each of the following pairs aligned.

* Use allow or block, with current-current, current-any, any-current or any-any for remote address and service. Only one verified process qualifies. A visual group does not define that permission.
* Select gui for a single Electron action or ipc for the preview and confirmation calls. The full plan adds a 64, 144 and 240 Hz stream and 500 new source sockets in a rolling window of 32. The receiver checks the exact packet ID and tuple, and a permitted control must reach that receiver. The actor never receives UDP replies. This isolates fresh outgoing authorization from established return traffic.
* retry exercises an existing and a fresh port at each offset from the end of the initial receiver check. Use `python3 -Bu retry.py 45240 group` to measure separate Once offsets from the IPC response. These timing origins differ.
* revoke uses the API. For end, replace the target file with `end 45204` when the end-requested event arrives. crash leaves the launcher and sibling running. cycle exercises normal exit. In every case the second invocation needs a fresh decision.
* Run `python3 -Bu groups.py` in a quiet guest to check grouped responses across the retained-packet budget. Do not equate packet holding capacity with the size of the API member list.

## Sustained campaign

Use the qualification lab's guarded `./guest` adapter in D. It takes one shell command for the private guest, forwards stdout and returns its exit code. This adapter and the matching KVM startup, timeout and teardown recipes travel in the private evidence kit. Start the UI as above with no target file. From D run `python3 -B "$S/collect.py" pilotdata run1 pilot`. Require the complete marker, empty diagnostics and all nine phases before using another clean guest and display for `python3 -B "$S/collect.py" exposure stay four-hours`. Use a detached bounded supervisor with an independent guest lifetime and shutdown trap. Never resume in place or aggregate interrupted attempts silently.

The full driver assigns 48 five-minute blocks, 120 lifecycle checks and rotates window states. The pilot compresses phases and does not qualify duration or state coverage. The sustained driver uses IPC for permission decisions while Electron observes. Review the heartbeat and popup events independently. Each checkpoint is flushed to disk. The complete marker confirms collection only. Review errors, generations, queue counters, exact receipts, UI state, effective visibility and comparable idle windows before judging reliability.

## Gesture and evidence checks

Use a fresh destination and run directory for each gesture check. The private lab's `guard` driver writes `45402 gesture` to target and runs `python3 -Bu challenge.py gesture 45402` inside the guest. The workstation translates pressed and released markers from the test window into pressed45402 and released45402 files in the guest bench directory. Create guarded in the UI directory only after the guest emitted guarded. The guest initially holds two requests. Releasing the pointer after the count grows to eight must leave all eight and the separate ninth request pending. The deliberate double-click must resolve exactly the eight. Check the held, released, double-click, guarded and verified records.

Run `python3 -B reconcile.py --help` for offline audit. Each reference consists of an eight-request backlog trace, its UI events and the separate single Once offsets. A candidate directory must contain group, retry and the nine numbered cases in CASES. Pin each candidate using the independent build revision and packaged daemon SHA-256. The replay reconciles click counts, membership, scope, individual stage counts, controls and retirements. The live receiver verifies ID sets and duplicate absence in memory. Summary replay cannot reconstruct the discarded packet IDs or prove ownership independently.

## Continuous retries

Use a fresh GUI per recording. Put the guest actor through a single scenario with eight initial outgoing UDP requests followed by six **fresh** source ports from the same process, at 50 ms, 250 ms, 1 s, 5 s, 15 s and 30 s from initial settlement. Each offset is measured from the first observed empty backlog, without waiting for later decisions. These are elapsed offsets rather than a stream at a constant frequency.

1. For the ungrouped reference write `46000 reconnect` into target. In the guest run `python3 -Bu reconnect.py 46000 single`. The client acts only on eligible test prompts for player on that destination. For a grouped build use `46002 reconnect` and `python3 -Bu reconnect.py 46002 group`.
2. On the process-capable build use `46004 session block current-current` and `python3 -Bu reconnect.py 46004 session`. The driver confirms the matching permission once. The receiver may see only the positive control. That control is a separate API Allow on another port after the game exits.
3. Save guest stdout as result next to the UI events. Allow a final heartbeat before closing the client. Run `python3 -B interactions.py --out counts.csv REFERENCE GROUP SESSION` using those three directories. Review any failure before interpreting totals.

The driver takes about 800 ms to confirm a stable Once card. Arrivals that accumulate in that period may be grouped. This affects action counts. Do not extrapolate them to a person's response speed. Electron creation and focus events start after instrumentation attaches. A prewarmed popup can be reused, and a focus event does not imply a human noticed a card. Distinguish these counts from measured decisions.

Use a fresh output directory per GUI and send the 14 attempts while the launcher stays open. Do not mix the separately answered positive control into the interaction count. Timing offsets start at the observed clear event in the guest. Same-tuple retries are intentionally a different trial in retry.py.

## Expiring policy overlap

Run only in a freshly seeded disposable guest with two unused destination pairs.
Use `python3 -B test_publication.py` offline to check the oracle first.
The live regression saves short-lived rules in the test database. Use an empty
session inventory, a working log without losses and an unused source port 24130.

* For `python3 -Bu publication.py after` set the test client's target to
  `45800 session allow any-any`. At gui-close, close the test client and create
  uiClosed in the guest bench directory. At gui-open launch a new observer and
  create uiOpened. A newly published Block must retire this permission at once.
* Run `python3 -Bu publication.py before` separately. The guest creates a
  service-specific Block before confirming a broader process permission on
  another service. The initially permitted service must keep working. The
  permission must end by the time the intersecting Block expires.

Check both arms for zero deliveries under Block, empty inventory at expiry,
and a fresh prompt on a new socket before the receiver gets its positive control.
The final decision must have user credit. The log can lag behind delivery.
The script waits up to three seconds for a final record on this exact test flow.
Use a fresh guest on repetition to avoid matching earlier audits.

## Arrival between review and grouped confirmation

Run `python3 -Bu late.py` in the same disposable guest setting as the backlog
test, with unused destination ports 46920 and 46921 and an empty pending list.
After reviewing eight held requests, the client adds a ninth equivalent socket
and a tenth on another port. The old review must cover exactly eight members.
Verify that both additions require individual decisions and that a fresh
eleventh socket also prompts. Keep the receiver live for the final drain.

## Checking the display before sustained collection

Use a fresh private virtual KWin lab as above with Python dbus and PyGObject, qdbus6 and the sibling popup/kwin.js script. Inside the prepared lab run
`bash "$S/check-tray" tray` with the selected build under `$D/locked`.
This requires a new output directory name. Run the preflight before each
sustained series. The headless watcher lives only on the private bus. It
provides registration for the real Electron status icon. No physical panel
or user notification behavior is inferred. Closing the window without that
host can legitimately quit the application.

The minimized flag uses the latest main-window KWin event when available.
The original Electron flag is kept in electronMin alongside that event.
A hidden window is distinct from a minimized window. The minimized check
starts on a mapped window, without also sending an activation request.
The close path verifies that the tray item registered. Reopening uses
the window API. The sequence must include two successful hides and returns.
For a real sustained trial use an empty output directory and a fresh profile.

For a negative check after an explicit process Allow, use a fresh disposable
guest with this folder's scripts, a private desktop and an empty pending list.
Set the UI target to `45324 session allow current-current` and run
`python3 -Bu withdraw.py 45324 revoke` in the guest lab directory.
On a separate port, use `45328 session allow current-current` with
`python3 -Bu withdraw.py 45328 end`. The driver must change the second UI
target to `end 45328` when the test emits `end-requested`. Require exactly
one session click per case and one End now click in the second. Use only a
test controller that leaves subsequent Once decisions to the fixture. The
test waits for fresh Asks on eight replacements and eight formerly
allowed tuples, answers Block once by API, and requires a separately
allowed same-service control. Capture the host/guest clock offsets around
both trials. Compare the UI end-start, end-click and end-gone markers to
the guest end-requested and removed observations with that uncertainty.
Unlike a connected request/reply flow, the peer never
sends traffic back on the authorized socket.

On a client with the optional split Block menu, use a fresh UI instance
and set its target to `45344 split`. In the isolated guest run
`python3 -Bu challenge.py group 45344`. Require two distinct split-click
IDs, with Block once from the eight-member offer followed by Block 7 once.
The guest must report seven then zero remaining group members, the
unrelated request still pending, eight audited Block decisions, no denied
receipts and two individually approved controls. Count the two menu opens
separately from the two decision confirmations. This is a supplemental
interaction case. It does not replace the primary single-click group test.
