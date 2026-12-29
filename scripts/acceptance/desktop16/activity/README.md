# Packaged Activity and visual qualification

This is a renderer regression harness. It runs the extracted Electron binary, main process, preload, renderer and socket adapters. The daemon replies on two private Unix sockets are fixtures. No enforcement or independent receiver evidence comes from this test.

## Run

Use the repository root and an isolated copy of the test code if the source is changing. The workspace must have a private directory per build with an already verified standalone package extracted to `<arm>/gui`. Keep the GUI manifest and runtime intact. Use a matching existing Electron test dependency directory with playwright-core. No root access, package installation, existing desktop session or network is required.

Prerequisites are Bash, Node, Python 3, taskset, flock, Bubblewrap, a render node accessible to KWin, kwin_wayland with virtual output support, qdbus6, dbus-daemon, FFmpeg with libx264 and ffprobe. The example expects a Linux host supporting unprivileged user namespaces. Select CPUs after coordination. Use a fresh private destination inside this project's `.workspace`.

```bash
umask 077
S=$PWD/scripts/acceptance/desktop16/activity
P=$PWD/.workspace/your-extracted-packages
D=$PWD/.workspace/your-desktop-qualification
N=$PWD/.workspace/your-build/electron/node_modules
export FG_DESKTOP_CPUS=2,10
mkdir "$D"
node --test "$S"/activity.test.mjs
for arm in base candidate; do
  bash "$S/matrix.sh" "$P/$arm/gui" "$N" "$D/$arm"
  for scale in 175 200; do
    bash "$S/run.sh" "$P/$arm/gui" "$N" "$D/$arm/compact-1920x1080x$scale" compact 1920 1080 "$scale"
  done
done
# Only with a package supporting process-session-v1
bash "$S/run.sh" "$P/candidate/gui" "$N" "$D/candidate/sessions-1366x768x100" sessions 1366 768 100
python3 "$S/report.py" "$D/report" --collect "$D" --gui-root "$P" --arms base candidate
python3 "$D/report/report.py" "$D/report"
```

Open `report/index.html` offline. The last command checks regenerated metrics and gallery data against the collected copies. It does not rerun Electron. A matching replay proves accounting only. Review `RUNS.csv`, `CHECKS.csv`, and the images. The matrix exit status reflects driver failures. It does not grant acceptance. Failed visual steps are recorded and the remaining steps run. A partially completed case stays in place. A repeated matrix skips successfully recorded cases only after checking their hashes. Reproduce an interrupted case in another fresh path using the same mode and dimensions.

`run.sh` accepts the GUI, dependency and fresh output directories followed by mode, width, height and scale percent. `pilot` checks basic selectors, `film` records the changing sort order, `churn` records the matrix, `visual` inspects a single size, and `compact` waits for popup controls to become enabled before probing keyboard reachability. `sessions` uses synthetic process permissions and a fake revoke acknowledgement. It checks the permission inventory, process generation changes, exit, malformed inventories and pointer release after invalidation. It never sends commands to an installed daemon.

The runner hides the host home, runtime sockets and display. Bubblewrap creates new network, PID, IPC and UTS namespaces. Only the private run directory is writable. KWin uses an isolated Wayland display, a private bus and explicitly bound render devices. Electron has its sandbox enabled, uses software rendering and starts with installed-mode profile handling under the private home. The matrix supplies real key and pointer actions via Playwright. The intentional detector controls manipulate the DOM only after product measurements. `report.py` exports measurements, images, films and identity files, excluding profiles, temporary files, raw compositor logs and socket paths. Do not archive the working directories indiscriminately.

## Reading the evidence

- The Activity workload has two game processes, launcher and helper under a synthetic compatibility prefix, a connected UDP server, shorter UDP and TCP connections, browser helpers, service and voice traffic labels, IPv4 and IPv6, a shared socket and an unidentified socket. Values are synthetic and intentionally change rank. They do not prove compatibility with any particular game or protocol. The observation sequence advances on the application's polling schedule.
- Inventory sizes are 25, 100, 250, 500 and 1,000. For each, the driver selects collapsed, application-expanded, process-expanded, expand-all at midpoint, download order, upload order and filtered views. The changing helper process reuses its PID but changes start ticks. A new process need not inherit an older expansion. The test repeats an unchanged final inventory for six updates, inserts partial and delayed observations and a dropped observation response, and reuses an exact connection tuple under another owner.
- Joined and retired counts apply to displayed IDs grouped by application, process and socket. Descendants can leave the display through collapse alone. Replacement counts compare node references for IDs present in successive samples. Rate-ordered movement while inspecting a row differs from legitimate socket replacement. The viewport metric accounts for sticky header cells. A missing anchor has no displacement value. A changed scroll offset may be required to preserve a visible anchor.
- Frame timing uses the renderer animation clock, long-task and layout-shift observers, and Chrome DevTools Performance counters. Renderer task, scripting, style and layout times overlap. Never add them. Sampled renderer work includes polling and test overhead between observations. Wire-to-summary time starts just before serializing the activity reply and includes IPC. Wire-to-sample time also waits for the summary, two animation frames and the measurement probe. Timing is excluded on interrupted updates or multiple summary changes. Short runs are descriptive. No timing is isolated paint cost.
- Display labels specify a pixel budget and forced Chromium scale. KWin's virtual output uses the corresponding rounded logical dimensions. Screen, surface and compositor values are preserved independently. A HELD shell can be invisible. A CONFIRMED compact shell differs from the later RESIZED path. Review the final settled view before deciding that a button is unreachable. The visibility checks use BrowserWindow minimize, restore, hide and show. This tests tray-style hiding, without validating a physical system tray or compositor shortcuts.
- The standalone window receives eight matching synthetic requests, then 128 mixed requests including those eight, followed by elapsed deadlines. The first eight carry a server-issued group offer. The visual fixture does not judge group eligibility. No popup decision is sent. The disabled, expired and clipped states are captured independently. The 16B session tests are separate from the common visual capability set.
- Geometric warnings are leads. Intentional ellipses, tree-grid roving focus, sticky headers, menus and scrolling can create false positives. Check the actual images and keyboard stops. A controlled overlapping, clipped, off-screen button tests the detector. A separate forced row replacement, reordering and focus change tests Activity instrumentation. Both run after normal measurements.
- Film mode samples CDP JPEG frames and encodes a silent H.264 file using source timestamps at 10 fps. Static or omitted frames can repeat. Do not estimate response latency from the movie or simultaneous playback in the comparison page.
