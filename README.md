<img src="electron/assets/flowgate.png" alt="FlowGate app icon" width="96" align="right">

# FlowGate

**See which apps are online and decide what they can connect to.**

FlowGate is a Linux application firewall and network monitor inspired by
[NetLimiter](https://netlimiter.com/).

[Features](#features) · [Tested systems](#supported-systems-and-limitations) ·
[Try the desktop](#try-the-desktop) · [Terminal dashboard](#terminal-dashboard) · [Build, install or update](#install-flowgate)

## Release candidates

RC17 is the locally qualified candidate. All ten profiles passed its process
Block test. One Internet Allow preview stopped on Xubuntu and passed in a
focused rerun of the same package. The precise reason for the original
refusal remains open. RC16 is the published download. Its openSUSE run
delivered data despite an enabled process Block and a broader application Allow.
[Candidate results](docs/COMPATIBILITY.md) · [Published RC16 package](https://github.com/OzoneH3/flowgate/releases/tag/flowgate-v0.1.0-rc.16)

## Features

- **Inspect connections.** Activity groups sockets by application and process. Use the traffic chart and connection analyzer to investigate a connection, or enable 1, 7 or 30 days of machine-wide observed usage history. [Usage history and privacy](docs/USAGE-HISTORY.md)
- **Decide on requests.** Allow or deny a held connection once, grant a supported temporary process permission, or review the scope of a saved rule. The Pending requests inspector shows the selected connection. Permission popup scale can be set from 75% to 125%. [Desktop guide](electron/README.md)
- **Manage policy.** Create Allow, Block or Ask rules by direction, protocol, address and port. Scope a rule to an application or a verified process, set an expiry, and inspect which rule won in the Decision Log. [Rule editor](docs/RULES.md) · [Decision Log](docs/DECISION-LOG.md)
- **Identify Windows applications.** Supported Wine and Proton runtimes can attribute a connection to its Windows executable, user and prefix. [Runtime requirements](docs/WINE.md)
- **Shape traffic experimentally.** Set upload and download limits or traffic priority on an eligible interface. Saved settings can apply when an application starts. Wine shaping requires a verified live outgoing TCP socket. [Shaping controls](docs/ZONE-SHAPING.txt) · [Traffic priority](docs/TRAFFIC-PRIORITY.txt)

## Terminal dashboard

Run `flowgate-tui` in a terminal after installing a build that includes it.
From a checkout, use `make tui`. The desktop and its permission popup can stay
open. No desktop session or elevated permissions are required by the client.

| Command | What it opens |
|---|---|
| `flowgate-tui --demo` | Offline simulation. Try `make tui TUI_FLAGS=--demo` from source. |
| `flowgate-tui --read-only` | Live dashboard with all daemon changes disabled |
| `flowgate-tui` | Dashboard with rule edits, traffic settings and one-time decisions when authorized |

Use **1–6** for Activity, Rules, Pending, Decision Log, Statistics and
Settings. Press **/** to search, **s** to sort, **a** for active apps only
and **t** to switch themes. You can also click tabs, rows and column headings.

In Activity, **Home** jumps to **Computer**. **End** reaches **Not running**
when it is the last collapsed group. Press **Space** on a group to expand
or collapse it. Searching also reveals matches inside collapsed groups.

Use **↑** and **↓** to select an application. **P** shows traffic priority,
**UL** and **DL** show upload and download limits, and **IR** and **OR**
show saved incoming and outgoing rules. The right pane follows the selection. Press
**Tab** to focus the pane and **Tab** again to return to the same cell.
Press **v** to hide or show the side pane. If an app uses both TCP and UDP,
**Enter** on its name expands the two protocols. **Enter** on a protocol
or a single-protocol app opens its sockets. Select a setting on the app
row with **← →** and press **Enter** to edit it.
Choose a priority or rule action, or type a limit. Press **Enter** to save
and close the editor. **Esc** cancels. Rule changes can affect pending requests.

Press **P** to review pending requests. **Tab** switches requests and resets
the choice to **Later**. Check the program, user, endpoints and scope. Use
**←** or **→** to choose, then **Enter** to confirm. **Esc** returns without
submitting. **?** shows help and **Q** exits the terminal client.

The terminal shows sampled rates, which can miss traffic. A dash means no
rate is available. See [Terminal controls and limits](docs/TUI.md) for
permission scope, interpreting partial results and custom sockets.

## Supported systems and limitations

The standalone package targets **x86-64 Linux with systemd**. The daemon can
run headless. The Electron desktop runs on X11 and Wayland.

RC17 passed **229/230 API cases** across ten profiles. Nine graphical guests
recorded **1,015 passed, 1 failed, 28 blocked and 27 inapplicable GUI states**.
These GUI results cover installed Electron with fixture requests. The API
suite includes separate receiver measurements. [Profile results and focused reruns](docs/COMPATIBILITY.md)

- **Permissions** require verified ownership. The Wine owner-census adapter supports documented Wine 10.0 and 11.x capabilities. Some direct-client lookups require an exact tested broker build. A launcher or shared prefix cannot grant another executable permission. [Runtime coverage](docs/WINE.md)
- **Tray and popups** depend on the desktop. On stock Fedora GNOME, use the installed application launcher, the Pending requests tab, and File → Quit FlowGate UI. On development build `2cd1d6a2`, native Wayland sessions without the KWin placement hook show a notification for a request that arrives in the background. Click it to review, or open Pending requests. The compositor places the permission window. [Desktop coverage](docs/COMPATIBILITY.md)
- **Traffic limits** are experimental. Download limiting covers eligible established TCP flows. Wine shaping requires a verified live outgoing TCP socket. Unknown zone membership cannot select a zone-specific cap. [Download limiter](docs/DOWNLOAD-LIMITER.txt) · [Zone shaping](docs/ZONE-SHAPING.txt)

## Desktop screenshots

![RC16 Pending requests showing Atlas Sync selected, Beacon Relay queued and the selected connection’s endpoints and permission controls](docs/images/flowgate-main-window.png)

*Select a pending connection to inspect its process, endpoints and available decisions.*

![RC16 permission popup for Atlas Sync showing an outgoing TCP request, rule scope and Allow or Deny controls](docs/images/flowgate-ask-popup.png)

*Both screenshots use simulated requests. In the popup, **This connection only**
applies to **Allow once** and **Deny once**. The **Always** buttons use the
reviewed rule scope.*

## Try the desktop

As your desktop user, clone the repository and run the read-only preview. The
first run downloads the locked Electron dependencies and Go modules, builds
the app, and opens live Activity with a private observer. The preview leaves
system installation and protection settings alone. Press Ctrl+C in the launch
terminal to stop it. [Desktop prerequisites](electron/README.md)

```sh
git clone --branch flowgate-v0.1.0-rc.16 https://github.com/OzoneH3/flowgate.git
cd flowgate
./scripts/run-electron.sh
```

## Install FlowGate

For the published RC16 binary, download the archive, Python installer and both
checksum files from the release page. Compare the archive and installer against
the SHA-256 values in the release notes before running preflight and install.
[Offline installation instructions](docs/STANDALONE-RELEASE.md#install-a-downloaded-package-offline)

To build RC16 yourself, use a clean checkout of the release tag. The following
commands build and verify the package. [Build and host requirements](docs/STANDALONE-RELEASE.md#requirements)

```sh
(
  set -eu
  make package
  bundle="$(make -s archive-path)"
  cd "$(dirname "$bundle")"
  sha256sum -c -- "$(basename "$bundle").sha256" flowgate-release.py.sha256
)
```

`make package` also runs `make check`. It puts the archive,
`flowgate-release.py`, and both `.sha256` receipts in
`build/dist/<release-id>/`. Untagged commits get a development version with
their short Git SHA.

To install or update from the current checkout, run `make update` as the
intended desktop administrator. It checks both receipts, runs preflight and
install with sudo, then reloads FlowGate in a graphical session after a change.
A repeated update verifies the active release and reports that it is up to date.

A fresh install starts in **Monitoring**. When you're ready to enable
protection, review essential networking first. Then choose **Incoming only**
or **Incoming + outgoing**, select **Check readiness**, and use **Start protection**.
The system service runs as root and continues running when the desktop closes.
Use **Stop protection** to return to monitoring. [Essential networking](docs/ESSENTIAL-NETWORKING.md)

During active protection, a new or re-enabled Block can disconnect an open TCP
connection if it wins and FlowGate verifies the socket, owner and direction.
Starting protection preserves open connections. [Established TCP control](docs/ESTABLISHED-TCP-CONTROL.md)

VPN peers can fall in the **Local** zone. Configured prefixes can override the
automatic classification. [Automatic zones](docs/AUTOMATIC-ZONES.md)

## Check host readiness

On a standalone installation, run `/usr/local/lib/flowgate/current/flowgate doctor`.
From a source checkout, use the commands below. Doctor reports what it could
check without changing firewall settings or requesting sudo.

```sh
. scripts/go-env.sh
go build -o build/flowgate ./cmd/flowgate
build/flowgate doctor
```

Use `doctor --json` for structured output. FlowGate also runs live compatibility
checks when you enable protection. [Read the diagnostic and recovery guide](docs/DIAGNOSTICS.md)

## Documentation

| I want to… | Read |
| --- | --- |
| Use Activity, prompts, the tray, and saved rules | [Electron desktop guide](electron/README.md) |
| Know who can see traffic or edit rules | [Authorization](docs/AUTHORIZATION.md) |
| Check supported Wine/Proton versions and attribution | [Wine and Proton guide](docs/WINE.md) |
| Package a standalone release, recover or uninstall | [Standalone release guide](docs/STANDALONE-RELEASE.md) |
| Maintain a pinned checkout deployment or attach a development desktop | [Developer deployment guide](docs/DAILY-DEPLOYMENT.md) · [Script reference](scripts/README.md) |
| Work on the Unix API, Qt client, or core | [API](docs/API.md) · [Qt client](desktop/README.md) · [Integration map](docs/INTEGRATION.md) |
| Review priorities, project status, and test evidence | [Audit and roadmap](docs/ROADMAP.md) · [Status](docs/STATUS.md) · [Historical records](docs/HANDOFF.md) |
