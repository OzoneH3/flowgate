<img src="electron/assets/flowgate.png" alt="" width="80" align="right">

# FlowGate

**See which apps are online and decide where they can connect.**

FlowGate is an application firewall and network monitor for Linux, inspired by
[NetLimiter](https://netlimiter.com/). Find out what’s using your bandwidth,
put a limit on a busy app, or have FlowGate ask before an app connects.

**[Download RC26](#start-here)** · [Limits](#traffic-and-limits) · [Permissions](#connection-requests) · [Terminal](#terminal) · [Guides](#guides)

![Pending requests with Atlas Sync selected, Beacon Relay waiting, and connection details on the right](docs/images/flowgate-main-window.png)

*RC26 with two simulated requests. Select an app on the left to see its process, addresses and ports on the right.*

Say you’ve just started a backup. Atlas Sync wants to reach a server on port
443. If outgoing protection is on, FlowGate can ask you first. You can allow
the connection once, block it, or [choose what FlowGate should remember](#connection-requests).

## Start here

**[FlowGate 0.1.0-rc.26](https://github.com/OzoneH3/flowgate/releases/tag/flowgate-v0.1.0-rc.26)**
is the latest release candidate for **x86-64 Linux with systemd**. It includes
the desktop app and a [terminal dashboard](#terminal) that can run without a
graphical session. A fresh install starts in **Monitoring** so you can see
traffic before you turn on filtering.

Download all four files into an empty directory.

- [Linux x86-64 archive (140 MiB)](https://github.com/OzoneH3/flowgate/releases/download/flowgate-v0.1.0-rc.26/flowgate-0.1.0-rc.26-98b57ff9b120-linux-x86_64.tar.gz) and its [SHA-256 checksum](https://github.com/OzoneH3/flowgate/releases/download/flowgate-v0.1.0-rc.26/flowgate-0.1.0-rc.26-98b57ff9b120-linux-x86_64.tar.gz.sha256)
- [Offline installer](https://github.com/OzoneH3/flowgate/releases/download/flowgate-v0.1.0-rc.26/flowgate-release.py) and its [SHA-256 checksum](https://github.com/OzoneH3/flowgate/releases/download/flowgate-v0.1.0-rc.26/flowgate-release.py.sha256)

In that directory, check the downloads. Both files should report `OK`.

```sh
sha256sum -c flowgate-0.1.0-rc.26-98b57ff9b120-linux-x86_64.tar.gz.sha256 flowgate-release.py.sha256
```

Follow the [offline installation guide](docs/STANDALONE-RELEASE.md#install-a-downloaded-package-offline)
to verify the two SHA-256 values against the release notes before running
the installer with `sudo`.

[RC26 release notes and checksums](https://github.com/OzoneH3/flowgate/releases/tag/flowgate-v0.1.0-rc.26) · [All releases](https://github.com/OzoneH3/flowgate/releases)

**No tray icon?** Open **FlowGate** from the application menu or run
`flowgate-ui --show` as your desktop user. Press **Ctrl+2** for Pending requests.
We tested this on Fedora 45 with stock GNOME and no tray.

### Try it without installing

Check the [build requirements](docs/STANDALONE-RELEASE.md#requirements), then
get the source as your regular user. The first build downloads dependencies.

```sh
git clone --branch flowgate-v0.1.0-rc.26 https://github.com/OzoneH3/flowgate.git
cd flowgate
```

- **Desktop** — Run `./scripts/run-electron.sh` for a read-only view of live
  traffic. Press **Ctrl+C** in the terminal to stop the preview.
- **Terminal** — Run `make tui TUI_FLAGS=--demo` to try the controls with
  simulated traffic and requests. Decisions stay inside the demo.

### Install or update from source

You’ll need **x86-64 Linux**, **systemd** and **sudo**. From a clean Git
checkout, run this as the desktop user who will administer FlowGate.

```sh
make update
```

This builds and verifies the checked-out revision, then uses `sudo` to install
it. An update preserves your protection mode.

## Traffic and limits

**What’s using my upload?** Open **Activity** (**Ctrl+1**) and select an app
to see its live rates and traffic chart. Expand it to see which processes are
talking to which addresses.

**Why does a connection say Unidentified?** FlowGate can see the connection
but can’t confirm a single owner. Try **Analyze connections → Recheck Unidentified**.
If the connection disappears too quickly, choose **Watch for 10 seconds**
and repeat the action in the app.

If Activity reports a partial policy view on a large rule set, review the
application's rules. FlowGate can omit repeated process summaries when
they match the application policy. This does not change saved rules or
grant permission to a process.

**Can I keep a backup from slowing down a call?** Select the backup app and
set an upload limit. If you choose 5 Mbit/s, the app’s eligible connections
share that limit. Download limits apply to eligible established TCP connections.
Priority affects how apps share a configured bandwidth budget.
These [traffic controls](docs/TRAFFIC.md) are experimental and require
administrator access and a compatible interface. Check the
[coverage status](docs/BANDWIDTH.md) after saving. New connections can
transfer data before FlowGate verifies their owner. Downloads that rapidly
replace connections can exceed the limit even when established connections
are capped. Expired coverage figures disappear until the next fresh check.

**Can I look back at yesterday’s traffic?** **Observed usage** shows sampled
totals since the service started. To keep history across restarts, an
administrator can enable [machine-wide recording](docs/USAGE-HISTORY.md)
for 1, 7 or 30 days. Recording is off by default.

## Connection requests

In the firewall menu, open **Continuous protection**. **Incoming only** covers
attempts to connect to services on your computer. **Incoming + outgoing** also
covers connections your apps start. Before enabling outgoing protection,
review [essential networking](docs/ESSENTIAL-NETWORKING.md), especially DNS
and time sync. Select **Check readiness**, review the result, then choose
**Start protection**.

Check that protection reaches **Active**. If startup reports a storage
error, new connections may be blocked by the startup guard or left
unfiltered. Free space first. **Stop protection** deliberately returns to
monitoring, so close sensitive connections before using it. Confirm Stop
succeeds, then start protection again and check its status.

![Atlas Sync permission popup showing an outgoing TCP connection to port 443, with only Application selected in Rule scope](docs/images/flowgate-ask-popup.png)

*In this simulated RC26 popup, only **Application** is checked. Port 443 appears
in the request, but **Remote port** is unchecked. **Allow always** could let
Atlas Sync connect to other ports too.*

| What you want | What to choose |
| --- | --- |
| Decide without saving a rule | Choose **This connection only** for TCP or **Once · UDP** for UDP, then **Allow once** or **Block once**. Check the UDP window and queued-packet effects. |
| Let an app retry for a few minutes | **For a while** in Pending requests, when offered. Check the duration and which other connections from that process it covers. |
| Save a rule for future connections | Review the app, user, direction and checked fields. Choose **Allow always** or **Block always**, or use **Remember** in Pending requests. |

**Using Wine or Proton?** Check the Windows executable, user and Wine prefix.
Two copies of the same program in different prefixes have separate permissions.
If you see **Reported by Wine**, [review what the permission covers](docs/WINE.md).

**Missed the popup?** Run `flowgate-ui --show` and open **Pending requests**
(**Ctrl+2**). This also works on desktops without a tray icon. If the request
expired, check **Decision log** (**Ctrl+4**) and retry from the app.

**Changed your mind?** Open **Rules** (**Ctrl+3**) to edit, disable or
delete a saved rule. Choose **Ask** if you’d like to decide each time that
rule applies.

**Stop protection** returns to monitoring. Closing the window leaves the
service running, and unanswered requests can still time out.

## Terminal

Run `flowgate-tui` for the live dashboard or `flowgate-tui --demo` to explore
offline. The desktop and terminal share one service, so a saved rule applies
whichever interface you use.

Use **/** to find an app, **Enter** to expand it and **Tab** to inspect
the details. Press **Tab** again to return to the same column.

Use **←** and **→** to move between priority (**P**), upload and download limits
(**UL**, **DL**) and incoming and outgoing rules (**IR**, **OR**). Press **?**
for help or **Q** to quit.

## Guides

| Task | Where to look |
| --- | --- |
| Explore the interface | [Desktop](electron/README.md) · [Terminal and offline demo](docs/TUI.md) |
| Manage access | [Rules and permissions](docs/RULES.md) · [Network zones](docs/AUTOMATIC-ZONES.md) · [Wine and Proton](docs/WINE.md) |
| Understand results | [Decisions](docs/DECISION-LOG.md) · [Traffic, usage history and limits](docs/TRAFFIC.md) |
| Troubleshoot or recover | [Diagnostics](docs/DIAGNOSTICS.md) · [Recovery and removal](docs/STANDALONE-RELEASE.md#recovery-and-removal) |
| Develop and test | [Daemon API](docs/API.md) · [Enforcement](docs/SEMANTICS.md) · [Build and test scripts](scripts/README.md) |
