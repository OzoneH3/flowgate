# FlowGate in the terminal

Use a UTF-8 terminal with at least 60 columns and 15 rows. An 80×24 terminal
or larger leaves more room for paths and addresses. The dashboard follows
terminal resizing. Truecolor is optional. Set `NO_COLOR=1` or use `--no-color`
for a plain display.

## Start

Run `flowgate-tui` as your desktop user. For a first look without a service,
use `flowgate-tui --demo`. From a checkout, use `make tui` or
`make tui TUI_FLAGS=--demo`. The installed client works without a desktop session.

- `--demo` runs an offline simulation in memory. It never opens a daemon socket.
  Try **P** for outgoing Wine UDP, **Tab** for incoming TCP or **Shift+Tab**
  from the first request for unidentified traffic. A second request for the
  same Wine application is answered externally after 45 seconds. Other
  requests count down to expiry. **Esc**, then **r**, resets the demo.
- `--read-only` displays live information and disables all submissions.
- `--theme signal`, `--theme ocean`, `--theme ember` and `--theme light` select
  the initial palette. Signal is the default.
- `--no-mouse` leaves mouse events to the terminal.
- `--socket /absolute/path` selects another trusted FlowGate Unix socket.
  The default is `/run/flowgate-api/daemon.sock`. The daemon applies its
  normal user and administrator permissions.
- `--help` prints the command options.

The client connects to the existing service and reconnects after outages.
Opening the terminal leaves protection, collection and the desktop popup
alone. Press **Enter** to save an edit or submit a selected decision.

## Tabs

| Key | Tab | What you can do |
|---|---|---|
| 1 | Activity | Inspect sockets, app identity, live rates and settings. Select a column to edit. |
| 2 | Rules | Search the saved inventory. Inspect a rule with Tab or edit its action with Enter. |
| 3 | Pending | Browse the whole queue, select a request and press Enter for a full-width review. |
| 4 | Decision Log | Use → for older records and ← to return. Search applies to the current page. Tab shows the request, rule, decision and submitted verdict when recorded. |
| 5 | Statistics | Inspect live totals. Use ← → to switch between Live, 1h, 24h, 7d and 30d. Press **u** to switch between TCP and UDP history. |
| 6 | Settings | Change the terminal theme, active filter, sort or details panel. Inspect daemon and controller status. |

Terminal preferences last for the session. Recorded history depends on daemon
support, recording and retention. Viewing a range leaves collection settings
unchanged. A policy Allow can appear next to a submitted drop. The Decision
Log does not observe delivery to the remote application.

## Controls

| Key | Dashboard | Permission review |
|---|---|---|
| ↑ ↓ or k j | Select an application or scroll the focused view | Choose an action |
| Enter | Expand an app, open protocol sockets, or edit the selected column | Confirm the selection. Remember requires a preview first. |
| P | Review the earliest expiring request | Return to the earliest request |
| o | Review the selected app's earliest request | Toggle the service port when editing Remember |
| Tab | Focus app details. Press again to return to the same row and column. | Next request |
| Shift+Tab | Same as Tab on Activity | Previous request |
| I | Same as Tab on the dashboard | Select a process when offered |
| ← → or h l | Move between the app name, P, UL, DL, IR and OR. Arrows stop at either end of the row. | Choose Allow, Block or Later |
| m | | Toggle Remember |
| d | | Cycle through available rule durations |
| z | | Select this zone or all networks when offered |
| v | Toggle full-width Activity and split view. Tab opens details even when hidden. | |
| g | Switch the graph scale between Auto and Sync. | |
| `[` / `]` | Cycle through available interfaces for the graph. | |
| Space | Expand or collapse a group or app. Enter on the name or a click on its [+] or [-] marker also works. | |
| / | Filter the current list as you type. Enter keeps the filter, Ctrl+U clears the text and Esc cancels. | |
| s / S | Cycle sort columns / reverse the order | |
| a | Toggle active applications only | Toggle the remote address when editing Remember |
| t | Cycle themes | Toggle the protocol when editing Remember |
| PgUp PgDn | Scroll app details one page | Read long paths, scope text and warnings |
| Esc | Return to the list, then clear the selection and message | Close without a decision |
| Home / End | Jump to the first or last row, or scroll focused details to the top or bottom | |
| R | Refresh, or reset the demo | |
| ? | Show help | Show help |
| Q | Quit the terminal client | Quit the terminal client |

Click a tab or row to select it, click an Activity heading to sort, and
scroll the wheel over a list or its details. The panel borders show clickable
shortcuts when space permits. For example, **a All** switches to **a Active**
and **s** cycles the sort column. The **PENDING** count, **Pending** inspector
tab and **p Review** banner open the earliest request. Click an app's name
or amber **Pending (2)** badge to review its earliest matching request.
Narrow columns show **!2**. Double-click a setting to open
its editor. Click an option to select it. Confirmation stays on the keyboard.
The terminal discards bracketed paste. **Esc** clears an applied search
when the list has focus. Press **?** and use the arrows to scroll help.

## Reading Activity

The **Network** graph shows downloads above uploads. The newest samples are
on the right, two per Braille cell. The time label covers the visible sampling
intervals. If their timestamps are missing or discontinuous, the graph shows
the number of usable samples. Press **v** to widen the graph and table.

- **Auto** scales each direction to its own visible peak so small transfers
  remain visible.
- **Sync** gives both directions the same scale. A rate below the graph's
  resolution still appears in the numeric readout.

Press **g** or click the scale label to switch. Taller terminals show each
direction's peak and average. Missing samples leave gaps and do not count
toward the average. A dash means a rate is unavailable.

**All interfaces** uses FlowGate's [sampled application traffic](TRAFFIC.md).
When an administrator has current machine-wide usage and Activity confirms
the same network namespace, the terminal can also show [Linux link counters](https://docs.kernel.org/networking/statistics.html)
by device name. Use `[` and `]` on the graph border to select an
Ethernet, Wi-Fi, Tailscale or other VPN device. The demo uses simulated
devices. If 64-bit counters are unavailable or the namespace has more than
128 devices, the graph stays on **All interfaces**.

**Link bytes** changes only the graph. Applications, their traffic shares and
rules retain their original scope. Device counters include different bytes
from application counters. A VPN and its physical interface can carry the
same transfer, so FlowGate never sums those counters. If a device disappears,
the graph returns to **All interfaces**.

**Computer** starts open. Press **Enter** on **Internet** or **Local
Network** to see endpoints. [Zone](AUTOMATIC-ZONES.md) rates can omit
unclassified sockets.

An application using both TCP and UDP starts folded. Press **Enter** or
**Space** on its name to see a row per protocol. **Enter** on a protocol
or a single-protocol app shows its sockets. A trailing **+** on a combined
rate means only one protocol has a usable sample. Edit settings on the
application row.

**Unidentified** groups sockets without a single verified application.
**Kernel TCP lifecycle** groups closing sockets. **Not running** lists
saved applications with no observed running instance. Search also reveals
matches inside collapsed groups.

At 80 columns or wider the right pane follows the selection. **Saved rules**
shows each direction, action and scope together. Socket details show the
local endpoint first, then the peer and state. TCP initiation and network
zone appear when observed. **Tab**
focuses details or opens them full screen on smaller terminals. Check the
user, executable, PIDs, Wine prefix and saved scopes before making changes.
**Tab** again returns to the selected cell.

**Share of sampled traffic** compares the selected app or protocol with the
latest sampled total for each direction, including unattributed traffic.
Filtering the list leaves the totals unchanged. A dash appears when the
total is zero, a sample is unavailable or the combined app rate is partial.

| Column | Meaning |
| --- | --- |
| P | Traffic priority. H, N and L mean High, Normal and Low. |
| UL / DL | Upload and download limits. `2.5M` means 2.5 Mbit/s. A leading `~` marks rounding. |
| IR / OR | Saved incoming and outgoing application rules. |
| DOWN/s / UP/s | Sampled download and upload rates in bytes per second. |

For a traffic setting, **+** marks additional network-specific settings.
**Zone** means only a network-specific limit is set. For rules, **Scoped**
means there are narrower rules only. **Allow+2** means one app-wide Allow
and two scoped rules. **Not set**, **Unset** or a dash in a rule column
means there is no app-wide rule. Check the details for exceptions.

## Editing an application

Start with `flowgate-tui --demo` to try an edit offline. Select Browser, press
**→** twice for UL and press **Enter**. Type `2.5` and press **Enter** to save
the upload limit and close the editor. **Esc** cancels. Pressing **Enter** on
an unchanged setting closes the editor without a write. The client never
automatically retries a write.

**P, UL and DL** require administrator access to a compatible shaping
controller and an eligible application. Press **Tab** to switch between all
networks, Internet and local settings before entering a value. Limits accept
1–1000 Mbit/s with up to six decimal places. Zero clears the selected limit.
Clearing a network-specific setting restores inheritance. Validation errors
appear below the proposed value in the editor.

For **P**, choose Low, Normal or High. A zone can also inherit its priority.
Press **Enter** to apply and close the picker. The dashboard shows the result. Saving
preserves other users, applications, scopes, budgets and stored-only entries.
The controller applies changes asynchronously.

**IR and OR** edit the saved action for one application and direction. An
empty app-wide slot requires a current Activity target and a daemon preview.
A new rule covers TCP and UDP across networks and follows program updates
as shown by the daemon. Narrower rules keep their original scopes. In **Rules**,
select a supported individual rule to change its action or disable it.
Use **PgDn** if the scope spans multiple pages. Press **Enter** to save.
The TUI checks the daemon's preview against the selected target and scope
before sending the write. A mismatch cancels the save.
Use the [desktop](../electron/README.md) for process and zone rules,
endpoint policies, root sharing, specialized Wine consent and expired rules.
Manage essential networking presets through the [administrator API](ESSENTIAL-NETWORKING.md).

The daemon re-evaluates pending requests after a rule change. A winning
Block can close matching established TCP connections. Check the user,
program and scope before saving. If a target or version changes, refresh
and review it again. A lost acknowledgement leaves the result unknown.

## Reviewing a request

The amber number counts waiting requests. One socket can have several.
A collapsed application shows its total across protocols. Expand it to
see each protocol's share. The count follows the verified program, revision,
user and Wine prefix. Requests without a verified owner stay under
**Unidentified**. A request can appear before Activity sees its socket.
The request alone cannot be used to edit the application's settings.

New requests leave focus where it is. **P** opens the inspector next to the
live graph and application list, including when Activity was full width.
**Esc** or **App details** leaves the request pending and restores the
previous layout. Small terminals and the **3 Pending** tab use a full-width
review. Page through long scopes with **PgDn** or the wheel before confirming.

Application review starts on **Later**. Enter on Later leaves the request pending until
its deadline and advances if another request is waiting. The request ID stays
fixed through queue reordering. A resolved request advances to the next one.
Switching requests or resizing clears the choice. An empty queue closes review.

Click an action or use the arrows to select it. Only **Enter** can submit.
The **decision deadline** is how long you have to answer. **Permission
duration** is how long the selected permission lasts. With **Later**
selected, **If allowed** describes what Allow would do. Without Remember,
the footer summarizes the selected **Once** action. It shows the permission
window separately from the decision countdown. A Block that discards only
held packets can prompt again on the next packet. For TCP the
admission window limits how long the application has to connect. It does not time
out an established connection. A local connection has separate decisions
for each direction.

Check **Queued packets** before confirming. **Discarded** with **Future
sends only** means the application must send again. Other held packets
may proceed after checks. An older daemon may provide only a scope
description. In that case the missing structured fields show as unavailable.

**Remember** starts with the exact peer address, service port and protocol.
The service port is local for incoming traffic and remote for outgoing traffic.
The current zone and a one-hour duration are selected when available. Change
only the fields shown as editable. A process rule requires all networks and
ends when the process exits or the backend restarts. A persistent application
rule has no time limit. Older previews may have fixed connection fields.

After selecting Allow or Block with Remember, press **Enter** for the daemon
preview. Check the duration, target, network and any replacement rule.
The amber match count above the buttons includes this request. Other
requests may still need a separate decision after revalidation. Older
daemons may omit the count. Press **Enter** again to confirm. Changing
the choice, scope or a relevant queue entry requires a fresh preview.
A refusal never submits a different scope. Use the desktop for paired
decisions or wider Wine consent.

Unidentified requests show the available attribution reason. An ordinary
application request cannot be turned into a machine-wide permission. The
offline example is informational. Live temporary reviews use the separate
administrator service below. The TUI makes no hostname lookups.

The daemon rechecks the owner, current policy and deadline. A successful
answer confirms the daemon's decision only. If a Remember reply is lost, the
terminal can check its receipt once. It never resubmits automatically. If the
outcome remains unknown, check the Decision Log before acting again.

## Temporary outgoing UDP

Press **Shift+U** or click **U UDP** to manage temporary permissions, even
when Pending is empty. A live UDP question counts once under **Unidentified**.
**P** opens the earliest question. **Esc** returns without deciding. A
supported daemon, active protection in both directions, an enrolled network
and a writable machine administrator connection are required.

| Key | Action in the temporary inspector |
| --- | --- |
| **b** | Manage watches and optional automatic reviews |
| **w** | Watch one service, using an explicit port or the first observed port |
| **a** | Preview a permission in advance for future sends |
| **p** | Inspect the live watch or question |
| **n** | Check remaining time or select **End** on a specific permission |
| **t** | Read outcome history and page through older retained records |
| **↑ ↓** or **Tab** | Move between fields and actions |
| **← →** or click | Change a selection |
| **x**, digits, **Backspace** | Clear, type or correct an address, port or duration |
| **Space**, **Enter** | Check an acknowledgement, or confirm the selected action with Enter |

Every new question starts at **Block**. A watch grants no permission.
Automatic reviews, if offered, continue asking on one attachment until
stopped, protection restarts or the attachment changes. **Stop watch** closes
the current watch. **Stop automatic reviews** stops recurring questions.

Check the interface, zone, restriction check, address, UDP service port and
duration. **Changing addresses** covers any eligible destination on that
port within the chosen zone. **Accept hidden risk** requires explicit
acknowledgement of a possible hidden application Block or Ask. Known
restrictions still apply. The permission covers **every account**.
Replies require the same socket after a permitted send.

Review **Permission scope**, **Packet effects** and **Important restrictions**.
Use **PgDn** if necessary. Check each required acknowledgement,
select **Confirm temporary Allow** and press **Enter**. An expired preview
can be refreshed. Unchanged choices are retained, but confirmation is a
separate step. A material change requires review again.

The first held packet can expire before the decision deadline. A retry-only
watch discards the original. The application must send again. No approval
resends a packet. **End** stops further use of the permission.
Packets already released may still arrive. A lost acknowledgement triggers a receipt check only.
Check **Active** and **History** for current state. Approval alone cannot
confirm delivery. See the [temporary UDP contract](TEMPORARY-UDP.md).
