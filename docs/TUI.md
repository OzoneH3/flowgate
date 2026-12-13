# FlowGate in the terminal

Use a UTF-8 terminal with at least 60 columns and 15 rows. An 80×24 terminal
or larger leaves more room for paths and addresses. The dashboard follows
terminal resizing. Truecolor is optional. Set `NO_COLOR=1` or use `--no-color`
for a plain display.

## Start

After an update that includes the terminal client, run `flowgate-tui`. The
installed launcher uses the current FlowGate binary. From source, run
`make tui` or `make tui TUI_FLAGS=--demo`. Building from source needs the Go
toolchain and the backend build dependencies. Running the installed command
needs neither a checkout nor Electron.

- `--demo` runs an offline simulation in memory. It never opens a daemon socket.
- `--read-only` displays live information and disables all submissions.
- `--theme signal`, `--theme ocean`, `--theme ember` and `--theme light` select
  the initial palette. Signal is the default.
- `--no-mouse` leaves mouse events to the terminal.
- `--socket /absolute/path` selects another trusted FlowGate Unix socket.
  The default is `/run/flowgate-api/daemon.sock`. The daemon applies its
  normal user and administrator permissions. Run as your desktop user.
- `--help` prints the command options.

The client connects to the existing service and reconnects after outages.
Opening the terminal leaves protection, collection and the desktop popup
alone. Only explicit confirmation sends a rule, shaping or decision request.

## Tabs

| Key | Tab | What you can do |
|---|---|---|
| 1 | Activity | Inspect sockets, app identity, live rates and settings. Select a column to edit. |
| 2 | Rules | Search the saved inventory. Inspect a rule with Tab or edit its action with Enter. |
| 3 | Pending | Select a request, check both endpoints and press Enter to open one-time review. |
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
| ↑ ↓ or K J | Select an application or scroll the focused view | Choose an action |
| Enter | Expand an app, open protocol sockets, or edit the selected column | Confirm the highlighted choice |
| P | Open the earliest expiring request | Return to the dashboard |
| Tab | Focus app details. Press again to return to the same row and column. | Next request |
| Shift+Tab | Same as Tab on Activity | Previous request |
| I | Same as Tab on the dashboard | |
| ← → or h l | Move between the app name, P, UL, DL, IR and OR. Arrows stop at either end of the row. | Choose Later, Allow once or Deny once |
| v | Hide or show the side pane. Tab opens details even when hidden. | |
| Space | Expand or collapse a group or app. Enter on the name or a click on its [+] or [-] marker also works. | |
| / | Filter the current list as you type. Enter keeps the filter, Ctrl+U clears the text and Esc cancels. | |
| s / S | Cycle sort columns / reverse the order | |
| a | Toggle active applications only | |
| t | Cycle themes | |
| PgUp PgDn | Scroll app details one page | |
| Esc | Return to the list, then clear the selection and message | Close without a decision |
| Home / End | Jump to the first or last row, or scroll focused details to the top or bottom | |
| R | Refresh, or reset the demo | |
| ? | Show help | Show help |
| Q | Quit the terminal client | Quit the terminal client |

Click a tab or row to select it, click an Activity heading to sort, and
scroll the wheel over a list or its details. Double-click a setting to open
its editor. Click an option to select it. Confirmation stays on the keyboard.
The terminal discards bracketed paste. **Esc** clears an applied search
when the list has focus. Press **?** and use the arrows to scroll help.

## Interpreting the dashboard

**Computer** starts open. Its **Internet** and **Local Network** rows use
the daemon’s classification of visible sockets. Press **Enter** on a network
to see its endpoints. A dash means the rate is unavailable. Unclassified
sockets and differences in sampling can keep zone rates from adding up
to the chart totals.

An application with **both TCP and UDP** starts folded. Press **Enter** or
**Space** on its name to see each protocol's state, socket count and rates.
Press **Enter** on either protocol to inspect just its sockets. A single
protocol opens directly. Edit priority, limits and rules on the application
row. The app counts once even when expanded. Its rates add the available
protocol samples. A trailing **+** on a rate means only one protocol has
a usable sample.

**Unidentified** groups sockets without a single verified application by
protocol. **Kernel TCP lifecycle** groups closing sockets by state.
**Not running** lists saved applications with no observed running instance.
Expand it and press **Enter** on a program to inspect its saved rules.
Use **2** to edit individual rules. Group rows never grant permissions.
Searching reveals matching entries inside collapsed groups. Clearing the
filter restores the previous expansion state.

The plots show the most recent samples that fit, up to 60. Each direction
scales to its own peak. Rates are differences between cumulative observed
byte counts divided by elapsed sample time. TCP payload can include
retransmissions. UDP counts come from successful API operations. Neither
measurement proves network delivery. Unattributed bytes, when visible, are
included in the plots and kept separate from named programs.

The table keeps distinct users, executable revisions and Wine prefixes
separate even when names match. Select a row to inspect the available
identity and sockets. **Active** means a recent positive rate and a visible
socket. **Open** and **Listening** describe socket state. **Sampled** can
include traffic from a socket that has since closed. The demo also illustrates
pending and blocked examples. A dash means the client has no usable rate.
Counters restart after a change of daemon, observation epoch or visibility
scope. Partial data can omit traffic.

## Traffic settings, saved rules and app details

At 80 columns or wider, the right pane follows the highlighted application.
The accent border marks the focused pane. On smaller terminals, press
**Tab** to open details full screen. Select a row
to keep that application in view while traffic changes the sort order.
The pane shows the executable, user, PIDs, Wine prefix when available,
observed bytes, saved rule scopes and socket endpoints. For UDP, the fast
path indicator uses recent socket observations.

| Column | Meaning |
|---|---|
| P | Traffic priority. H, N and L mean High, Normal and Low. Priority needs a budget in the relevant direction. |
| UL / DL | Configured upload and download limits. `2.5M` means 2.5 Mbit/s. A leading `~` marks rounding. The pane gives the exact rate. |
| IR / OR | Saved incoming and outgoing application rules. |
| DOWN/s / UP/s | Sampled download and upload rates in bytes per second. |

For **P**, **UL** and **DL**, a trailing **+** indicates additional settings
for specific networks. **Zone** means only a network-specific limit is set.
**Off** means no limit for that direction and scope. Check the pane for
Internet and local network settings, budget directions, **Pending** changes
and **Saved only** entries. Only an administrator connection can read traffic
settings. **?** indicates unavailable data or missing application identity.
Configured limits do not guarantee coverage of every socket.

For **IR** and **OR**, **Not set**, **Unset** or a dash means there is no
app-wide rule. **Scoped** means only narrower rules exist. **Allow+2** means
an app-wide Allow and two scoped rules. Narrow rows abbreviate Allow, Block,
Scoped, Disabled and Expired as **Alw**, **Blk**, **Scp**, **Dis** and **Exp**.
The pane spells out the rules, ports, zones, protocol and expiry. Individual
connections can have different outcomes under current policy.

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
Use the desktop for presets, process and zone scopes, endpoint policies,
root sharing, specialized Wine consent and expired rules.

The daemon re-evaluates pending requests after a rule change. A winning
Block can close matching established TCP connections. Check the user,
program and scope before saving. If a target or version changes, refresh
and review it again. A lost acknowledgement leaves the result unknown.

## Reviewing a request

Review starts on **Later**. This leaves the request pending until the normal
deadline and advances to another request if one is waiting. The selected ID
stays fixed through queue reordering. Switching cards resets the highlighted
action. Resizing also resets the choice. If the full request does not fit,
enlarge the terminal before deciding.

The client sends one `decide` for one current request ID, its daemon
generation and scope `once`. The displayed scope comes from the daemon.
Read the UDP lease and queued-datagram details before confirming. For a
local connection, each direction is independent. Use the desktop for a
paired decision, a process permission, remembering a request, or Wine requests
requiring wider consent. Missing identity evidence never creates authority.

The daemon rechecks the owner, current policy and deadline. A successful
answer confirms the daemon's decision only. A timeout, unverifiable reply
or failed snapshot publication leaves the outcome unknown. The terminal
never resubmits automatically. Check the Decision Log before acting again.
