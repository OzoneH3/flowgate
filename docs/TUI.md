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
- `--socket /absolute/path` selects another trusted FlowGate Unix socket.
  The default is `/run/flowgate-api/daemon.sock`. The daemon applies its
  normal user and administrator permissions. Run as your desktop user.
- `--help` prints the command options.

The client connects to the existing service and reconnects after outages.
It does not start protection, change settings, launch a desktop session,
start collection, or suppress the graphical popup. A foreground terminal is
required for keyboard interaction.

## Controls

| Key | Dashboard | Permission review |
|---|---|---|
| ↑ ↓ or K J | Select an application or scroll through its sockets | Choose an action |
| Enter | Open or close socket details | Confirm the highlighted choice |
| P | Open the earliest expiring request | Return to the dashboard |
| Tab or Shift+Tab | | Next or previous request |
| ← → or H L | | Choose Later, Allow once or Deny once |
| Esc | Return to the list and clear the message | Close without a decision |
| Home | Follow the top row | |
| R | Refresh, or reset the demo | |
| ? | Show help | Show help |
| Q | Quit the terminal client | Quit the terminal client |

## Interpreting the dashboard

The plots show the most recent samples that fit, up to 60. Each direction
scales to its own peak. Rates are differences between cumulative observed
byte counts divided by elapsed sample time. TCP payload can include
retransmissions. UDP counts come from successful API operations. Neither
measurement proves network delivery. Unattributed bytes, when visible, are
included in the plots and kept separate from named programs.

The table separates traffic sources and the ledger's application identities.
The same name may appear on several rows. Select one to inspect the available
identity and sockets. **Active** means a recent positive rate and a visible
socket. **Open** and **Listening** describe socket state. **Sampled** can
include traffic from a socket that has since closed. The demo also illustrates
pending and blocked examples. A dash means the client has no usable rate.
Counters restart after a change of daemon, observation epoch or visibility
scope. Partial data can omit traffic.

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
paired decision, a process permission, a saved rule, or Wine requests
requiring wider consent. Missing identity evidence never creates authority.

The daemon rechecks the owner, current policy and deadline. A successful
answer confirms the daemon's decision only. A timeout, unverifiable reply
or failed snapshot publication leaves the outcome unknown. The terminal
never resubmits automatically. Check the Decision Log before acting again.
