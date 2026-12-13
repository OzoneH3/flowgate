# FlowGate desktop

Open **FlowGate** from the application menu or run `flowgate-ui --show`
as your desktop user. The desktop uses local assets and Unix sockets to
talk to the daemon. It needs no Internet Allow rule. The [terminal
dashboard](../docs/TUI.md) can stay open alongside it.

## Find a view

Use the **Window** menu to return to a view or choose a layout preset.

| View | What to check |
| --- | --- |
| **Activity** | Expand an application to inspect processes and sockets. Select a row to see app details, live rates and policy. Use **Analyze connections** to recheck unidentified sockets or watch for 10 seconds. |
| **Rules** | Review, edit, disable or delete eligible saved rules. Check user, executable, direction, protocol, network and expiry. |
| **Pending requests** | Inspect the local and remote endpoints and the time left. Open **Results** to check a submission. |
| **Decision log** | Look up a request, the winning rule when recorded and the submitted verdict. |
| **Observed usage** | Review sampled totals. Administrators can opt into machine-wide [durable history](../docs/USAGE-HISTORY.md). |

Use **Settings** for units, Activity display source, popup scale and tray
behavior. The popup offers 75%, 85%, 100%, 115% and 125% scale. Administrators can
set **Decision timeout (seconds)** from 2 to 60 for new requests.
**Help → Icons and symbols** explains the indicators.
**Help → About FlowGate** shows build information.

## Control connections

1. Check the current firewall status. Monitoring shows activity while leaving
   protection off. Review [essential networking](../docs/ESSENTIAL-NETWORKING.md)
   before starting protection.
2. Open the firewall menu, choose the directions under **Continuous protection**
   and select **Check readiness**. Read any refusals before **Start protection**.
   The separate incoming evaluation is time limited.
3. For each request, read the identity and scope. In the popup, select
   **This connection only** for a one-time action. **Allow always** and
   **Deny always** save rules. In **Pending requests**, check **Remember**
   for a saved rule or **For a while** for a temporary process decision.
   Available choices depend on the daemon and identity evidence.
4. To change future behavior, review the [saved rule](../docs/RULES.md).
   A newly effective Block can disconnect a matching TCP stream. Use
   **Stop protection** to return to monitoring.

[Popup controls](PROMPT-PRESENTATION.md) · [Ended requests](REMEMBER-REVALIDATION.md) ·
[Network zone changes](AUTOMATIC-ZONES.md) · [Wine consent](../docs/WINE.md)

### Connection ownership checks

The firewall menu can periodically recheck established accelerated
outgoing IPv4 UDP connections. This machine setting defaults to on.
Turning it off can miss later changes of owner or executable. Initial
authorization, rule revocation, expiry and cleanup still apply. The
setting leaves TCP admission unchanged.

## Read the traffic display

The **UDP** menu controls extended monitoring independently of protection.
A dash or missing counter can mean unavailable measurements. For limits and
priority, check the selected network and controller status. Saving settings
can precede enforcement. See [measurements and shaping](../docs/TRAFFIC.md).

## Appearance

Use **Window** for layout presets and to reopen views. You can detach
the details and traffic chart panes. The chart’s menu controls its source
and time window.

For custom styles, the desktop reads regular files of up to 1 MiB each in
`$XDG_CONFIG_HOME/flowgate` (default `~/.config/flowgate`). The main window
and detached panes share `style.css`. Use `desktop-layout.css` for the main
layout, `pane.css` for detached panes and `permission-popup.css` for requests.
`theme.css` and `popup-theme.css` replace the bundled desktop and popup
themes respectively. Restart the UI after editing. Remove the overrides
to return to the bundled appearance. See the [allowed files](src/assets.ts).

## Login and windows

The application menu explicitly asks FlowGate to show its window. Managed
login can start the interface in the background. Use these commands as your
desktop user.

| Goal | Command |
| --- | --- |
| Enable login startup | `flowgate-ui --enable-autostart` |
| Check the managed entry | `flowgate-ui --check-autostart` |
| Remove the managed entry | `flowgate-ui --remove-autostart` |
| Restore a backed-up entry when available | `flowgate-ui --restore-autostart` |

**Keep running in the tray when the window closes** takes effect when the
desktop exposes a tray. If you can’t reach the tray icon, open **FlowGate**
from the application menu or run `flowgate-ui --show`. Press **Ctrl+2** for
Pending requests or **Ctrl+1** for Activity.

Choose **File → Quit FlowGate UI** to exit the interface. If a
confirmation appears, **Keep running** cancels the quit.

Quitting leaves the system daemon and active protection running. Unanswered
requests can time out. Check [diagnostics](../docs/DIAGNOSTICS.md) if the UI
says it is offline or a request never appears.

For development builds and UI checks see the [script guide](../scripts/README.md)
and [GUI inventory](inventory/README.md).
