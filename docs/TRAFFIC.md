# Read traffic and set limits

In **Activity**, select a program to see its processes and sockets. Check
the observed user, direction, protocol and endpoints before treating a row
as the source of traffic. [Names and icons](APPLICATION-NAMES.md) help
locate programs. They carry no permission authority.

## What the counters measure

| Measurement | Included | Limits |
| --- | --- | --- |
| TCP | Transport payload sent and received. Upload includes retransmissions. | Download counts payload accepted by TCP even if the application has yet to read it. |
| [Extended UDP](DAEMON-UDP.md) | Bytes reported by supported socket send and receive operations | Requires a running compatible collector. Truncation and batching can affect the count. |

Rates use changes between samples. A dash means a value is unavailable.
Short connections and bytes near close can escape sampling. An incomplete
snapshot or a counter reset can break continuity. Keep TCP and UDP separate
when comparing totals. These measurements cannot establish remote delivery
or a provider’s billed usage.

The daemon can show sockets with shared, incomplete or unknown ownership.
A socket can be visible even when the evidence is insufficient to offer an
application rule. The optional TCP initiation collector adds evidence about
the connection opener. Listening, connected and observed packet direction
are different properties. [Wine opening evidence](WINE.md) describes the
connection at the time it opened.

## Usage after a connection closes

**Observed usage** retains sampled deltas in memory. Restarting the daemon
starts a new interval. The ledger bounds the number of application and
source entries and socket baselines. Look for coverage breaks and capacity
warnings. Administrators can enable [durable history](USAGE-HISTORY.md)
for measurements across restarts.

## Experimental shaping

Use the Activity traffic controls or the [terminal editor](TUI.md#editing-an-application)
to set upload and download limits or Low, Normal or High priority. You need
administrator access, a compatible controller and an eligible interface.
Check the selected application, user, scope and units before saving.

- A limit for all networks is shared across the application’s eligible
  sockets. A Local or Internet limit adds a ceiling within that zone.
  FlowGate tracks up to 2,048 sockets on the selected interface, with
  a ceiling of 1,024 for one application and 64 reserved slots per potential
  application. Idle connections count. Wine has a separate eight-socket
  proof limit. See [coverage and timing](BANDWIDTH.md).
  Traffic on sockets still awaiting discovery or beyond that limit can
  exceed the cap. Check for **Partial** coverage and the specific reason
  `binding capacity reached` if a parallel download runs faster than expected.
- Unclassified traffic uses the all-network setting. Clearing a zone override
  restores inheritance. Explicit Normal and inherited priority can differ.
- Priority affects competition under a configured budget for that direction.
  Without the corresponding budget it stays dormant. A priority is no
  guarantee of bandwidth, ordering or latency.
- Settings can be stored while an application is inactive. Check live
  eligibility and application status after a save. Wine shaping requires a
  freshly verified outgoing TCP connection.

Shaping never grants firewall access. See the [controller](../internal/uploadshape/manager.go),
[zone settings](../internal/uploadshape/zones.go) and [Wine binding](../internal/uploadshape/wine.go).
