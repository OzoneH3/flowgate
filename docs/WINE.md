# Wine and Proton permissions

In **Pending requests**, check the Windows executable, user, Wine prefix,
direction and endpoints. The same executable in another prefix has a
separate identity. A launcher, display name or prefix alone cannot grant
permission to another program. A helper can serve several programs in one
prefix. A rule for that helper can therefore affect more than one launch.

## Verified application or reported connection?

**Verified application.** FlowGate checks the Linux socket and process
generations against runtime evidence. A broker can hold the Unix descriptor
while the Windows application owns the connection. When verification succeeds,
review the ordinary [application rule](RULES.md). A supported rule can
follow updates at the same verified target.

**Reported by Wine.** On some outgoing TCP connections, Wine can report a
specific process while FlowGate cannot verify every socket holder or the
loaded executable version. Read the warning. **Other programs sharing an
admitted socket can use it.** A reported connection has separate choices.
A normal application Allow cannot silently supply that additional consent.

| When offered | Scope |
| --- | --- |
| One connection | This request only. A retry may prompt again. |
| **5 minutes** | Matching retries from this running Wine process for up to five minutes |
| **Until this program exits** | Matching retries for the current process instance |
| **Remember for holder checks only** | Save consent for the specified holder-visibility limitation. This does not cover an unverified loaded version. |
| **Always allow** | Save consent for this account, on-disk executable version, prefix, network zone and TCP service. It can cover a fresh Wine report even when the loaded version or all holders cannot be verified. |

Read the preview carefully. Retry and saved scopes can include **any address
in the displayed zone** on that TCP port. Temporary consent is held in memory.
Saved consent can apply to future launches. Revoke a saved rule from
**Rule list**. Each admission still requires a current socket and matching
runtime evidence. A missing, conflicting or unsupported observation can
leave a request unavailable or blocked.

The [consent schemas](../internal/policy/wine_consent.go) keep holder
limitations and the broader on-disk version review separate. The
[temporary decisions](../internal/daemon/wine_retries.go) also bind the
broker, observer, Windows process generation and network context.

## When the observer times out at startup

If the first owner-table query times out, later traffic can start a fresh
observer for the same verified broker and prefix. The first three cooldowns
are 1, 2 and 4 seconds. After four timeouts, automatic attempts pause.
Wait at least 30 seconds, then use **Recheck Unidentified** in **Analyze
connections** while the socket is still visible. A manual attempt that
times out starts another 30-second cooldown.

Activity can start discovery in monitoring mode. Routine refreshes leave
a failed startup alone. A label in Activity describes an observation.
Each new request still needs fresh ownership checks and current policy.
Retry the connection if an earlier packet was dropped.

This recovery applies only to the initial query timeout. A changed broker,
an unsupported contract or an intentionally stopped observer cannot use
this retry. A timeout after startup can stop the shared observer for both
TCP and UDP in that broker session.

## Runtime support

- The [owner-table adapter](../internal/identity/table.go) recognizes Wine
  10.0 and numeric 11.x versions. A version match alone cannot verify a
  socket. Proton packages can include different Wine builds.
- Some [direct-client checks](../internal/identity/wine_direct.go) require
  an exact supported broker build and matching observer. The
  [restricted UDP descriptor check](../internal/identity/wine_udp_image.go)
  has its own build list. Support for one path does not imply the others.
- Activity can display the application identified **at connection open**.
  This historical observation cannot authorize a new request. An
  unidentified socket can still appear in the traffic view.
- Experimental [traffic shaping](TRAFFIC.md) has narrower eligibility
  than firewall decisions. Check the controller’s live binding.

For a failed launch, compare the [Decision log](DECISION-LOG.md) with the
exact target, time and retry. For development, see the
[isolated launcher regression](PROTON-LAUNCHER-REGRESSION.md).
