# Choosing a permission

First check **who**, **where** and **for how long**. Compare the user,
program path, Wine prefix if present, direction, protocol, endpoints and
network with the daemon’s scope preview. A name, icon or parent process
alone cannot authorize a connection.

| Intent | Choice | What can match later |
| --- | --- | --- |
| Answer a single request | **Once** | A retry can prompt again. The admitted connection can continue. |
| Answer for a running process | **For a while** | New matching connections from that process in the same direction, until expiry, process exit or daemon restart |
| Remember the reviewed scope | **Remember** in Pending, or the popup’s **always** action | Future requests matching the saved fields, subject to expiry and other rules |
| Decide separately next time | **Ask** on a saved rule | A matching request waits for an answer when Ask wins |

The daemon supports temporary choices of 15 seconds, 1, 5, 10 or 30 minutes,
and 1 hour when advertised. Even a short process lease can cover other peers
and ports. Check the duration shown. [Reported Wine connections](WINE.md)
have their own choices and limits.

## Edit a saved rule

Open **Window → Rule list** on the desktop. Inspect the rule’s user and
target before changing its action or expiry. In **Activity** select the
application or an eligible process to start from an observed target. The
[terminal](TUI.md#editing-an-application) can edit supported application
actions and traffic settings.

- **Allow** permits a match when it wins. **Deny** (Block) refuses it.
  **Ask** requests a decision. A blank indicator means there is no setting
  at that displayed scope. Other policy can still match.
- Keep incoming and outgoing separate. For an incoming service check the
  local port. For an outgoing connection check the remote port. Review
  whether the rule covers TCP, UDP or both. Omitting an address, port or
  protocol restriction broadens the scope.
- Choose **Local Network**, **Internet** or all networks as appropriate.
  [Automatic zones](AUTOMATIC-ZONES.md) can change with the network.
- Ordinary supported application rules can follow updates at the same
  verified identity and executable path. Moving a program or changing
  account or Wine prefix can change its identity. Process rules bind a
  specific native process instance. PID reuse does not transfer them.
  If FlowGate loses proof of the instance, Activity marks the target
  unverified. A conditional **May deny** can still block a matching flow
  if FlowGate cannot exclude that instance. A verified sibling keeps its
  own policy. An unverified process Allow cannot grant access. A retired
  instance is inactive.
- [Shared Electron runtimes](ELECTRON-APPS.md) can have a best-effort match.
  Read its limitations. Root sharing requires a separate explicit eligible
  scope. [Administrator access](AUTHORIZATION.md) alone gives no application
  permission to a root process.

A changed target, expired preview or version conflict requires a fresh review.
Disabling preserves the record. Deleting removes it. Check what other rule
would take over before either change.

## Why did a different rule win?

[Endpoint permissions](NETWORK-ENDPOINTS.md) for a specific outgoing TCP
address and port can override application policy **for every user and program**.
For ordinary matches the target order is process, application, zone, then
all programs. Priority and other tie breakers apply within those targets.
Read the [evaluation order](SEMANTICS.md#which-rule-wins) for exceptions.

Saving a rule changes policy. It can also settle matching pending requests.
A newly winning Block can close an established TCP connection during active
protection, including after a priority or address edit. This depends on
[live ownership and socket checks](SEMANTICS.md#pending-and-established-traffic).
Look in the [Decision log](DECISION-LOG.md) for the outcome of
a particular request. Current Activity indicators can change after the event.
