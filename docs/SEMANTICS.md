# What FlowGate enforces

The system daemon owns protection. The [desktop](../electron/README.md)
and [terminal](TUI.md) are clients. Check the reported **current state**
as well as the requested mode. A saved preference alone cannot tell you
whether interception is active.

| State or action | Effect |
| --- | --- |
| Monitoring | Observe activity and manage eligible settings without enabling firewall protection. |
| Continuous protection | Check readiness and explicitly start incoming traffic only or both directions. The daemon keeps the requested mode across restarts. |
| Incoming evaluation | A separate five-minute incoming trial. It has a deadline and its own readiness, start and stop operations. |
| Extended UDP monitoring | Collect measurements independently of firewall decisions. |
| Close a client | Leave the daemon running. Held requests can expire. |

The supported firewall paths concern TCP and UDP on the host. A direction
describes who initiated a connection. Incoming and outgoing rules remain
independent. TCP packet direction alone cannot identify the initiator.
Existing connections, protocol support, ownership evidence and other
firewall components can affect what FlowGate sees.

## Which rule wins?

1. Explicit [network endpoint rules](NETWORK-ENDPOINTS.md) are a separate
   machine-wide tier. Matching endpoint Block precedes endpoint Allow,
   then the smaller rule ID wins. An endpoint Allow can override an
   application Block.
2. Same-host traffic is allowed by default. Only rules specifically
   targeting loopback or the exact local address can override that default.
3. For application policy, verify the owner, executable and user. A missing
   or ambiguous identity cannot supply an ordinary application Allow.
   [Wine reports](WINE.md) have separate, explicit consent paths.
4. Match enabled, unexpired rules against the current identity and flow.
   For a given program setting the newest applicable saved setting takes
   precedence. Explicit root-principal matches displace inherited root
   sharing. A saved Wine consent is a fallback after ordinary matches.
5. For competing ordinary matches use the [evaluator’s order](../internal/policy/precedence.go).
   Process outranks application, then zone, then all programs. Break ties
   by higher priority, named zone over all networks, Block over Allow over
   Ask, user rule over preset, then smaller rule ID.
6. An eligible unmatched connection normally goes to Ask. Holding a request
   requires queue capacity and time. Unsafe attribution, overload or a
   missed deadline can result in a drop.

See [the evaluator](../internal/policy/policy.go) for the exact filters and
[rule scopes](RULES.md) for what follows an application update.

## Pending and established traffic

One-time decisions apply to the selected live request. Read the protocol
details on the card. TCP Once covers one connection. UDP Once can cover
a matching flow for 30 seconds. On an app-wide outgoing UDP Ask, allowing
once can discard queued datagrams while permitting subsequent ones.
An application may need to retry.

A paired decision requires a verified local pair. A broader saved rule or temporary decision
can resolve additional matching requests. A pending ID can end while the
user is reviewing it. Saving a rule afterward leaves that request ended.

Starting protection preserves eligible established TCP connections and
[confirmed UDP flows](../internal/hostfirewall/cutover.go) already tracked
by the kernel. A UDP flow can outlive its socket. Traffic on the same
addresses and ports can continue without a new rule evaluation until
the connection tracking entry expires.

During active protection, creating, enabling or editing a Block can
disconnect an established stream if that Block now wins where traffic
was previously permitted. This includes changes to priority and endpoint
scope. A TCP or combined TCP/UDP rule can trigger the check. A UDP-only
rule cannot. The [daemon](../internal/daemon/tcp_disconnect.go)
checks the protected direction, old and new decisions, live owner and exact
socket before acting. A failed or ambiguous check can leave the connection
open. Ownership can still change after the final check. Deleting a rule
does not by itself disconnect established streams.

## Startup and recovery

The [startup guard](../internal/hostfirewall/guard.go) can restrict traffic
while protection is being established. [Automatic DHCP](ESSENTIAL-NETWORKING.md)
has narrow bootstrap exceptions. Readiness failures and cleanup failures
need separate attention. Inspect the reported reason and current mode.
Use [diagnostics](DIAGNOSTICS.md) and [managed recovery](STANDALONE-RELEASE.md#recovery-and-removal)
for a failed transition.

A rule match explains policy at evaluation time. Use the
[Decision log](DECISION-LOG.md) for a request’s recorded outcome and a
receiver to verify delivery.
