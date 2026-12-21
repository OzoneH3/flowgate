# Renewable Wine and Proton UDP ownership

The supported shaping interface remains `WineObservers.ResolveShapingTCP`.
A group containing UDP returns nil before discovery. There is no positive
`ResolveShapingUDP` provider. Callers must report unsupported runtime evidence,
withhold a binding and withdraw any proof that cannot be renewed. A successful
firewall decision supplies no shaping authority.

## What the observer can prove

The packet resolver checks current Linux evidence, including the socket,
the process cohort and the runtime session. For restricted descriptors it
can join two schema 3 UDP owner tables with process and loaded image
evidence. The packet supplies the destination and, where needed, the
outgoing device. These checks stay in the packet path.

In [Wine's socket enumeration](https://raw.githubusercontent.com/wine-mirror/wine/wine-11.0/server/sock.c),
`enum_udp_endpoints` exports an owner and local bind. A repeated row can
reflect another handle. [The handle inventory](https://raw.githubusercontent.com/wine-mirror/wine/wine-11.0/server/handle.c)
does not export a join from that row to the kernel socket cookie. The
pinned FlowGate table probe likewise has no such field. Per-process
descriptor visibility cannot establish which process holds each server
handle. Count stability does not identify a socket generation.

`TestWineUDPOwnerRowsCannotIdentifySocketGeneration` constructs two
observations with different cookies, inodes and peers that have identical
Windows rows. This tests the information available from the table join
alone. It does not assert that the firewall would accept a replacement.

| Case | Shaping eligibility with current probe |
| --- | --- |
| Connected unicast upload, one client | Unsupported even with a unique Linux tuple. The handle to socket join is missing. |
| Several handles or clients, same executable | Unsupported. Equal images and counts cannot bind every handle to the socket. |
| Different applications sharing a socket | Ambiguous. No per-application binding. |
| Different prefixes or restarted runtime | Independent proof required for each live session. Never carry a binding over. |
| Unconnected or multiple peers | Unsupported. The Windows table also lacks destination and zone evidence. |
| Download or incoming reply | Unsupported. Outgoing observation cannot establish an inbound match. |
| Incomplete evidence or missing observer | Unknown owner. No publication or renewal. |

## Requirements for a future provider

Use the proposed contract in [the shaping handoff](OWNERSHIP-SHAPING.md).
An initial request and each renewal need fresh, independent observations
around a complete Linux census for the frozen input set. Bind every live
Windows handle including inherited and transferred handles to the same
socket object. Require current process generations, credentials, executable
revision, prefix, runtime generation, socket cookie and inode, namespace,
local bind, peer, interface and current configuration generation. Require
consistent complete bookends and a final live publication check. Expiry,
replacement, ambiguity, lost evidence or generation change invalidates
the result. A new request must start from scratch. No existing runtime
returns a verified example under this contract.

## Separate TCP shaping experiment

The `winegroupedtcp` test build tag enables shared raw Windows TCP
observations inside `ResolveShapingTCP`. It is off in distribution builds.
The existing maximum group size, dedicated observer lock, runtime and
prefix boundaries, image checks and two Linux observations still apply.
Every member has to be present before the first query. Each family has
a separate raw table. The first table can be read only during preparation.
The closing table starts after every included first check and after the
second Linux observation. Neither table leaves the locked group. Missing
rows still trigger independent reads. An independently refreshed Linux
observation needs a fresh first table. No status, selected row, binding
decision or permission is shared between sockets.

This experiment can lower cost per proof while increasing total CPU on
a busy controller that can now finish more renewal rounds. Compare both
metrics and remaining lease margin before considering deployment. It
does not change cadence, extend a lease, identify UDP handle owners or
supply firewall permission.

## Phase 6 capability review

The reviewed [Wine socket server](https://github.com/wine-mirror/wine/blob/master/server/sock.c)
and [Valve Wine socket server](https://github.com/ValveSoftware/wine/blob/bleeding-edge/server/sock.c)
both walk socket handles for UDP endpoint enumeration. The exported
[server protocol](https://github.com/wine-mirror/wine/blob/master/server/protocol.def)
describes the local endpoint and owner. No current kernel socket
generation is present in that row. The separate handle inventory cannot
supply a verified join across two changing inventories. Acquiring a
descriptor through a duplicated handle would introduce another holder
and would still require complete, generation-checked enumeration of
all other holders. The private server protocol also varies across
runtime builds.

A future runtime provider would need a versioned, read-only snapshot
that joins every live handle to a specific socket object, reports the
runtime and process generations, and detects concurrent handle transfer
or incomplete enumeration. FlowGate would need to verify that object
against current Linux socket and holder evidence, repeat the observations
at renewal, and invalidate on any lost prerequisite. Unconnected sockets
would additionally need independent destination and reply scope.
Connected sockets, single-handle cases, shared handles and additional
prefixes all retain the same Unsupported result for renewable UDP today.
This assessment does not qualify any commercial game or untested runtime.
