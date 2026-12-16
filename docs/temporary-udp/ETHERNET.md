# Temporary UDP on a wired desktop

The verified receiver can cover one Ethernet adapter. A second adapter is optional. Protection still requires the ordinary Linux prerequisites, a matching cgo build with the embedded UDP program, BPF and TCX support, the correct cgroup hierarchy, compatible packet metadata and a successful readiness check. The desktop user needs the existing administrator authority on the writable primary socket.

## Why one interface works

The ingress program is attached once per enrolled interface. The send, reply and socket-close checks use the same cgroup and maps regardless of the interface count. The previous lab always created two ingress attachments and named both in its firewall and recovery inventories. No ownership check required a packet to cross two links.

The daemon validates one or two distinct names and device indices. A single-device journal has an empty second name and no second ingress program. The nftables boundary and interception rules cover exactly the enrolled names. Permissions still select **one current attachment**. Adding a second device cannot extend a permission to it.

## Standalone build and opt-in

`make package` uses the tagged Linux backend and embeds the receiver program. An untagged development build can negotiate the protocol but reports `unsupported_build`. A matching build alone grants no permission. The packaged launcher reads the optional administrator setting `/etc/flowgate/udp-receiver.json` at daemon startup. A missing setting leaves the old service behavior in place.

Example for a desktop with a single adapter named `enp3s0`

```json
{"schema":1,"interfaces":["enp3s0"],"temporary":true}
```

* The directory and regular configuration file must belong to root and be protected against group and other writes. Use a single private file, mode 0600, at most 4096 bytes. No symlinks, hard links to the file, duplicate keys, extra keys, empty names or wildcard selection.
* Set `temporary` to `false` for receiver verification alone. For two explicitly reviewed devices, list both names in `interfaces`. Interface names come from the target system. There is no default-route selection.
* The equivalent explicit daemon options are `--udp-receiver-interfaces enp3s0` and, separately, `--temporary-udp`. The privileged daemon also needs `--allow-protection --administrator`. Never pass either enrollment or a permission through frontend-supplied startup arguments.
* Use continuous protection in **both** directions. Incoming-only and bounded evaluation are unavailable while enrolled. Begin a configuration change from a verified monitoring state. A running service does not reload this file. Keep the matching executable and enrollment available for recovery.
* Validate the negotiated `temporary-udp-status` response after startup. The reason is `not_enrolled` without enrollment, `disabled` for receiver-only and `protection_inactive` until the enrolled protection is active. The firewall, link and ownership checks can still report other refusal reasons. Invalid configuration stops startup.
* Automatic review starts off. A separate, explicit action enables questions on the current attachment and zone. It never writes the configuration file. Without a reviewing client, retained packets still reach their existing deadlines. See [the review workflow](README.md).

## Recovery and transitions

Stop protection and confirm cleanup before changing interfaces, disabling enrollment, changing builds or attempting an incompatible rollback. Stopping retires active temporary authority. The negative connection ledger prevents a former exception from being treated as an ordinary preserved connection at reactivation. A still-live retired row can delay unenrolled protection. Keep the same enrollment or allow the row to age out. Never clear the ledger, network connection table or pins manually.

Use the matching verified release's local recovery workflow after service failure. It sets monitoring intent and stops the consumer before invoking `protection-recover`. The backend checks the receiver lock, state directory, namespace, enrollment, embedded object, generation, recorded program and map identities and owned boundary. A competing live owner, foreign objects, an unsupported link, or a previous development journal without that ownership evidence can prevent cleanup. Complete Stop with the matching earlier build before migration. A recovery command cannot change the persistent desired mode by itself.

The launcher reads enrollment only in a standalone package. Neither the installer nor the desktop chooses adapters or writes this file. The isolated package check covers launching the packaged backend, its protected API and exact-owner rescue. An installed upgrade, downgrade, uninstall and distribution service policy still need separate qualification.

## Compatibility limits

| Environment | Scope |
|---|---|
| One or two named wired devices | Only qualified IPv4 unicast. Local and Internet remain separate. Network names describe interfaces, not the identity of a household or location. A relevant address, route or link transition retires old authority. |
| Wireless | A wireless device is ineligible for direct enrollment. An ordinary application can still use its usual policy on a separate interface. Roaming between access points can preserve the interface, addresses and zone revision. Support needs current association and disconnect evidence plus a reliable fence across roam, reconnect, driver reset and lost events. |
| Additional VPN or overlay | The tunnel cannot be selected as an Ethernet attachment. Ordinary traffic still requires the application and its carrier to pass their own checks. A same-port pair of different carrier sockets can prevent complete exchanges. No hidden relaxation or automatic fallback applies. |
| Packet and connection marks | Only independently verified disjoint use is compatible. The compatibility reader checks stable rule identity and narrowly supported masked connmark operations. Opaque or overlapping use remains a refusal. |
| Native WireGuard or XFRM | The existing protection readiness restriction remains. An activation attempt can enter degraded protection. Use explicit Stop and inspect cleanup before changing configuration. |
| Shared descriptors and replacement | Socket selection cannot identify every possible reader or revoke buffered bytes. A new socket needs its own authority. A matching address and port alone cannot inherit an old permission. |

Hardware Wi-Fi, particular VPN policies, ordinary application behavior on every desktop, and actual multiplayer session success cannot be inferred from these checks.
