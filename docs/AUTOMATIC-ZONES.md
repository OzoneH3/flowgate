# Local Network and Internet

A network zone describes the **remote peer**. A Local address can belong
to a VPN or another network you do not trust. Inspect the address and
classification reason before granting a zone-wide permission.

## How classification works

The daemon supplies Activity, prompts and rule matching with a common
network snapshot under `automatic-peer-v1`.

- Unspecified peers and listeners without a peer have no usable zone.
- Loopback, link-local, limited broadcast and supported local multicast
  scopes are Local. Global or reserved multicast can be unavailable.
- The longest matching custom Local or Internet prefix overrides automatic
  inference for eligible addresses. Loopback and link-local stay Local.
- Private IPv4 and IPv6 unique-local addresses are Local even when routed.
  This includes many private VPN destinations.
- Public and shared carrier addresses on a directly connected, non-tunnel
  LAN can be Local when the connected route agrees. Other globally reachable
  destinations and routed shared addresses are Internet.
- Special addresses without a classification, an unstable network snapshot
  or a namespace mismatch can leave the zone unavailable. Such traffic
  cannot match a Local-only or Internet-only rule. All-network policy
  can still apply.

See the [classifier](../internal/identity/automatic_zones.go) and
[bundled special-address registry](../internal/identity/data/iana-special.json).
The daemon checks the network revision on a reviewed change. A new
classification can invalidate a pending preview. Review the current scope
again. Reclassification alone does not close an existing connection.

## Existing zone rules

Configured-prefix rules (schema 4) keep their scope through ordinary edits.
New automatic zone rules use schema 6 and `filter.zone_model` set to
`automatic-peer-v1`. [Desktop migration](../electron/AUTOMATIC-ZONES.md)
is explicit. The [migration preview](../internal/daemon/zone_migration.go)
shows the coverage change at the current revision. Future route or registry
changes can alter automatic coverage.

Migration preserves the rule ID, target, action, ports and absolute expiry.
It updates the model and version. The save requires the current generation,
rule version, classification revision, matching token and rule-management
authority.
