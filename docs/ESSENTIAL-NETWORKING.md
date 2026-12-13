# Essential networking

DHCP bootstrap is automatic and requires no preset approval. Review DNS,
time synchronization and other services you depend on before enabling
outgoing protection. Keep a local recovery path available.

## What happens automatically

The boot guard allows specific DHCP client and server port pairs on current
non-loopback interfaces. Active protection narrows automatic coverage to
eligible interfaces and address families using NetworkManager profiles.
IPv4 uses `auto` and IPv6 uses `auto` or `dhcp`. Active protection refreshes
these scopes. Discovery failure cannot expand them. Previously saved DHCP
scopes can still apply.

The [bootstrap code](../internal/essential/bootstrap.go) does not save
general application permissions, enable protection or grant general access
to DNS, time servers, a LAN or the Internet. Applications reaching a local
DNS stub remain subject to explicit same-host rules.

## Optional service assistance

The administrator [API](API.md#operations) can review upstream DNS and time
service assistance. This is off by default. Inspect `essential-status`, then
request `essential-preview` with the selected `essential_options`. Review
each service, address, interface, port and exclusion. A durable ordinary
Allow that already covers the full proposal can make assistance unnecessary.

Apply only the reviewed selection with its current token. For removal use
`essential-remove-preview` followed by `essential-remove`. Check the receipt
and current inventory before retrying an uncertain result. These operations
manage the preset separately from starting protection.

The [review helper](../scripts/apply-essentials.py) has a specific preset
and fixed interface exclusions. Inspect them before use. Its `--dry-run`
option previews the proposal. Running without that option can write policy.
Use the API directly for a different configuration.

If connectivity fails, check [decision history](DECISION-LOG.md), the
affected direction and actual endpoints before adding an exception.
[Return to monitoring](STANDALONE-RELEASE.md#recovery-and-removal) locally
if needed.
