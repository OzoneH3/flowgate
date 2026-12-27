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

## Boot and recovery

With valid saved Incoming or Both protection, the [boot command](../cmd/flowgate/protection.go)
limits its read-only lookup of saved DHCP scopes to two seconds and local
interface discovery to one second. A failed lookup contributes no exceptions.
The other source can still supply its own scopes. A device that appears late
can miss DHCP until active protection takes over. If neither source succeeds,
the guard still runs with no DHCP exceptions. A verified guard with a saved
ruleset digest keeps its original scopes across retries.

If the kernel installed a guard but the final digest could not be saved,
startup reports failure. After restoring storage, retrying installation
atomically rebuilds that exact owned table without DHCP exceptions until
handover. This requires a matching private record, network namespace, table
token and kernel handle. A mismatch against a stored digest still stops
automatic recovery. Never remove a table based only on its name.

The temporary guard blocks new TCP and unestablished UDP in both directions
apart from those exceptions. Existing connections may continue. After a
verified handover, Incoming leaves outgoing traffic alone and Both applies
policy in both directions. Monitoring skips guard installation.

FlowGate leaves rollback of interrupted transactions to the daemon writer.
Protected startup refuses a missing or invalid policy database. Preserve the
database and its journal together. If the daemon cannot start, the API can
be unreachable while the guard remains in place. A running service alone
cannot confirm protection. Check the actual state, requested mode and cleanup
result separately. Use the [standalone recovery instructions](STANDALONE-RELEASE.md)
from a local console if needed. Explicit recovery to monitoring removes
protection and does not repair corrupt policy.

An installed system requires an explicit committed mode, including on the
first start in monitoring. If that mode is missing, invalid, unsafe or
unsupported, startup attempts a temporary guard and fails the unit. It
does not start a policy writer or expose a normal protection API. A new
guard in this state grants no DHCP exceptions. An existing verified guard
keeps its rules. DHCP and new remote management connections can be lost.
Use a local console. A failed unit alone proves neither filtering nor
cleanup. Consult both service logs and the [guard storage requirements](BACKEND-PHASE-9.md#local-master-follow-up).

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
