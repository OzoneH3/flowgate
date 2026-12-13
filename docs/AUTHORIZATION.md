# Who can see or change traffic?

The installed service runs as root. The desktop and terminal run under the
user’s account. The daemon authenticates each Unix connection using kernel
peer credentials and the configured socket owner. The request cannot
assign itself a user ID or an administrator role.

| Boundary | Effect |
| --- | --- |
| Installed primary socket | The selected peer and root can reach the policy API subject to socket and daemon checks. |
| Companion `.monitor` socket | Read-only observations. It cannot change policy or answer requests. |
| User role | User-scoped policy and measurements where available. Machine-wide data can be withheld or reduced. |
| Administrator role | Root or the configured administrator can see machine scope. Write operations still require the appropriate controller and permissions. |
| Private observer | Activity is limited by the observer’s own visibility. It does not activate protection. |

Check `permissions` on the current [API](API.md) response. Rule management,
machine rules, measurements, extended monitoring, evaluation, continuous
protection and live decisions have separate gates. A running service can
still be in monitoring mode. During active protection or evaluation, clients can answer live requests
only through an authorized writable endpoint.

The machine view can include other users’ processes, endpoints and history.
Ordinary peers lose foreign process details, mixed-user sockets and
machine-wide counters where they cannot be projected safely. Treat exports,
diagnostics and screenshots as private.

## Rule identity

The person administering a rule and the process it matches can be different.
Review the target user and executable. Ordinary application permission does
not extend to root, a child, a launcher or another Wine prefix. Eligible
explicit root sharing is a fallback when no explicit root-principal rule
matches. [Endpoint policy](NETWORK-ENDPOINTS.md) is a separate machine-wide
choice. See the [permission checks](../internal/daemon/permissions.go) and
[rule evaluator](../internal/policy/policy.go).
