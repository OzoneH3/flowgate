# Network endpoint permissions

**An endpoint Allow overrides application Block and Ask for every user and
program matching that endpoint.** This includes kernel and unidentified
traffic. Use an [application rule](RULES.md) when you need to restrict access
to one program.

An administrator can choose **Endpoint permission…** in **Rule list**.
Enter one remote unicast IP and an outgoing TCP port from 1 through 65535.
Select Allow or Block, set an expiry within 365 days or choose no expiry,
then review and acknowledge the scope. It applies when outgoing protection
covers that flow. Check the preview for current coverage.

- Hostnames, address ranges, loopback, link-local, multicast, scoped
  addresses, wildcards, UDP, incoming traffic and Ask are outside this scope.
- Matching endpoint Block takes precedence over endpoint Allow. Remaining
  ties go to the smaller rule ID. This is separate from application policy.
- Remove the exact rule version and review a new one to change scope.
  Removal or expiry affects future admissions. Existing TCP sessions can
  continue. Check the saved inventory after an uncertain reply.

## API

The administrator’s writable endpoint advertises `network-endpoint-policy-v1`.
Send `endpoint-rule-preview` with the current generation and `endpoint_draft`
containing `action`, `remote_address`, `remote_port` and `expires`. Use the
same draft and the 30-second preview token for `endpoint-rule-save`.
The daemon binds the review to the caller, generation and configured policy.
Conditional removal requires generation, ID and expected version.

[Endpoint rules](../internal/policy/network_endpoint.go) use schema 7 and
`network_endpoint`. The generic application editor cannot create, disable
or repurpose them. A schema compatibility refusal during rollback protects
the meaning of stored permissions.

When the log says `attribution_not_required`, the endpoint rule supplied
authority without identifying an application. `no_userspace_owner_observed`
means no holder was found in a complete observation. Neither result
identifies a particular kernel service or proves delivery.
