# Reviewing a permission

The **Remember** summary above Allow and Block shows the proposed rule.
**Any** leaves that field unrestricted within the other limits shown. For
incoming traffic, check the local service port. For outgoing traffic,
check the remote port. The rule expiry is separate from the decision
deadline. A process rule also ends on process exit or daemon restart.

The matching request count includes this request. FlowGate checks the
others again when saving, so the final number can differ. Older daemons
may omit the count. If the review changes, check the updated scope and
confirm again. Refreshing alone never submits a decision.

## When a request ends during review

An expired or closed connection cannot be approved retroactively. Open
**Pending requests → Results** to see whether a decision or a rule save
completed. Check the exact request in the [Decision log](../docs/DECISION-LOG.md).

**Request expired** disables every decision, duration and rule control on
that card. You can still inspect Details, move to another request or close
the window. For future access, review a fresh request or use the application
rule editor in Activity. If you already submitted a decision, wait for the
acknowledgement or use **Check result** when offered.

If the connection ends while the request is still open, check the available
options before its deadline.

- **Once** requires a live request. An application retry has its own ID.
- **For a while** can cover future connections from the same verified
  process while it remains alive. The lease ends on exit, expiry or daemon
  restart.
- **Remember** can still create a future application rule when the daemon
  offers a valid preview. Check the executable, user, Wine prefix where
  applicable, direction and every retained field. The daemon revalidates
  the target before saving. A changed target requires fresh review.

When a reply is lost, check the result and rule inventory before trying
again. A saved rule confirms policy only. The original connection may
have ended before any data reached its destination.

See [rule scope](../docs/RULES.md) and [daemon request handling](../docs/API.md).
