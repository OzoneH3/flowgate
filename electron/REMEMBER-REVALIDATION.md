# When a request ends during review

An expired or closed connection cannot be approved retroactively. Open
**Pending requests → Results** to see whether a decision or a rule save
completed. Check the exact request in the [Decision log](../docs/DECISION-LOG.md).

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
