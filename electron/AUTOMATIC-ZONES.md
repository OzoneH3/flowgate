# Review a change to automatic network scope

The desktop displays the [daemon’s classification](../docs/AUTOMATIC-ZONES.md)
and reason. A custom prefix overrides automatic inference where allowed.
An existing configured-prefix rule keeps that model until explicitly migrated.

1. Open **Rule list** and select an eligible configured-prefix rule.
   Choose **Review automatic scope…** when available.
2. Check the addresses added and removed, examples, target and expiry.
   Automatic coverage can change when the network or registry changes.
3. Acknowledge the reviewed change and select **Confirm migration**.
   A changed rule, network or expired preview requires a fresh review.

The migration updates policy without starting protection. If the reply is
lost, inspect the rule’s current version and model before acting again.
