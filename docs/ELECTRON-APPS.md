# Applications that share Electron

A shared Electron executable can host different applications. FlowGate
labels supported matches **Best-effort application match**. The resolver
checks the user, runtime, application entry, process generations and package
evidence. This cannot attest to the code running inside the application.
Misleading package evidence can impersonate another application.

The [resolver](../internal/identity/electron.go) distinguishes a usable
match from an unverified runtime hint. A hint alone cannot authorize an
application-wide rule. A verified native process can have an eligible
process-only choice until it exits or the daemon restarts.

- A matching Chromium network service can use the application identity.
  Supported Node utilities have a separate package-scoped identity. That
  scope can include several extensions sharing the same package.
- Users, runtime paths and application entries remain distinct. An ordinary
  saved application rule can continue to match a same-path update when the
  resolver verifies the target again.
- An [ended request](../electron/REMEMBER-REVALIDATION.md) can offer a
  future rule when the daemon has retained sufficient evidence. A client
  cannot reconstruct that authority from a name or serialized claim.

Check [display names](APPLICATION-NAMES.md), executable and rule scope
separately. Independent helpers can appear under a launcher in Activity
and still require their own permissions.
