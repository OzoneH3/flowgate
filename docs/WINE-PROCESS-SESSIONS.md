# Windows process permissions through Wine and Proton

**Experimental and disabled by default.** The option covers one verified Windows execution. The usual Wine owner table can identify an application for saved policy even when it cannot prove an exclusive live handle and a Linux client lifetime. A standard Wine or Proton installation with that table alone remains ineligible.

## Runtime prerequisites

The [read-only server observer](../experiments/wine-session-provider/README.md) is a separate build for controlled prefixes. Its build script checks supported server sources and protocols. No runtime is installed by the daemon. The server runs as the desktop user. The daemon requires a privileged observer, the existing reviewed PE helper and an explicit list of one to four distinct approved server SHA-256 digests via `--wine-session-provider`. Each entry is `wine:<64 lowercase hex characters>` or `proton:<64 lowercase hex characters>`, separated by commas. An absent option selects no providers. The operator supplies the runtime family label. Identity depends on the actual running server digest, its process generation, the runtime session, the verified program and prefix.

The server checks local root credentials and returns observations only. A local administrator can query the observer or exhaust its slots. Keep trusted runtime inputs and the daemon in the same PID, network and mount namespaces. A supported build in a different mount namespace cannot use this permission. Containerized game runtimes may therefore remain ineligible. A supported label, server name or executable path alone cannot select a provider.

## Control protocol

The [existing Linux process contract](PROCESS-SESSIONS.md#until-this-process-exits) is unchanged. Check every writable `list` response for `wine_process_session_capability` equal to `wine-process-session-v1`. Its presence depends on a visible eligible pending event or active permission. An empty initial response may omit it. On the chosen pending event require `wine_process_session` equal to `process` with `wine_execution`. For `unsupported`, show `wine_process_session_reason`. Do not infer eligibility from a runtime table, a display name or a previous response.

Use **Until this process exits**. Show the Windows image and verified prefix, Windows PID and creation time, the corresponding Linux process and the server separately. The [execution fields](../internal/identity/wine_execution.go) include `windows_pid`, `creation_time` as a decimal FILETIME string, `linux_pid`, `linux_start`, `broker_pid`, `broker_start`, `runtime`, `version`, `provider_sha256` and the observer's `generation`. The two Linux starts are tick strings. The request's top-level generation always belongs to the daemon.

Start with current address and current service. Select any address or any service separately and explicitly. Service is the remote port on egress and local port on ingress. The direction, protocol, local address, network and interface remain fixed. Other instances, helpers and launchers need independent policy decisions.

```json
{"version":1,"operation":"process-session-wine-preview","generation":"DAEMON_GENERATION","id":"REQUEST_ID","action":"allow","session_match":{"address":"current","port":"current"}}
```

Use `allow` or `block`. Each selector accepts `current` or `any`. Review the complete `process_session_preview.permission`, including its description, executable revision and UID. A Windows permission has `lifetime` equal to `windows-process`, the Linux client in `pid` and `start`, and the separate `wine_execution` record. The `matching` count is the number of matching pending requests seen at review. The token can expire earlier than the displayed process lifetime. Obtain a new preview when any selection changes.

```json
{"version":1,"operation":"process-session-wine-confirm","generation":"DAEMON_GENERATION","id":"REQUEST_ID","action":"allow","session_match":{"address":"current","port":"current"},"preview_token":"REVIEWED_TOKEN"}
```

Clients never submit a PID or executable to select the target. Native and Windows tokens cannot be exchanged. The response carries `process_session` and the confirmed `settled` requests. Each secondary request needs an independent fresh match. Reconcile uncertain submissions against `wine_process_sessions` by reviewed permission ID and event ID before considering another decision. End now uses [process-session-revoke](PROCESS-SESSIONS.md#inventory-and-revocation). The bounded, in-memory `wine_process_session_ends` list reports `id`, `uid`, `ended_at` and `reason` from the last 64 retirements across the daemon, filtered for the caller. Older rows can disappear. Daemon restart clears all three kinds of state, including unconfirmed reviews. No rule is saved.

## Evidence at the decision boundary

| Observation | Required result |
|---|---|
| Kernel socket | One unambiguous socket with matching namespace, account, cookie, inode and protocol. A fresh kernel recheck must agree. |
| Windows table | One matching raw row in both complete family-specific snapshots, with the same image, Windows PID and creation time. |
| Additional server proof | Two matching handle queries on that exact cookie and inode. One process-local handle across the per-process and global tables. No duplicate installed broker descriptor or pending process-channel message. |
| Linux process join | Reciprocal kernel Unix peers, a unique broker and client on their respective message-channel ends, and matching process credentials, start ticks, executable revisions, namespaces and prefix identity in the live checks. |
| TCP | During the supported connection attempt the server alone holds the Linux socket. The client must own the verified Windows handle and the other end of the verified message channel. An additional TCP descriptor holder is refused. |
| UDP | The exact server and the verified Linux client both hold the socket. An additional holder or missing client is refused. |

The admission process checks the socket and both channel ends in two fresh holder censuses. A duplicate Windows handle, even in the same application, cannot satisfy this contract. The daemon also checks the Windows executable against the mapped image and revision. A watch registered by the server on the specific Windows process object accompanies pidfds for both Linux processes. The watch ends at last user thread, process teardown or server shutdown. An unavailable watch, observer loss or a changed identity prevents further use. Losing exclusivity on a particular socket makes that socket ineligible. It cannot grant access to another process.

The same current Ask, matching policy, explicit rule precedence, network scope, expiry and [rule edit checks](PROCESS-SESSIONS.md#rule-edits-and-expiry) apply on each use. A replacement socket requires fresh proof. A frozen batch can share one observation of its own flow. Retained admissions resolve again. Allow writes and retries poll lifetime and check deadlines and invalidation. The final poll and kernel verdict are separate operations. Snapshot checks cannot prevent hostile same-user transfer or detect every descriptor queued elsewhere. Revocation governs future decisions. It does not tear down established TCP or retract connection-tracked UDP replies. A slow or incomplete observation can drop a short-lived packet.

## Fixed timers

[Scoped temporary decisions](SCOPED-TEMPORARY.md) use separate operations.
Process scope retains the same Windows execution checks until exit or the
fixed cutoff. Explicit application scope may cover later instances of the
same verified image inside the same live server and prefix. It releases
the initial client watch while retaining the broker pin and observer
generation. Each new decision still needs a fresh verified client and
exclusive effective socket ownership. Stock table corroboration alone
cannot create either kind of timer.
