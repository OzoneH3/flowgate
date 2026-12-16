# M3 frontend integration contract v1

The [supported IPC contract](../TEMPORARY-UDP.md) supersedes the earlier administrator lab bridge. Use [the Go client](../../internal/daemon/temporary_udp_client.go) in the TUI and [the Electron main-process adapter](../../electron/src/temporary-udp.ts) in Electron. Both talk to the same daemon. This contract does not install a renderer handler or change an ordinary prompt.

## Interaction

Start every opening, replacement, reconnection and new review at **Block**. No saved Allow, silent approval, application suggestion, automatic resend, ordinary application rule, wildcard network, incoming service or automatic transfer to a replacement socket is available.

> This permission applies to every account on this computer. An unidentified app could have a hidden Block or Ask rule. Confirmed restrictions still apply. Replies require the same socket after a permitted send. Ending permission cannot recall packets already released.

1. Preflight using `list`, `status` and `features`. Hide mutation controls for unsupported or forbidden sessions. Explain unavailable protection, missing enrollment and attachment failure separately. Recheck server `actions` before acting.
2. Select a current named network and attachment, Local or Internet and a policy. Ask for the port when the chosen action needs it. Offer **Require positive clearance** and **Allow despite incomplete application attribution** distinctly. Never preselect the second option from a previous choice.
3. Choose **Watch for traffic**, **Ask automatically** or **Authorize in advance**. For a manual watch choose a port or explicitly select the first qualifying port. Automatic questions use the first eligible observed port. Both observation modes support retained and retry-only requests. Only one shared question can be open at a time.
4. Subscribe on a separate cancellable wait. On `review_created` inspect its ID. Display endpoints, stable reason, total matching flows, retained count and available actions. Refresh if an item changes while the dialog is open. Do not reopen a terminal review from history.
5. The initial proposed target is one selected address on one port for two minutes. Offer **Changing addresses on this UDP port** as a separate unchecked choice. A changed target, peer or duration requires a fresh preview.
6. Display the exact daemon preview and its machine-wide disclosure. Explain the effect on originals and future sends separately. Require all listed acknowledgements from the user. On stale state discard the pending token and re-present the reviewed facts. Do not reuse consent after a material change.
7. **Block** declines that live review immediately, even without a preview. An explicit dialog dismissal can call decline. A passive disconnect cannot approve anything. Refresh if another client has already answered.
8. Keep **End now** accessible independently of preview validity and display freshness. Send the original slot and epoch on the same connection generation. Confirm removal from inventory. Never substitute the newest epoch for the requested one. On an uncertain result read current state instead of reporting success.
9. Label a permission as activated only from a confirmed decision or current inventory. A held original may expire during the click. A successful decision can still result in a refusal. Distinguish a submitted verdict, local release, verified socket and independent remote receipt. Never show an application success indicator from any of these.

| Condition | Suggested wording |
|---|---|
| Automatic questions on | Watching this attachment and zone until protection stops, the attachment changes or you turn questions off. No permission created. |
| Watch open | Waiting for unidentified outgoing UDP. Nothing is allowed yet. |
| Live first original | First packet still eligible for checking. Delivery is unconfirmed. |
| Multi-peer exact choice | The first-packet deadline for this destination is unknown. A new send may be needed. |
| Confirmed original expiry | First packet expired. This permission can apply to future sends. |
| Retry-only | Original packet discarded. The application must send again. |
| Advance | No pending packet. Only future eligible sends can use this permission. |
| Active | Show exact scope, epoch-bound End, and time remaining. Replies need a valid send and the same socket. |
| No receipt after a lost response | Decision unconfirmed. Check active permissions and recent outcomes. |

**Clocks.** Use the request dispatch time on the trusted client, integer boot timestamps from the same snapshot and conservative rounding. `display` returns `refresh: true` at three seconds. Refresh on resume even if the client's elapsed clock paused. Show the watch deadline, first original deadline, preview validity and permission lifetime separately. Never manufacture a per-peer timer from aggregate retention data. For an exact choice with multiple observed peers use `peer-window-unknown`. No timer establishes a reply right.

## Notification lifecycle and human reading time

Use `temporary-udp-auto-review-v1` only after a deliberate choice on the authorized primary client. The setting is machine-wide and starts off. A nonempty `auto_review` can coexist with `idle`, `active` or a manual watch. Never invent a pending item or deadline from this flag. Explain that retained mode can hold other accounts’ eligible sends. Retry-only mode discards originals. Keep the hidden-restriction warning and separate confirmation in both modes.

Follow the current `sequence` with one outstanding wait. Each response can contain both a historical event and a more recent snapshot. Advance from `next` when present. If the event identifies an already closed question, show the current state. On reconnect read status first, including existing pending questions, then subscribe. Cancel a listener with Go `WaitContext` or the Electron `AbortSignal`. This closes only the read. An abandoned daemon wait can still occupy a slot until its bounded timeout. Use explicit `StopAutoReview` or `stopAutoReview` for the setting. Use **End** for each permission. See the [activation scope, manual precedence and cooldowns](../TEMPORARY-UDP.md#opt-in-review-notifications).

Negotiate `temporary-udp-interactive-preview-v1`. For interactive previews set `Interactive: true` in Go or `interactive: true` in Electron. The server may allow up to `features.interactive_preview_ms` (30,000). Never offer more than the returned `expires_ns`. A three-second input snapshot, a held original with at most five seconds, the two-minute review and a permission's own lifetime remain different clocks.

Refresh **status** before three seconds elapse and on resume. Electron main can call `previewRemaining(reviewed, refreshed, performance.now())`. Go callers must match generation, session, state revision and review, use the refreshed BOOTTIME and deduct elapsed time since dispatch. A fresh snapshot can update the display of an unchanged token. It cannot renew that token. Discard changed or expired previews. Require a new user-reviewed preview and explicit confirmation. When the original becomes ineligible, display the retry requirement and obtain the separate future-send acknowledgement. Never repeat a previous click after refresh.

## Clients

In Go, obtain `hello` from the existing primary socket's ordinary `list` request. Keep the token local. The following preview example assumes an operator has selected a pending review, chosen a peer from its inventory and requested the exact two-minute scope.

```go
client, err := daemon.NewTemporaryUDPClient(path, hello)
if err != nil { return err }
reply, err := client.Review(reviewID)
if err != nil { return err }
s := reply.TemporaryUDP
w := s.Review
if !s.Available || w == nil || w.ID != reviewID || w.State != "pending" {
    return errors.New("review is no longer available")
}
preview, err := client.Preview(temporaryudp.Request{
    Session: s.Session, Revision: s.Revision, AtNS: s.AtNS,
    Interface: w.Interface, Attachment: w.Attachment, Zone: w.Zone,
    Port: w.Port, Policy: w.Policy, Reply: "same-socket",
    Kind: "answer", ReviewID: w.ID, Target: "exact", Peer: selectedPeer,
    Interactive: slices.Contains(hello.Capabilities, temporaryudp.InteractiveCapability),
})
if err != nil { return err }
// Display preview.TemporaryUDP.Preview. Store preview.PreviewToken privately.
// Only a separate, explicit user action calls client.Confirm(token, consent).
```

In Electron, instantiate the adapter in the main process. Expose narrow, validated UI intents only. Never let a renderer choose a daemon path or claim authority. Map a prompt handle to its token in trusted memory and invalidate it on disconnect. The adapter consumes a token on the first attempt, even if acknowledgement fails.

```ts
const client = new TemporaryUDPClient(backend)
const {state, requestedAt} = await client.status()
const view = display(state, performance.now() - requestedAt)
if (view.refresh || !state.actions.includes('watch')) return
const link = state.attachments?.find(a => a.interface === selectedName)
if (!link || !state.session || !state.revision || !state.at_ns) return
const result = await client.watch({
  session: state.session, revision: state.revision, at_ns: state.at_ns,
  interface: link.interface, attachment: link.attachment,
  zone: selectedZone, policy: selectedPolicy, port: selectedPort,
  mode: 'retained'
})
const wake = await client.wait(result.state.sequence!, abortController.signal)
if (wake.state.notification?.code === 'review_created' && wake.state.review) {
  const inspected = await client.review(wake.state.review.review_id)
  // Recheck inspected.state.review before displaying any action.
}
```

For advance, pass `kind: "advance"` to `preview` with the same snapshot and service fields, a selected IPv4 `peer` and no review ID. For changing addresses, explicitly use `target: "one-port"` and omit `peer`. The Electron adapter fixes `reply` to `same-socket`. Both clients support direct `decline(reviewID)`, `end(permissionID, epoch)` and `receipt(token)`, with exported Go method names capitalized. When the transport fails during confirmation, use `receipt` once on the same generation. Do not follow an unknown receipt with another approval.

For automatic notifications, use the same validated attachment and stamp. This example starts only after the user has selected the setting, mode and policy. A normal status refresh must never issue this command.

```ts
if (!control.capabilities?.includes(TEMPORARY_UDP_AUTO)) return
if (!state.actions.includes('auto-review')) return
const enabled = await client.autoReview({
  session: state.session!, revision: state.revision!, at_ns: state.at_ns!,
  interface: link.interface, attachment: link.attachment,
  zone: selectedZone, policy: selectedPolicy, mode: selectedMode
})
// Keep enabled.state.auto_review?.auto_id for the explicit Stop action.
// On an event, fetch the current review. Never call confirm from the listener.
```

The corresponding Go methods are `client.AutoReview(q)`, `client.WaitContext(ctx, cursor)` and `client.StopAutoReview(id)`. Require `temporaryudp.AutoCapability` in `hello.Capabilities` for the setting. Configure `q` with only session, revision, BOOTTIME, interface, attachment, zone, policy and mode. Never include a port, peer, consent, rule or owner in the opt-in.

## Example wire requests

Identifiers below are illustrative and cannot be reused. These are separate interactions. The confirmation shows a human-approved exact informed choice while the first original remains eligible.

```jsonl
{"version":1,"operation":"temporary-udp-watch","generation":"demo","temporary_udp":{"version":1,"session":"1","revision":"18","at_ns":"1146485212948","interface":"ens18","attachment":"3153269859","zone":"local","policy":"informed","mode":"retained","port":37001}}
{"version":1,"operation":"temporary-udp-wait","generation":"demo","temporary_udp":{"version":1,"after":"8"}}
{"version":1,"operation":"temporary-udp-review","generation":"demo","temporary_udp":{"version":1,"review_id":"947433449179285105"}}
{"version":1,"operation":"temporary-udp-preview","generation":"demo","temporary_udp":{"version":1,"session":"1","revision":"19","at_ns":"1146671669508","interface":"ens18","attachment":"3153269859","zone":"local","policy":"informed","kind":"answer","review_id":"947433449179285105","target":"exact","peer":"10.77.1.2","port":37001,"reply":"same-socket"}}
{"version":1,"operation":"temporary-udp-confirm","generation":"demo","preview_token":"example-only-no-authority","temporary_udp":{"version":1,"machine_acknowledged":true,"hidden_risk_acknowledged":true}}
{"version":1,"operation":"temporary-udp-receipt","generation":"demo","preview_token":"example-only-no-authority","temporary_udp":{"version":1}}
{"version":1,"operation":"temporary-udp-end","generation":"demo","temporary_udp":{"version":1,"permission_id":"s0","epoch":"1683685232478846052"}}
```

An actual notification returned with a full authorized snapshot had this shape.

```json
{"sequence":"9","at_ns":"1146494606602","code":"review_created","reason":"multiple_candidates","review_id":"947433449179285105","item_id":"4058099585174435278"}
```

## Replaying authorized and refused states

The [fixture file](../../electron/test/fixtures/temporary-udp-v1.json) contains 22 real `temporary_udp` response objects captured through daemon IPC in isolated guests, without the root preview tokens. Use the original snapshots as immutable inputs. `read_only`, `inactive`, `idle`, `waiting`, `notification`, `pending`, `preview`, `active`, `receipt`, `permissions`, `ended`, `advance`, `short`, `expired`, `retry_watch`, `retry_only`, `retry_preview`, `refused`, `declined`, `closed`, `outcomes` and `outcomes_next` cover the display states. Test an older daemon by omitting the capability in the ordinary connection view. No receiver result is implied by these frames.

Run from the checkout with the project's Electron dependencies installed.

```sh
(cd electron && npm run build && node --test test/temporary-udp.test.cjs)
node docs/temporary-udp/contract.mjs
node --test docs/temporary-udp/contract.test.mjs
```

The [desktop fixture](../../electron/test/fixtures/temporary-udp-desktop-v1.json) contains 22 additional responses from a single-interface guest. Replay them with `loadStates(true)`. Check `enabled`, `notification`, `preview`, `refreshed`, `disabled_active`, `retry_only` and `declined`. The refreshed status follows a pause longer than the legacy preview lifetime. The fixture intentionally omits every token.

The executable contract uses the production main-process parser and clocks. It never submits a request.
