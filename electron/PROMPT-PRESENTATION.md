# Reviewing a permission popup

The popup starts at **560 × 448 logical pixels** at the default scale,
subject to the available work area. Each request uses the same footer.
Moving through the queue, changing duration and opening Details leave the
window in place. The pending count includes grouped requests. **Next request**
defers the current group without deciding it. When a request expires or is
resolved elsewhere, its controls lock immediately. The popup closes or moves
on to a live request, including a retry in the same group. You can briefly
see the locked card while releasing a held mouse button or key.

New requests leave the current live question in place. The countdown,
pending total, available navigation and verified scope can change. When
matching requests arrive in a burst, FlowGate refreshes the rule preview
after the burst settles. Once the current scope is ready, a single click on
**Allow always** or **Block always** submits the reviewed choice.

Automatic reviews are limited to leave room for manual checks. If the
warning asks for a review, clicking a rule button fetches the latest scope.
Check the updated scope and match count, then click again to confirm.
Pressing a disabled button and holding it until the review finishes cannot
submit a rule. Release it and click once when the button is ready.
**Allow once** and **Block once** remain
independent. FlowGate never submits a stale review or retries a decision on
its own. After acknowledgement the next automatic popup waits for a new
request list fetched from the daemon and a 650 ms input guard. Electron can
prepare the next card in the hidden KWin window during that guard.

When the daemon offers a matching set, **Block 8 once**, for example,
submits just those eight requests. Use the arrow beside it or press
**Down** on the button and choose **Block once** to block only the
displayed request. **Escape** closes the choices. **Allow once** always
covers one request. The Pending total can include unrelated requests.
If the set changes during a press, review the new count before trying
again. Check **Results** and **Pending requests** for skipped members.
Neither Once action saves a rule.

If you explicitly edited an eligible rule and the daemon retains verified
evidence after expiry, **Review future rule…** opens a separate review on
the card. Only the daemon can verify the retained
executable. The ended connection stays closed. A saved rule can also affect
other matching requests that are still pending. Escape cancels the review.

For outgoing traffic, **To** shows the destination and its port. For incoming
traffic, **From** shows the remote source and **Local port** identifies the
listening service. A known local service can appear alongside its address.
The popup does no name resolution. Hover over a shortened application name
or open **Details** for its full identity.

When a saved rule is available, check **TCP** or **UDP**, **This process**,
**Remote IP** or the displayed **port** to restrict the rule. The port
matches the remote service for outgoing requests and the local service for
incoming requests. **Network** lets you restrict a rule to the verified
network zone when available. Process and network restrictions are mutually
exclusive. **Rule expiry** controls how long a saved rule lasts.

Changing these settings requests a preview. It never submits a decision.
The lower row of buttons keeps its separate one-time or temporary duration.
Select **Rule scope** to see complete values and the reviewed rule. Closing
Details keeps your selections for this request.

Use **Details** again to collapse the review, even when scrolled to the end.
The same review is available in the Pending inspector. It includes the owner,
account, executable and runtime evidence, complete endpoints, reason for
prompting, packet effects and rule preview. **Rule scope** jumps directly
to the editable fields. In Pending, check **Remember** to enable the editor.
Check the scope before saving. An unrestricted field can apply beyond the
displayed endpoint. A warning identifies shared targets, additional matching
requests or a paired local decision. An expired or stale review cannot be used
to confirm a permission.

| Choice | Effect |
| --- | --- |
| **This connection only** and **Allow once** or **Block once** | Decide this TCP connection. Another connection can prompt again. |
| **Once · UDP** and **Allow once** or **Block once** | Review the displayed flow window, what happens to held packets and whether the app must send again. No rule is saved. |
| A temporary duration | Use the temporary action for the verified running process in this direction. The displayed duration can extend beyond this connection. |
| **Allow always** or **Block always** | Save the reviewed rule. Check which fields it keeps and when it expires. |
| **Decide later** | Leave the request unanswered. Its deadline continues. |

Only available choices appear or become enabled. A reported Wine connection
can have [different consent choices](../docs/WINE.md). A new rule may settle
other matching requests. A result for an [ended request](REMEMBER-REVALIDATION.md)
can only affect future traffic.

**Settings → Permission popup scale** applies when the next popup opens.
Native Wayland placement depends on compositor support. Without the KWin
placement integration, use the notification when available or open
**Pending requests** directly. A hidden popup or dismissed notification
does not grant access.

On desktops that use system notifications, another burst to the same endpoint
in the same request group can share a notification for up to 30 seconds. A
request nearing its deadline can alert sooner. New requests still appear in
**Pending requests** and the tray count immediately. This cooldown only
affects desktop alerts. It never submits a decision or delays a popup.

## Checking the compact layout

For native, scaled and lost-key-release checks, run the launcher from the repository root
with a prebuilt Electron copy and its dependencies under `.workspace`.
It creates a separate D-Bus session and a disposable virtual KWin desktop
for each check. Only those test desktops start without a screen locker.
The tests still require real window activation and verify that an automatic
popup leaves focus on the previous window.

```sh
electron/test/run-popup-focus.sh .workspace/private-build/electron
```

From an isolated Electron build on a private KWin Wayland desktop, run the
following commands in the Electron directory. The native tests use synthetic
requests on private Unix sockets.

```sh
npm run build
npm test
node --test inventory/inventory.test.mjs
node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=wayland node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=focus-loss node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=grouped node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=split node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=filters node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=expiry node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=latency node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=burst node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=retry node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=capacity node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=retained node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=revoked node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=refusal node test/permission-popup-layout.mjs
FLOWGATE_TEST_POPUP_POLISH=compact node test/permission-popup-layout.mjs
node test/connection-compact.mjs
node test/activity-churn-wayland.mjs
```

Run the compact scenario at each compositor scale with
`FLOWGATE_EXPECT_SCALE` set to 1, 1.25, 1.5, 1.75 or 2. Use a fresh output
directory per scale with `FLOWGATE_CAPTURE_DIR`. The test records BrowserWindow
bounds and the rectangles of all six footer controls before and after 100
changes, checks native move and resize notifications, and rejects unintended
decisions. Wayland global coordinates are compositor-owned. Independently
check KWin frame geometry when qualifying desktop placement.

The filters test checks the visible controls with keyboard and mouse input,
the reviewed network, address, protocol and incoming and outgoing ports,
selection persistence across Details and the reset on Next.

At 100%, the test also holds a mouse press across external resolution and
uses explicit Next clicks for 12 additional arrivals. The burst test samples
rendered frames as 36 retries arrive and enforces the daemon's 16-slot
limit. It requires a fresh preview without another click after the burst,
then verifies a single explicit submission. The retry test holds a disabled
press across a delayed preview, retries on the same button and checks that a
multi-click cannot reach the next request. The capacity test starts with all
slots occupied and checks that a double-click cannot confirm a manual review.
The retained and revoked tests check cancellation, identity loss and saving
a separate rule without sending a verdict for an expired request. The
refusal test requires a second click after a change in the reviewed impact.
The expiry test holds input across a timeout, removes a live request,
and delays the list following an answer. The latency test records native
clicks through to the next enabled controls and checks the current button
and application heading during new requests and late desktop metadata.
Its synthetic controller uses fallback polling. Elapsed times include test
polling, compositor scheduling and any system load.
Set `FLOWGATE_CAPTURE_FRAMES` to an empty directory for native PNG frames and
timing data. The optional `FLOWGATE_CAPTURE_BASELINE=1` mode collects reference
images from an older build without applying compact-layout assertions.
These tests exercise the UI and fixture protocol. They do not measure packet
delivery, firewall enforcement, or live application attribution.
