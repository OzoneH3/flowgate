# Linux compatibility record

The standalone package targets x86-64 Linux with systemd. Results below are
specific to the recorded package, guest and test. [Standalone verification record](STANDALONE-RELEASE.md#verification-record)

## RC24 installed follow-up · 2 December 2026

On stock Fedora 45 GNOME at 800×600, the managed RC24 login launcher
kept the editor focused through an empty start and a start with an inbound
request already pending. The editor received every character. The shell
acknowledged the request, and the installed FlowGate menu entry raised
the original process. Scripts requesting a foreground window can use
`flowgate-ui --show`. An unflagged non-interactive launch selects background
startup. Settings displayed a checking message until discovery finished. The settled message reports that delivery follows desktop and
Do Not Disturb settings.

On stock Fedora at 800×600 and stock COSMIC at 640×480, opening the incoming
notification submitted zero decisions. At physical Enter the compositor
showed both endpoints and all four action labels. Allow once delivered
one target and zero competitors on each desktop, preserved saved rules,
and produced the selected request’s daemon final.

On Ubuntu 26.04, two of three fresh diagnostic sessions completed physical
panel entry and selected Open FlowGate, Pending and Quit. The third stopped
before reaching the panel when Alt+F4 left the main window visible. A
separate physical application-search trial raised the running instance
and reached both Pending and Quit. The normal RC24 matrix completed the
three tray actions on its first Ubuntu session. Stock shells determine direct
tray access.

The RC23→RC24 refusal test preserved active input and output hooks, the
daemon generation and all three saved rules. Fresh connections delivered
zero for each blocked direction and one for the separately allowed control.
After a deliberate Stop, the refused installer reported Monitoring and
explained re-arm. The earlier RC21→RC22 monitoring result remains unexplained.

In matched busy-host loopback trials with two synthetic Windows executables
and two Wine prefixes, RC24 delivered every allowed datagram at 25/s per
sender. The two protected p99 values were 176–209 ms, compared with
2–3 ms with filtering off. At nominal 125/s, the matched steady and burst
trials lost 7 and 21 of 1,250 allowed datagrams, respectively, versus zero
off. Every protected denied and unruled receiver stayed at zero. These
observations are specific to the tested direct-Wine workload.


RC24 matrix `1796221339312584321` passed 230/230 API cases and restored
all ten rule inventories. Of 1,071 original GUI states, 1,023 passed, one
failed, 20 direct-keyboard tray states were blocked and 27 were inapplicable.
The CachyOS Plasma firewall-menu tooltip opened on focus in the original
and repeat. A pointer transition dismissed it before Enter on the original
and after Enter on the repeat. The original failed and the focused repeat
passed. The runner was `9d24335f68f05c442b2c1fae8bd7b8152c912a11`.
[RC24 qualification and original attempts](../.workspace/rc24/REPORT.md)

## RC23 installed audit follow-up · 2 December 2026

RC23 `0.1.0-rc.23-e8ea9a27691d` presented both source and destination
addresses and ports alongside the decision controls on stock COSMIC at
640×480 and stock Fedora GNOME at 800×600. On both desktops an incoming
notification left typing uninterrupted. The stock Show action opened the
matching request. The settled compositor frame at physical Enter showed
both tuples and all four action labels. Each Allow once delivered one
selected payload, zero competing payloads, and kept the saved rules.
Separate outgoing tests opened the request-linked Decision Log entries.
Temporary shell banners can cover part of the window until they clear.
On cold launch without a tray host, Fedora can focus FlowGate’s main window,
including when no request exists. Typing continuity was established with the
app already running.

On Fedora without a tray host, the physical keyboard launcher reached
Pending and both Quit choices. Keep running retained both requests.
Cinnamon, COSMIC and Hyprland application search raised the running process.
Xfce Appfinder raised the same PID and X11 window across `:0` and `:0.0`.
On CachyOS Plasma an expired review stayed mapped through delayed terminal
metadata. Both Once actions disabled and both eligible future-rule actions
became available after the matching response.

The daemon refused a superseded Once action after a matching Block was saved.
On Xfce, losing the acknowledgement after a committed Allow or Deny showed
the recorded result. Losing the submission before commit showed an unknown
result, with zero deliveries and no automatic retry.

The separate RC23 Wine test delivered 1,048 of 1,250 allowed datagrams
in its steady window and 957 of 1,250 in its burst window. The denied
executable and unruled prefix delivered zero. Native load windows delivered
842 of 842. Experimental shaping passed eight competing TCP rate bands
across a restart on the tested private interface. These figures apply to
the recorded synthetic workload and guest configuration.
[Installed evidence and qualification report](../.workspace/rc23/REPORT.md)

Original matrix `1796211297744235352` used runner
`dfd25961284b3f936886a4a2ed64045ce5d9599e`. All 230 API cases
passed and every profile restored its full rule inventory. The first
GUI attempt recorded 1,015 passed, five failed, 24 blocked and 27
inapplicable. Fresh same-runner repeats passed the four Fedora status
comparisons, the Mint refused-review disclosure and four Ubuntu
direct-tray states. The 20 established stock direct-tray limitations
remain. Distribution clearance is pending.

## RC21 desktop qualification · 2 December 2026

RC21 `0.1.0-rc.21-139ce0a1d95f` qualified both required installed
regressions. On Xfce, physical Appfinder activation raised the original PID
and X11 window across `:0` and `:0.0`. On CachyOS Plasma, a delayed expiry
update left the same review visible, with Once disabled and future rule
actions enabled after the matching response.

Stock Fedora GNOME and COSMIC kept editor input uninterrupted through a live
notification. Deliberate activation opened the intended review. Both shells
chose a non-corner position, and the refocused editor occluded the review.
Each stock live Allow once delivered to the selected target once, kept the
competitor at zero, and linked a Decision Log entry. GNOME's opt-in Shell
extension and COSMIC's opt-in GTK Layer Shell and WebKitGTK helper each
placed the interactive review in the bottom-right and kept it above the
refocused editor. These optional components are available for a separate
maintainer decision. Stock per-window controls remain the manual route.
[RC21 installed results and native evidence](RC21-DESKTOP-QUALIFICATION.md)

## RC20 desktop qualification · 1 December 2026

RC20 is `0.1.0-rc.20-f36d20b74b7c`. RC19 original matrix
`1796161243575133682` remains the comparison point, with 230 API passes and
1,020 GUI passes, 3 failures, 21 blockers and 27 inapplicable states. The
numbered archive SHA-256 is
`61aa8d462f512005d18582ea9804028c790398e3f2773e7efd7d84485c08e1c4`.
[RC20 results and individual dispositions](RC20-DESKTOP-QUALIFICATION.md)

**Quit review.** On COSMIC, Cinnamon and Xfce, both button labels were visible
in the composited guest framebuffer on first presentation. VM Tab reached
**Quit FlowGate UI**, Shift+Tab returned to **Keep running**, and Enter
retained the process and both pending requests. No decision was submitted.
The pointer runs used the installed GUI and two seeded requests. Guests
`5bd389d06ba7`, `a3f659f5479a` and `159bce1c832f`, respectively.

**Keyboard launcher.** The installed application entry raises FlowGate and gives
access to **Pending requests** (Ctrl+2) and **File → Quit FlowGate UI**. From
the stock keyboards, the tested application searches were Super on Cinnamon,
Super+A on COSMIC, Super+Space on Hyprland and Alt+F3 on Xfce. In each guest
the search result raised the tray process, both pending IDs remained after
Keep running, and the fixture received zero writes. Guests `9fede6cc0ffe`,
`3750a0b00183`, `bd34cac6d3b3` and `78442802b596`, respectively. On
Fedora without a tray host, GNOME search opened a fresh foreground process
after Alt+F4 exited the original. The keyboard then reached both Pending
rows and both Quit choices. Guest `48d57d357a75`.

Stock Xfce login and Appfinder both used `:0.0` and raised the original
process in guest `ab885d846c79`. When the first process used `:0` and
Appfinder used the equivalent `:0.0`, RC20 started a second UI.
Source follow-up `25c1810b` raised the original window across these names
in guest `dae988a1c9cd`. The numbered RC20 archive predates that fix.

**Expiry.** On stock Fedora GNOME, guest `11038a7ff495` showed **Request
expired** in the open prompt and after reopening Details 7.785 seconds after
expiry. Both Once buttons were disabled. Each Always button's tooltip
described its future-only effect. Details also displayed that scope. Explicit
Allow always sent one future-rule save to the fixture and zero decisions on
the ended request.

On CachyOS Plasma an open review could disappear between local expiry and
the daemon reporting its future-rule eligibility. KWin minimized the
window and set its opacity to zero in `93a73ef27b97`. Source correction
`b40eca84` kept the window visible through delayed metadata in
`2b2b61d252bf`, with both Once actions disabled. This correction also
postdates the RC20 archive.

**Permission-window placement.** At 1920×1080 with a maximized editor, a
notification click opened the 745×590 review at (588,261) on GNOME and
(588,155) on COSMIC. Clicking the editor then covered the review on both.
The editor kept typing throughout notification arrival, and the activated
request showed both endpoints with zero decisions. The installed BrowserWindow
requested bottom-right x/y bounds and `alwaysOnTop`. Each compositor chose
the actual position and allowed the editor to cover it on refocus.
[Electron window documentation](https://www.electronjs.org/docs/latest/api/base-window#winsetalwaysontopflag-level-relativelevel)

| Stock operator action | Observed on the installed window |
| --- | --- |
| Fedora GNOME · Alt+Space → Always on Top, then Super-drag | The window finished 10 px from the right and bottom edges and remained visible while the editor received input. Guest `b897c45ddc37`. |
| Pop!_OS COSMIC · right-click the review header → Sticky window, then Super-drag | The window finished 9 px from each edge. Refocusing and typing in the editor left the review visible in this guest. Guest `b7e36c099381`. |

COSMIC also exposed layer-shell v5. A separately created, noninteractive layer
surface displayed a copy of the review 10 px from each edge, above the
refocused editor. The actual permission window stayed at its original
position. This experiment is outside the shipped package. Guest
`f69436601159`. Stock Fedora advertised no layer-shell interface.

## Development build 2cd1d6a2 · 1 December 2026

The archive for `0.1.0-rc.17.dev-2cd1d6a2a7ec` has SHA-256
`3002b936f53bf199e5d6faa8b3cb2a1f04d39f20b384d344209934e3f0df4b07`.
The following focused runs used that archive.

| Desktop | Observation | Guest |
| --- | --- | --- |
| Fedora GNOME, Pop!_OS COSMIC, CachyOS Hyprland | A background request produced a stock notification. The editor kept every keystroke. Clicking the banner opened the intended request, showed both endpoints and all four enabled decision buttons, and submitted zero decisions. | `10a6d3c2a90c`, `cc5bfe1346f3`, `be457f135775` |
| Fedora GNOME, Kubuntu Plasma | On GNOME's smallest available mode (800×600), all six reviewed controls fit and accepted a hit at their centers. On Kubuntu the KWin placement hook presented the permission window while the editor retained focus. Both runs used fixture requests. | `cca09d2bab4a`, `85e2bd8d3450` |
| Xubuntu Xfce | At 848×480 the main window exposed the full Allow button. Selecting one live request, allowing it once and opening its recorded outcome matched both endpoints. A separate stock-launcher run exercised keyboard review. Each target received one delivery, each competitor stayed pending at zero, and saved rules were unchanged. | `e41093ff956d`, `6d14c0001bd6` |
| Fedora GNOME, Pop!_OS COSMIC | Input through the installed renderer selected a live Pending request and opened its recorded outcome. Both endpoints and the user/once decision matched. Only the target received a payload. | `e0e580583e36`, `e1e57102395b` |
| Short Wayland displays | On GNOME at 800×600 and COSMIC, Plasma and Hyprland at 640×480, each operator opened the selected live request, focused Allow once and used the VM keyboard to submit. Each linked decision matched both endpoints. The target received one delivery, the competitor stayed pending at zero, and saved rules were unchanged. | GNOME `0d13f1845a66`, COSMIC `cb0cd9e81755`, Plasma `1da5fc668d85`, Hyprland `91b85d1c62a5` |

When notifications are unavailable, open **Pending requests** from the main
window. The compositor controls the position of an explicitly opened window.
On short Plasma the operator clicked the permission window's title before
using Tab and Enter. The Hyprland guest cleared its first-login setup at
1280×800 and restored 640×480 before the test connections began.
On Fedora without a tray host, the installed application launcher opens FlowGate.
[Desktop controls](../electron/README.md)

## RC17 matrix · 28 November 2026

Run `1795898713721642962` installed `0.1.0-rc.17-ce6c54c23595`.
All ten API profiles began in Monitoring and restored their starting rule
inventories. Under the process Block, A delivered zero payloads and its
verified sibling B delivered one. The cause of RC16 decision 204 remains open.

| Profile | Guest | API passed | GUI passed | Failed | Blocked | Inapplicable |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Debian 13 (headless) | `dc01e82f977a` | 23/23 | — | — | — | — |
| CachyOS Hyprland | `e39e4dd34138` | 23/23 | 111 | 0 | 5 | 3 |
| CachyOS Plasma | `379b7640bf44` | 23/23 | 116 | 0 | 0 | 3 |
| Fedora 45 GNOME | `cf24a0831f5d` | 23/23 | 112 | 0 | 4 | 3 |
| Kubuntu Plasma | `b832158d2508` | 23/23 | 116 | 0 | 0 | 3 |
| Mint Cinnamon | `1b1ad093af67` | 23/23 | 112 | 0 | 4 | 3 |
| openSUSE Plasma | `90fc4ba1635a` | 23/23 | 112 | 0 | 4 | 3 |
| Pop!_OS COSMIC | `24d31c5e2fa5` | 23/23 | 111 | 1 | 4 | 3 |
| Ubuntu GNOME | `cb777d862d78` | 23/23 | 113 | 0 | 3 | 3 |
| Xubuntu Xfce | `e7d135a9985f` | 22/23 | 112 | 0 | 4 | 3 |

Xubuntu refused the preview for a new Internet Allow in the zone precedence
case. The original trace includes the prior row selection but lacks the
daemon’s decision-time Activity snapshot. The same bytes passed the full
case on `60412ecea680`. Pop!_OS recorded one submission across a clock-second
boundary. A corrected verifier accepted the original uncertain-result capture.
The table preserves both original outcomes.

The tray accounted for 27 blocked states. Fedora had no stock tray host.
Hyprland, Mint, COSMIC and Xfce stopped before the keyboard opened the
menu. The openSUSE tray run stopped before completing the native route.
Ubuntu opened the menu but its verifier compared two different menu item
IDs at activation. The remaining blocked state was Hyprland’s pending
Quit confirmation. A focused repeat on `e4500fee89df` passed that confirmation
on RC17. Each graphical profile excluded three checkout-only states.
GNOME and COSMIC popup corner placement and stacking were open at RC17.
The RC20 tests above measured each property and verified manual window controls.

Focused RC17 runs supplemented those results. On Ubuntu GNOME the driver
read the focused action’s current exported menu ID immediately before
pressing Enter. Guest `e6139f51d2e1` passed Open FlowGate, Pending requests
and Quit review by keyboard. On openSUSE the stock accessibility reader
could not see the named panel control. The original follow-up stopped before
it could identify the restarted Plasma shell. Guest `6db3c4d00f2f` waited
for the shell and passed all four tray states in an accessibility-enabled
session.

At 1280×800 and 100% scale, Fedora GNOME (`c75d4e8cda95`) and COSMIC
(`42a4e5c88fbd`) passed the live Allow once journey. Each guest held the
selected connection at zero deliveries, then recorded one delivery after the
click and a linked user decision. The competitor stayed pending at zero and
saved rules matched their starting state. Earlier attempts stopped before
approval. Fedora’s previous driver failed to recognize GNOME Overview when
OCR joined the month and day in the shell clock.

On 848×480 Xfce, RC17 guest `92dac51085ff` retained editor focus when the
permission appeared. The operator focused Allow once and pressed Enter.
The original target received one delivery and the competitor stayed
pending at zero. In main-window run `75e064fff29f` the operator opened the
recorded outcome for the selected request. Only the upper ten pixels of
the main-window Allow button were on screen. Development build `243bfd80`
fitted the main window on that display and the entire action was visible
in guest `970eb6fffc75`.

Stock Fedora GNOME without a tray host closed and reopened via the shipped
desktop entry in `145464db9d3b`. Native keyboard checks on Fedora GNOME
(`353c7468b9b1`), COSMIC (`4aacfef9784b`) and Hyprland (`64f7b9245369`)
showed that RC17 automatic prompts took focus from an editor. The first
two compositors placed the window away from the bottom-right corner.
Hyprland tiled it. These observations apply to the numbered RC17 package.

## RC16 matrix · 27 November 2026

Run `1795817718246162010` installed `0.1.0-rc.16-a0a9faa929c5`.
All ten API profiles restored their starting rule inventory. Debian was headless.
The executable and archive matched the numbered release. [Published package and digests](https://github.com/OzoneH3/flowgate/releases/tag/flowgate-v0.1.0-rc.16)

| Profile | Guest run | API passed | Desktop journeys passed |
| --- | --- | ---: | ---: |
| Debian 13 | `369c462cde4d` | 23/23 | — |
| CachyOS Hyprland | `57bd5206adad` | 23/23 | 24/27 |
| CachyOS Plasma | `0e95f7084f27` | 23/23 | 25/27 |
| Fedora 45 Workstation (GNOME) | `958f5d429810` | 23/23 | 25/27 |
| Kubuntu 26.04.1 Plasma | `0a970201adda` | 23/23 | 23/27 |
| Linux Mint 22.3 Cinnamon | `d8ad4b4784b1` | 23/23 | 25/27 |
| openSUSE Tumbleweed Plasma | `80159bcd4319` | 22/23 | 25/27 |
| Pop!_OS 24.04 COSMIC | `ced31a1eb01b` | 23/23 | 24/27 |
| Ubuntu 26.04.1 GNOME | `a3919709316a` | 23/23 | 24/27 |
| Xubuntu 26.04.1 Xfce | `971b7f1726e8` | 23/23 | 25/27 |

On openSUSE, three earlier decisions selected the process Block. A later decision
on the same TCP endpoints listed only the application Allow, and the receiver
got one 36-byte payload. The remaining probes in that case were unreached.
The trace does not establish why the process rule dropped out of the match.

Two tray journeys per graphical profile account for 18 of the 23 original
desktop failures. Fedora had no stock tray host; the other profiles stopped
before their tray actions completed. File → Quit also stopped on Hyprland
(main window did not acquire focus) and Kubuntu (unexpected intervening key).
On Kubuntu and COSMIC, replay of the original incoming-request captures verified
the focused, enabled Allow once control despite a tooltip difference. Ubuntu
sampled the analyzer after the watch had completed; the same package passed that
journey in run `1795816176999671793`. The table retains the original verdicts.

## RC8 and subsequent checks

The audited RC8 package contains FlowGate
`7511ac1764c8a922c1ad259747338973adf197f2`. The desktop **Allow once** checks
required one click on the original live request, exactly one receiver delivery,
a linked user decision, unchanged saved rules and a competing request still
pending at zero deliveries. The **Deny once** checks required the linked
denial and zero deliveries for the live request.

| Guest | Scenario and result | Run |
| --- | --- | --- |
| Debian 13.7, headless | Twelve rule cases passed, plus a separate UDP fast-path pass. | `c16cf263da6d`, `2b04e50d2c34` |
| Linux Mint 22.3 Cinnamon, X11 | Allow once and Deny once passed. | `e745ae884af4`, `169aff123f0c` |
| Kubuntu 26.04.1 KDE Plasma, Wayland | Allow once passed. | `de060586f8e3` |
| CachyOS KDE Plasma, Wayland | Allow once and Deny once passed with stock UFW. | `0f10f2b56394`, `73c8718f07dd` |
| Xubuntu 26.04.1 Xfce, X11 | Allow once passed. | `554eabd8f2e8` |
| openSUSE Tumbleweed KDE Plasma, Wayland | Allow once passed with stock firewalld after a verifier retry. | `a5b3c637bd04` |
| Ubuntu 26.04.1 GNOME, Wayland | Stopped at desktop launch while waiting for GNOME Shell. | `db0932188a72` |
| Fedora 45 GNOME, Wayland | Stopped at desktop launch without a Wayland socket. | `1dc527678a53` |
| CachyOS Hyprland, Wayland | Launched, then stopped at popup navigation during first-login setup. | `4903f27a2302` |
| Pop!_OS 24.04 COSMIC, Wayland | The dock covered the popup footer at stock 1280×800 and default scaling. | `6751c9237ac6` |

Pop!_OS run `282332ea3741` passed **Allow once** at the same display settings
on placement-fix build `a96ab84d54b31eb43ef03604c2de62770cc863f1`. The
runner advanced past the resolver card using **Next request**.

Debian 13.7 run `c268f1c6c733` passed the guarded upgrade from
`13e3029ac2e4d2695b851cfb09710d9ab4bb8bf7` to
`1b336f7a9664fb5dcaaa11994f6eaf4fa6ea72f2` on stock `/run` mounted
`noexec`. It also verified rollback to monitoring with the saved rule
preserved and the predecessor's UDP collector limitation reported.

## Earlier headless firewall checks

The same runner (`75af5ee36a464b60a80669c9f15598f3b52eb02d`) tested FlowGate
`13e3029ac2e4d2695b851cfb09710d9ab4bb8bf7` on three guests. Each passed the
12-case rule suite and the separate UDP fast-path suite. The rule cases covered
Ask/Allow Once, queued decisions, saved Allow and Block rules, expiry, address
scope and precedence, independent TCP directions, and an established TCP
disconnect. The runner answered requests through the daemon API.

| Guest | Rule suite run | UDP suite run |
| --- | --- | --- |
| Debian 13.7 netinst, headless | `105a144b005e` | `23e6663f2f72` |
| Ubuntu Desktop 26.04.1, headless checks | `28064f5a4261` | `8fa2e2744731` |
| Fedora Workstation 45, headless checks | `f913fe3bf984` | `ad768273d030` |

An earlier Ubuntu 26.04.1 **cloud** image had a different package set. On
`6ec6327a5907f5f71e52a1359b4044250f16e015`, installation stopped at a missing
`/usr/bin/runuser` (`801393f41af0`). Four headless cases passed after adding
desktop libraries and a guest-only symlink (`a94031a05254`).

## Earlier desktop decisions by guest

A **delivery** here means the receiving endpoint counted zero labelled TCP
payloads while the request was held, then one after a desktop Allow Once.
The Decision Log linked the user's decision to the original request. Where
a competing request was measured, it had its own ID. The separate sweep below
shows how far a subsequent build got on every desktop.

| Distribution | Desktop and session | Installed FlowGate commit | Run and observed outcome |
| --- | --- | --- | --- |
| Ubuntu 26.04.1 | GNOME 50.1, Wayland | `5359baf0873f17ee8af18e00b62417bbaae77398` | `6a91c9aef959` verified popup delivery using the installer's AppArmor profile with no manual desktop adjustments. |
| Fedora 45 Workstation | GNOME, Wayland | `64a07da1ebdf7033622c8e77385bc99265f19279` | `58f1f260a27c` verified popup delivery with SELinux enforcing. A competing request stayed pending. See the later firewalld blocker below. |
| Kubuntu 26.04.1 | KDE Plasma, Wayland | `51cf10f14988478392645c10f7c321077f479b64` | `06a2cc5bc222` verified popup delivery. The first unassisted frame showed the prompt. The competing request stayed pending at zero. |
| CachyOS | KDE Plasma, Wayland | `51cf10f14988478392645c10f7c321077f479b64` | `25821f6e7065` verified popup delivery with stock UFW active. The prompt appeared automatically. The runner later switched windows during queue navigation. The competitor stayed pending at zero. |
| Linux Mint 22.3 | Cinnamon, X11 | `24f9b61b006801f15ae089c9bad8b6e6bdb74e84` | `7fd4e6775382` verified popup delivery. The competitor stayed pending at zero. |
| Xubuntu 26.04.1 | Xfce, X11 | `24f9b61b006801f15ae089c9bad8b6e6bdb74e84` | `196644b9317c` verified popup delivery. The competitor stayed pending at zero. |
| Pop!_OS 24.04 LTS | COSMIC, Wayland | `24f9b61b006801f15ae089c9bad8b6e6bdb74e84` | `39aa2bd631ab` verified popup delivery with the competitor pending at zero. Repeats `fe2cc1982341` and `319e8087c6b9` stopped before approval while selecting the request. |
| CachyOS | Hyprland 0.57.2, Wayland | `13e3029ac2e4d2695b851cfb09710d9ab4bb8bf7` | `85f1c8665c43` launched the UI but stock UFW blocked readiness. With UFW disabled in the guest, `01289275e189` verified delivery after navigating to the prompt and using the keyboard. The competitor stayed pending at zero. |
| openSUSE Tumbleweed | KDE Plasma, Wayland | `e7a4c3325dbd53c2ee0921321fdceb7c95301ea5` | `a08c13a2255b` activated both directions with stock firewalld. The selected prompt was visible and the receiver stayed at zero. Duplicate OCR matches stopped the runner before the click. |

## Earlier CachyOS KDE result and RC8 verifier audit

The maintainer reports using FlowGate successfully on CachyOS with KDE Plasma.
The stock-UFW Wayland VM run `25821f6e7065` independently recorded one
Allow Once click, receiver counts of zero before and one after, and unchanged
saved rules. Its original request `f673b45c865f886ba9cc40bd38cbc905` had a
linked user/once/allow decision. The original competitor stayed pending at
zero. That run used FlowGate `51cf10f14988478392645c10f7c321077f479b64`
and lab `1bfca9c1120d5a9e395658dc5b6df014c5b59d44`. Its trace lacks an
immediate pre-click socket-status sample. The later RC8 Plasma runs are
listed above.

### What counts as a desktop pass

The initial stock-matrix audit used FlowGate `7511ac1764c8a922c1ad259747338973adf197f2`
and lab verifier `35563f215ecf4097c5590c7ebcb8ef057e1b2b19`.
Both artifact receipts and the archive's embedded source matched the matrix
handoff. [RC8 archive and installer digests](STANDALONE-RELEASE.md#verification-record)

1. Match the displayed application, PID, outbound TCP direction and both socket endpoints to the target request. Identify one enabled **Allow once** on that card. **Allow always** saves a rule. Selecting a duration changes the lower button from **Allow once** to a timed process allowance.
2. Immediately before the decision click, require both original request IDs pending, the original dial in flight with its original inode and endpoints, and zero labelled target payloads at the receiver.
3. After one decision click, require exactly one labelled target payload and a final **user / once / allow** decision linked through the original pending record. Require identical saved rules and the same competitor still pending with zero deliveries.

An offline replay exercised the committed selector and its decision-click
path on saved frames with input intercepted. The replay used native fixture frames and explicitly modified controls, with
simulated pending requests. Guest results require the installed package and
an independent receiver.

| Replay | Observed decision input |
| --- | --- |
| Fresh card with **Allow always** and **Allow once**, including a composite with a third, timed Allow | Selected the lower **Allow once**. The genuine timed-preset frame produced no decision click. |
| Wrong application, PID, remote address or port | No decision click. |
| Two visible **Allow once** controls in a modified frame | No decision click. |
| Same application, PID and peer, different original dial | **Wrong-card click.** The expected local port was 50202. The saved card showed 50218. The selector accepts the app name anywhere in the card and checks only the remote endpoint. The original request and receiver checks still guard the final result. Match the displayed local endpoint before clicking. |
| Alternate capture of the visible Once control | **Missed control.** The runner could not locate the card boundary. Separately, changing only the OCR token from `once` to `once.` on a passing frame also suppressed the click. |

A separate offline replay used the prior Plasma trace and varied individual
observations. The verifier rejected a dead original dial, an early delivery,
zero or two deliveries at its checked sample, a wrong decision link, source
or scope, changed rules, a replaced competitor, and competitor delivery.
**One false pass was reproduced:** after validating a count of one, the
runner reads the receiver again for `count_after` without checking that
value. With a duplicate arriving between reads, it returned success and
recorded two. Require the last receiver observation to satisfy the count
before accepting a matrix result.

## Nine-desktop check on one build

All nine guests launched the installed desktop on FlowGate
`90792e537299b3d5cf0ca6342f26e524323ec07d`. The lab used runner
`d96c95c40d3deb3a5e7cc859fb1bf48ac1b0c19f` with local desktop-test adapters.
**Held at zero** means the receiver counted zero while the request was pending.
The runner could not select and verify the target in the visible queue and
stopped before approval. Post-Allow delivery is unknown in those rows.

| Distribution and desktop | Session | Run | Last verified step or blocker |
| --- | --- | --- | --- |
| Ubuntu 26.04.1 GNOME | Wayland | `372b5bed2302` | Held at zero |
| Mint 22.3 Cinnamon | X11 | `e8827886e48d` | Held at zero |
| Kubuntu 26.04.1 Plasma | Wayland | `e4ef0781cf5c` | Held at zero |
| Fedora 45 GNOME | Wayland | `0088c421ca5d` | UI launched. Stock firewalld's packet-mark reverse-path check blocked readiness before Ask. |
| CachyOS Plasma | Wayland | `5fd04e24c7a5` | Held at zero with UFW active |
| CachyOS Hyprland | Wayland | `a833789487b1` | Held at zero with UFW active |
| Xubuntu 26.04.1 Xfce | X11 | `2005cd78d12c` | Held at zero |
| Pop!_OS 24.04 COSMIC | Wayland | `391082d49d54` | Held at zero |
| openSUSE Tumbleweed Plasma | Wayland | `cfc33f3b2dee` | Held at zero with firewalld active |

On this build, Mint run `5bdc4ab14f79` also verified tray hide/reopen,
Activity search, the app inspector and a changed timeout on a fresh request.
A manual Allow appeared in the Decision Log after the probe timed out. The
receiver stayed at zero. Four headless policy cases passed in `39fa0c2c410e`.

A later Mint run (`de894698309f`, FlowGate
`7313ff40da3d48be7a809e0a2dce18244a004245`) installed and launched the UI.
The verifier stopped on a missing `decision_timeout` field before creating
the Ask request. On Fedora, a later code change
(`0801fa52203ec71a3aab54bd7f18f9c5cc14908e`) passed a replay of the
captured loose reverse-path firewall rule. Live activation with that fix
still needs a guest result.

## Reading the evidence

Run IDs identify local lab records. In the runner checkout or its retained
test copy, open `.workspace/runs/<run ID>/result.json` for the installed source,
artifact receipts and outcome. Desktop runs also retain screenshots and request
traces. For receiver evidence use the held and after counts alongside the
linked Decision Log outcome. The public checkout contains the [rule semantics](SEMANTICS.md),
[attribution model](ATTRIBUTION.md) and [release verification record](STANDALONE-RELEASE.md#verification-record).
