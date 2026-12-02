# RC21 desktop qualification

The unnumbered presentation tests ran first. RC21 was then built once from
`139ce0a1d95f767d3a2ccc2ad0143526e2363269`. The two optional integrations were
tested in disposable guests as separate components.

| Artifact | Identity |
| --- | --- |
| Candidate | `0.1.0-rc.21-139ce0a1d95f` |
| Archive SHA-256 | `a53f0a928e9acc0acde8013a83661e0f4071d4b3d36a8d3a0be2766cbe537157` |
| Installer SHA-256 | `3e65c891f3062734e992bb1d9ba80a907c652698671d21e64224dd0521047fb2` |

The numbered payload comprises 207 manifest files. Their hashes and modes
were verified. The installed Electron runtime, main process, renderer and
preload were byte-identical between the unnumbered and numbered builds.
The integrated checkout passed `make ci`, including 484 Electron tests.

## Compositor behavior

| Desktop and mode | Automatic after explicit activation | Settled stacking after focus returns to editor | Manual option |
| --- | --- | --- | --- |
| Fedora GNOME 51 stock | Notification opens the actual review. At 1280×800 its 745×590 frame opened at (268,121), with 267 px right and 89 px bottom gaps. | Three frames showed the editor fully covering the review. | Alt+Space → Always on Top, then Super-drag. |
| Fedora GNOME 51 with the opt-in Shell extension | The same Electron review opened at (525,200), 10 px from both work-area edges. | Three settled frames retained 99.89–99.91% of distinctive review pixels while the editor had focus. | Stock controls remain available. |
| Pop!_OS COSMIC stock | Notification opens the actual review. At 1920×1080 its 745×590 frame opened high at (903,143), with 272 px right and 283 px bottom work-area gaps. | Four settled frames showed the editor fully covering the review. | Right-click the review header → Sticky window, then Super-drag. |
| Pop!_OS COSMIC with the opt-in WebKitGTK helper | The first-party review document and renderer opened in a separate native layer surface at (1165,416), 10 px from both work-area edges. | The composited review retained more than 99.98% of its distinctive pixels while physical typing continued in the refocused editor. | The stock route remains available when the helper is disabled. |

The editor received the full before, during and after text sequence in all
four live runs. The shell notification selected the correct incoming TCP
request and the UI showed both endpoints. The receiver checks count a
decision only after the actual Allow once control receives explicit input.

| Live mode | Guest | Final Decision Log ID |
| --- | --- | --- |
| Fedora stock | `69c43cb1f636` | `4df0e2ec89f684b5323dc454ede205da` |
| Fedora optional extension | `b7de09625830` | `18140b6fc9969c609a39a17f0ec259eb` |
| COSMIC stock, settled repeat | `33ca016edcf1` | `7c5964b7a17807b37fc2f359ce2f798f` |
| COSMIC optional helper | `47dd473408a7` | `04b894e50ca2a8613745cc8b715d332f` |

Each trace recorded zero decision submissions at arrival and activation,
and one later Allow once after physical keyboard input. The selected
receiver counted one delivery and the competitor counted zero. The saved
rule inventory matched its starting state. Previous intermediate attempts
are retained with the native receipts. [Local evidence index](../.workspace/next/qualification-notes.md)

For GNOME, supported native Wayland client APIs leave placement and stacking
with Mutter, so automatic bottom-right placement and persistent stacking
on that desktop require an opt-in compositor integration. The separate
extension calls documented Mutter APIs on the existing interactive review
and carries a GNOME major-version compatibility declaration. Maintenance
covers Shell upgrades, window identity and geometry, cleanup on disable,
multiple monitors, fractional scale and accessibility.
[Mutter window API](https://mutter.gnome.org/meta/class.Window.html)

On COSMIC, layer shell assigns the window role before mapping. The existing
Electron toplevel already has its Wayland role. The optional helper uses
GTK Layer Shell, WebKitGTK, GTK and GObject bindings to render the existing
permission review on a separate surface. A private per-request child pipe
uses FlowGate's generation-bound Electron decision handler. A production
port requires dependency packaging, lifecycle and failure handling, bridge
and sandbox review, and equivalent keyboard, accessibility and rendering
coverage. The software-rendered guest result establishes feasibility on
that configuration. Both integrations are available separately for maintainer review.
[GTK Layer Shell](https://github.com/wmww/gtk-layer-shell) · [COSMIC prototype handoff](../.workspace/next/cosmic/README.md) · [GNOME extension handoff](../.workspace/next/gnome/README.md)

## Plasma tooltip and input routes

The original RC20 trace cannot identify what triggered its pre-Enter
dismissal. The expanded observer in `139ce0a1` records pointer, scroll, resize and
window blur. A native unnumbered test on guest `59a39f876c42` verified that
Tab exposed the focused Firewall tooltip, Enter opened the menu, the
first Escape closed the menu, and the second Escape dismissed the tooltip.
Physical Shift+Tab then Tab restored it with no decision submission. The
numbered package repeated this outcome in guest `47a24053f0c4`. In the
numbered matrix guest `114b56ae10fc`, the tooltip opened on focus and
was still present at Enter. The record then shows pointerout, pointerover
and dismissal 16 ms after Enter, consistent with the menu's layout change
under the pointer. The original pre-Enter event remains unattributed.
[Event trace and drawer captures](../.workspace/next/tooltip/verification.md)

The RC21 matrix has direct keyboard tray verdicts for each stock guest.
Four tray-host profiles also have separate RC20 native pointer and
physical keyboard-launcher evidence. Xfce's keyboard launcher was retested
on RC21 as part of the display-alias gate. Stock Fedora GNOME has no tray
host. Its launcher opens FlowGate and the physical keyboard reaches Pending
and Quit on the verified RC20 path.
[Route-specific RC20 evidence](RC20-DESKTOP-QUALIFICATION.md#original-failures-blockers-and-roadmap-items)

## Required checks on the numbered archive

- **Xfce display aliases.** Guest `9c8533a003af` launched FlowGate on `:0`,
  hid it with physical Alt+F4, then used Appfinder on `:0.0`. The original
  PID 4381 and XID `0x2e00004` became visible and active. The temporary
  launcher invocation exited and the original process remained the sole UI.
- **Plasma delayed expiry.** Guest `22fd15df2ad8` showed Request expired at
  +360 ms. The terminal list arrived at +1.788 seconds. Both future-only
  actions enabled after their matching previews at +1.884 seconds. The
  same opaque, unminimized review remained visible through a physical
  Details click, and both Once actions stayed disabled. There were zero
  permission submissions.
- **Stock Fedora and COSMIC receiver repeats.** Numbered guests
  `c75ec4bfa706` and `9f4cb8c97c17` repeated both stock geometry and
  stacking observations. Their single Allow once submissions each
  delivered to the target once and the competitor zero times. Their
  linked final IDs were `e9082f4f512c3c2d446e79d110b2cc27` and
  `1399487fce6b179234393a5737ec988a`.

[Exact guest receipts](../.workspace/next/backend/mandatory-gates.md) · [Numbered Fedora](../.workspace/next/review/0.1.0-rc.21-139ce0a1d95f/stock/c75ec4bfa706/native-acceptance.json) · [Numbered COSMIC](../.workspace/next/backend/cosmic/0.1.0-rc.21-139ce0a1d95f/verified.json)

## Matrix

The package-bound runner is `e38c761a76d0c6479dc909cabb2e2bfbca80861b`
on the lab branch `qualification/next-normal`. The matrix ID is
`1796199291442938152`. The runner includes the document-navigation
observer correction and the COSMIC output-configuration retry. The private
reference recovered from NVIDIA EGL crashes by selecting Mesa and matching
Plasma's cached accessibility text to its registered, live tray menu.
The native reference and graphical guest keyboard trials retain their
own input provenance. [Reference and matrix plan](../.workspace/next/lab/matrix-data/qualified-preflight.json)

The original matrix recorded 230 passing API cases of
230 and 1071 GUI documents. Its raw GUI counts
were 1021 passed, 1 failed,
22 blocked and 27
inapplicable. The aggregate SHA-256 is `3632ee5bbd73bbce1caa52192b221f6c8582ea7d45eb0482aa6796a7b38ac3d5`.
[Original matrix aggregate](../.workspace/next/lab/matrix-data/results/1796199291442938152/results.json) · [Independent receipt recount](../.workspace/next/recount.json)

| Profile | API passes / cases | GUI pass / fail / block / N/A | Guest |
| --- | ---: | --- | --- |
| CachyOS Hyprland | 23 / 23 | 112 / 0 / 4 / 3 | `4d1802d3aacd` |
| CachyOS Plasma | 23 / 23 | 116 / 0 / 0 / 3 | `114b56ae10fc` |
| Debian 13 headless | 23 / 23 | Headless | `7028c8801eee` |
| Fedora 45 GNOME | 23 / 23 | 112 / 0 / 4 / 3 | `5b16a653df44` |
| Kubuntu Plasma | 23 / 23 | 116 / 0 / 0 / 3 | `4b1d30670d11` |
| Mint Cinnamon | 23 / 23 | 111 / 1 / 4 / 3 | `11cf8704621d` |
| openSUSE Plasma | 23 / 23 | 116 / 0 / 0 / 3 | `334b303beeff` |
| Pop!_OS COSMIC | 23 / 23 | 110 / 0 / 6 / 3 | `97d845628487` |
| Ubuntu GNOME | 23 / 23 | 116 / 0 / 0 / 3 | `1568e863e037` |
| Xubuntu Xfce | 23 / 23 | 112 / 0 / 4 / 3 | `4371304c63c9` |

### First-attempt deviations and repeats

The three originally failing RC19 states and the Hyprland File → Quit
focus stop all passed. All 1,071 planned GUI state identities were
captured in the first RC21 matrix. The 22 blocked states included the 20
original direct tray entries and two additional COSMIC comparison stops.
All nine native File → Quit checks verified both visible labels, retained
the same process and pending requests, and submitted zero decisions on
cancel. The protocol verifier rejected all 20 altered traces per desktop,
180 total, including wrong requests and stale previews.
[Independent native replay](../.workspace/next/review/native-audit.json)

| First-attempt observation | Follow-up | Disposition |
| --- | --- | --- |
| Mint `11cf8704621d` outgoing UDP did not show the Allow once tooltip. The renderer reported visible and retained Allow once as its active element, but the X11 window lacked document focus. | Same-runner `922dd140b67e` reproduced the unfocused capture. The independent physical guest `e8c1f42fb97b` observed the Welcome window foreground, clicked the actual permission window to establish X11 foreground on PID 2475 and confirmed its active XID. Physical Tab reached enabled Allow once and showed the expected tooltip. Zero submissions. | First-attempt comparison failure retained. Native behavior passes with established foreground focus. The normal verifier needs a focus prerequisite for this UDP state. |
| COSMIC `97d845628487` captured the queue diagnostics, then Tab could not reach the Firewall menu control. The UDP check depended on the missing confirmation. | Frozen-driver `2800a6b17b38` reached both Firewall evaluation and UDP warning dialogs. It also recaptured the queue dialog. | The original two blocked states remain in the matrix. The same-byte repeat passed both. |
| Four direct tray keyboard states on each of Cinnamon, COSMIC, Hyprland and Xfce. Four stock Fedora states without a tray host. | See preceding launcher and pointer receipts. | Preserve the direct keyboard blocks and keep each alternate route under its own input type. |

[Mint same-runner repeat](../.workspace/next/lab/matrix-data/followup-mint-request-udp/gui/mint-cinnamon/result.json) · [Mint native foreground evidence](../.workspace/next/mint-native/0.1.0-rc.21-139ce0a1d95f/native/e8c1f42fb97b/samples.jsonl) · [COSMIC warnings repeat](../.workspace/next/lab/matrix-data/followup-cosmic-warnings/gui/pop-cosmic/result.json)

### Release recommendation

Publish RC21 as a prerelease with the stock desktop limitations documented
above. Keep RC20 held. The numbered package passed both required installed
gates and the real traffic checks on stock GNOME and COSMIC. The remaining
matrix deviations have follow-up native or same-runner evidence. The two
optional implementations are available for a separate maintainer decision.
The maintained runner branch and evidence bundle live in the project
workspace. During preparation a fetch updated the adjacent lab's Git
object cache and FETCH_HEAD. Its temporary branch was removed and its
checked-out working files were untouched.
Publication and host deployment were left for separate decisions.
