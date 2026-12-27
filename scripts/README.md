# Development and tests

Run commands from the repository root as an ordinary user. For an installed
system, use the [current start guide](../README.md#start-here). Development
clients and lab harnesses have separate roles. Keep builds and caches under
`build/` and disposable fixture data under `.workspace/`.

## Build and inspect

| Goal | Command |
| --- | --- |
| List Make targets | `make help` |
| Preview a simulated terminal session | `make tui TUI_FLAGS=--demo` |
| Open Electron with a private read-only observer | `scripts/run-electron.sh` |
| Build the desktop and observer without opening them | `scripts/build.sh electron` |
| Build Windows fixtures and the owner observer | `scripts/build.sh windows wine-table` |
| Build TCP initiation and UDP collectors | `scripts/build.sh tcp-initiation udp` |
| Build and verify a standalone archive | `make package` |

Check [prerequisites and package identity](../docs/STANDALONE-RELEASE.md)
before building. For focused Go commands, source `. ./scripts/go-env.sh`
first. See the [Qt development client](../desktop/README.md) for its
separate build and test dependencies.

`scripts/run-electron.sh --help` lists the development launch options.
`--daemon` attaches to the selected primary socket and its companion.
That can enable real controls under the caller’s authority. Use the
unattached preview for read-only observation. Stop it with Ctrl+C in the
launch terminal.

## Choose a check

| Check | Coverage |
| --- | --- |
| `make check` | Standalone release, freshness and identity fixtures |
| `make ci` | Standalone checks, selected Go tests and Electron checks |
| `go test ./internal/tui` | Terminal behavior and model tests |
| `scripts/check.sh` | Go race and vet checks, isolated receivers, Python, Electron and offscreen Qt checks. Add `--wine` for the separate Wine case. |
| [UDP harness](../docs/DAEMON-UDP.md#isolated-checks) | Isolated daemon and collector behavior |
| [Proton harness](../docs/PROTON-LAUNCHER-REGRESSION.md) | Launcher, program and prefix separation with a receiver |
| [GUI inventory](../electron/inventory/README.md) | Packaged desktop presentation against a fixture API |
| [Desktop and receiver acceptance](acceptance/README.md) | Opt-in rule clicks, UDP monitoring and idle expiry, Qt and unavailable zones |

Read the relevant runner before use. Some checks require private Linux
namespaces, a graphical session or an explicitly privileged kernel fixture.
An offscreen widget check cannot establish native desktop behavior.
For firewall decisions compare the final record with independent receiver
data and report exactly which scopes and protocols ran.

## Packaged guest checks

Use disposable guests with the separate lab checkout and prepared images.
Coordinate the guest slot first. Each runner accepts `--help`. Select reviewed
artifacts and verify both digests before running.

| Runner | Required package input |
| --- | --- |
| [Fedora guard](acceptance/fedora-guard/run.py) | `--artifact-dir` with one archive and its installer |
| [Stale rule edits](acceptance/stale-rule-edits/run.py) | `--archive`, `--installer` and their `--archive-sha256` and `--installer-sha256` values |
| [Upgrade and rollback](acceptance/standalone-lifecycle/run.py) | Its pinned predecessor, `--new-dir`, `--new-source` and both new SHA-256 values |

Some regression runners require specific fixture binaries. A run against a
pinned fixture does not qualify a different build.

## Matched checkout bundles

For a deployment using a pinned checkout, `scripts/prepare-release.sh`
prepares matched backend and desktop bundles from clean master. The
`--backend-only` option omits the GUI. Preparation does not install or
approve a revision.

The checkout updater checks the [pinned revision](../deployment/default-release)
and [release policy](../deployment/release-policy.json). Review the selection
with `scripts/update-and-start.sh --update --local --profile preserve --dry-run`.
The real update can interrupt and restore protection. Use the
[standalone workflow](../docs/STANDALONE-RELEASE.md) for standalone packages.
