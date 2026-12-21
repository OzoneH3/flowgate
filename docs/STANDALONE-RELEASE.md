# Standalone installation and recovery

The standalone package targets x86-64 Linux with systemd. The daemon,
desktop, terminal dashboard and recovery tools run without a checkout.
Start with the [installation command](../README.md#start-here) for a source
checkout or [verify a downloaded package](#install-a-downloaded-package-offline).

## Requirements

Build from a clean Git checkout with GNU Make, Go 1.24 or newer, `flock` from
util-linux, a C toolchain,
Clang with BPF support, LLD, pkg-config, bpftool and readable kernel BTF at
`/sys/kernel/btf/vmlinux`. Install the libbpf, libmnl and libnftnl development
files. The Windows observer build expects Wine headers under `/usr/include/wine`
and import libraries under `/usr/lib/wine/x86_64-windows`. The first build needs
Node ≥22.12, npm and network access for the locked dependencies, Electron runtime
and Go modules.

The installation host needs systemd, sudo, iproute2, nftables, runuser and the
dynamically linked daemon and desktop libraries. The graphical session must
support Electron's sandbox. FlowGate checks kernel and runtime capabilities
for BPF, traffic collection and Wine individually.

Both the build machine and the installation host need Python 3.9 or newer
and `/usr/bin/sha256sum` (from coreutils). The host's system Python must
provide `os.pidfd_open` and `signal.pidfd_send_signal` for safe desktop
shutdown during upgrades.
Preflight checks for an executable `runuser` in the system's standard
binary directories before staging an installation.

On hosts with AppArmor's unprivileged user-namespace restriction enabled,
standalone installation requires the system `apparmor_parser`. It loads and
persists `/etc/apparmor.d/flowgate-standalone-electron`, which permits user
namespaces only for Electron in FlowGate's managed versioned desktop tree.
Chromium sandboxing and the host's AppArmor settings stay enabled. The one
profile covers upgrades and retained rollback versions. The standalone
uninstaller removes the managed profile if it is unchanged.

FlowGate ships no dedicated SELinux confinement policy. Check the preflight
report on hosts with SELinux enabled. Local policy can change what the daemon
and its probes may do.

## Install or update from source

`make update` builds the checked-out revision. Fetch and select the revision
you want before running it. Make verifies both receipts and invokes the
installer with sudo. A changed installation reloads the desktop in a
graphical session. After a headless update, use `flowgate-ui --show` at
the next graphical login.

An update to the same active release ID and source verifies the installed
release and leaves it running. An explicit `make install` refuses to replace
the same release ID.

## Build and inspect a package

Packaging exports the selected Git commit into a clean build directory.
Fetch the tags before building. Run the following in a clean checkout.

```sh
(
  set -eu
  make package
  bundle="$(make -s archive-path)"
  cd "$(dirname "$bundle")"
  /usr/bin/sha256sum -c -- "$(basename "$bundle").sha256" flowgate-release.py.sha256
)
```

`make package` includes `make check`. Run `make identity` to see the version,
release ID and full source SHA. One exact `flowgate-vX.Y.Z-rc.N` or
`flowgate-vX.Y.Z` tag supplies the release version. An untagged commit gets
a development version with its short SHA. A source tree without Git metadata
cannot identify a release.

The archive is `build/dist/<release-id>/flowgate-<release-id>-linux-x86_64.tar.gz`.
A tagged release ID appends the first 12 characters of the source SHA to the
version. A development version already contains those characters and doubles
as its release ID. The manifest records the complete source SHA. Each output
directory contains its own installer and both byte-for-byte SHA-256 receipts.
Rebuilding an identity verifies and reuses its existing package.

To preflight a locally verified build, pass `BUNDLE` and the expected
archive `SHA256` to `make preflight`. Use the same values with `make install`
to install that package. Both targets invoke sudo.

## Install a downloaded package offline

Copy all four assets into one directory. Obtain the archive filename and the
**archive and installer SHA-256 values** from the trusted release record.
In that directory, set `BUNDLE` to the published archive basename,
`ARCHIVE_SHA256` and `INSTALLER_SHA256` to the corresponding hex digests.
Run the block as the intended desktop administrator. It verifies both files
before invoking the downloaded installer as root.

```sh
(
  set -eu
  : "${BUNDLE:?Set the release archive filename}"
  : "${ARCHIVE_SHA256:?Set the trusted archive digest}"
  : "${INSTALLER_SHA256:?Set the trusted installer digest}"
  /usr/bin/sha256sum -c "$BUNDLE.sha256" flowgate-release.py.sha256
  printf '%s  %s\n' "$ARCHIVE_SHA256" "$BUNDLE" "$INSTALLER_SHA256" flowgate-release.py | /usr/bin/sha256sum -c -
  sudo /usr/bin/python3 -I -B ./flowgate-release.py preflight --bundle "./$BUNDLE" --sha256 "$ARCHIVE_SHA256"
  sudo /usr/bin/python3 -I -B ./flowgate-release.py install --bundle "./$BUNDLE" --sha256 "$ARCHIVE_SHA256"
)
```

The receipts check each file against its accompanying checksum. The trusted digests
identify the approved bytes. The installer checks a private copy of the archive
before parsing its manifest or executing packaged code.

## What changes during installation

A fresh installation starts monitoring. Upgrades check policy compatibility,
snapshot the stopped writer’s state and verify monitoring before restoring
the selected protection mode.

**If you use limits or priorities**, the source updater checks the running
traffic controller and your saved settings before stopping the service.
Shaping pauses during the restart. The old controller cleans up its own
traffic controls. The new daemon loads your limits, priorities and budgets
from the database and verifies socket ownership again. Coverage may show
**Partial** while applications reconnect.

If the controller exited after applying a saved policy on an explicitly
selected interface, a source update to a different build can recover it.
The updater checks that the controller lock is free, that no ownership
journal or pending journal remains, and that the interface and saved
policy stay unchanged. The new controller must prove fresh ownership
and restore the same settings. If any check fails, keep the state files
intact for recovery. Do not remove the lock or journal manually.

The original RC26 installer stops if it finds a shaping ownership journal.
Use `make update` from the updated source checkout for this upgrade. If the
updater cannot verify ownership, leave the journal and queue settings intact.
Check the shaping status and the service log before retrying.

The active release is linked at `/usr/local/lib/flowgate/current`. Check
`/usr/local/lib/flowgate/current/flowgate version` or **Help → About FlowGate**
to identify a build. The desktop reports its own manifest and the connected
daemon separately.

The desktop keeps user preferences under `$XDG_CONFIG_HOME/flowgate`
(default `~/.config/flowgate`). See [login and window behavior](../electron/README.md#login-and-windows)
for the managed login entry.

## Recovery and removal

A failed cutover attempts to restore the previous verified release and
database in monitoring. Stop recovery if ownership checks fail and inspect
the local report. Run these commands on the installed host.

| Goal | Command |
| --- | --- |
| Restore monitoring | `sudo /usr/local/sbin/flowgate-recover` |
| Stop the daemon and remove owned interception | `sudo /usr/local/sbin/flowgate-recover --stop-only` |
| Switch to a compatible predecessor | `sudo /usr/local/sbin/flowgate-recover --rollback` |
| Uninstall and retain data | `sudo /usr/local/sbin/flowgate-uninstall` |
| Also remove system configuration and machine state | `sudo /usr/local/sbin/flowgate-uninstall --purge` |

If the wrapper is missing during a partial installation, use
`sudo /usr/local/libexec/flowgate/rescue`. Recovery that shuts down or
restarts the backend selects monitoring and checks interception cleanup.
Verify the mode after recovery.

With the updated recovery tools, active bandwidth controls can stay
configured. Recovery and uninstall verify the installed helpers, ownership
journal, current boot, network namespace and interface before stopping
the service. A running controller must belong to the verified daemon.
If the daemon is already stopped, the controller lock must be free.
The installed controller checks and removes its own traffic controls and
restores the original queue. Normal recovery starts in monitoring and
checks the replacement controller and stored shaping preferences.
`--stop-only` leaves the daemon stopped.

If a journal is incomplete, ownership changes, or the topology cannot be
verified, keep the journal and recovery tools in place. Inspect the
reported failure and service log before retrying. An error after shutdown
can leave protection off. Check the actual mode and cleanup status.

Rollback checks state and rule-schema compatibility before stopping
protection. It keeps current rules and settings. Restoring an older database
can discard later edits. Protect the backup and verify a compatible release
before replacing damaged binaries.

Uninstall stops the managed daemon and desktop and checks cleanup before
removing owned units and entries. Even `--purge` leaves per-user preferences.

## Release maintainers

Run `python3 scripts/next-rc.py --dry-run` to inspect candidate allocation.
Without `--dry-run` it creates or reuses a local candidate tag, packages
that commit and verifies the receipts. Use only one release tag per commit.
Qualify the exact final archive and installer. Tagging a build changes its
embedded identity.

`scripts/publish-rc.py` performs remote release actions. A version argument
**publishes by default**. Use `--draft` for an authorized draft. An archive
path requires `--archive-sha256` and `--installer-sha256` from the tested
package and defaults to a draft. Publishing that draft requires `--publish`.
