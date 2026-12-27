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

A fresh install, including a reinstall with retained data, starts in
monitoring. Existing compatible rules stay saved. Monitoring observes
traffic without enforcing those rules. The installer does not grant
essential permissions.

For a packaged update use the same verified commands above with
`update` in place of the final `install`. A direct update returns 10
for a verified unchanged installation. An explicit install of the same
release refuses. A changed update checks compatibility and the running
build, requests Stop if protected, takes a snapshot after the writer
exits and verifies the new daemon in monitoring. **Protection is
interrupted during the switch.** Plan for that interval locally.
A monitoring update stays in monitoring. A protected update then tries
to restore Incoming or Both and verifies the active profile in both
protection and enforcement. Read the final result. A failed restoration
can leave the new software installed in monitoring.

Retained builds, desktops, rescue copies and machine snapshots under
`/var/lib/flowgate/backups` can accumulate. Check space on both the
installation and data filesystems before updating. Keep the receipts,
matching predecessor and backups together.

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

Run these commands locally as the enrolled administrator. **During an
interrupted update an older installed wrapper or rescue script can restore
an older database on plain recovery without asking.** If the installed
version is older or uncertain, use the corrected, independently verified
external installer below before running any recovery command. Keep the terminal
output, service logs and backup path. Resolve ownership or compatibility
errors before retrying. Leave journals, locks, activation records and
firewall objects intact.

| Goal | Command | Verified outcome on success |
| --- | --- | --- |
| Recover a completed installation | `sudo /usr/local/sbin/flowgate-recover` | Monitoring saved, owned interception cleared and daemon verified in monitoring |
| Stop the daemon | `sudo /usr/local/sbin/flowgate-recover --stop-only` | Monitoring saved, daemon stopped and owned interception cleared. Boot enablement unchanged |
| Switch software | `sudo /usr/local/sbin/flowgate-recover --rollback` | Compatible predecessor with current rules and settings in monitoring |
| Remove software | `sudo /usr/local/sbin/flowgate-uninstall` | Registered software removed, machine databases, configuration and user preferences retained |

The fixed rescue command `sudo /usr/local/libexec/flowgate/rescue` accepts
the same recovery options if both rescue files are intact. An early
interruption can precede their publication. From the directory of the
**independently verified** installer use
`sudo /usr/bin/python3 -I -B ./flowgate-release.py recover` or replace
`recover` with `uninstall` for retained-data removal. Options such as
`--stop-only` follow `recover`.

### Interrupted first install

1. If recovery reports interrupted preparation, repeat the offline
   preflight and **install** with the original trusted archive, the same
   enrolled account and desktop configuration. Verify the installer
   separately if using a corrected one with an older archive. Keep
   the original archive digest. The archive supplies the installed tools,
   so completing an older installation still installs its older recovery
   script. Keep the corrected external installer available. Retry validates
   both receipts, staged desktop, rescue files and any published backend before resuming the
   original transaction under the installation lock.
2. If the switch has begun, run recovery first. It checks the recorded
   installation, required snapshot, tools and units. If publication is
   incomplete or startup still fails, use the verified external
   `uninstall` command **without purge** and reinstall. This path requires
   a verified first installation with no predecessor. It preserves current
   databases and configuration. If only startup enablement is missing,
   review the verified installation and follow the enablement check below.
3. If any evidence differs, stop. Retain the package, state directory,
   backup and reported paths for administrator inspection. A different
   archive or a fresh build with the same version cannot prove ownership.

A caught refusal **before** the switch can instead leave retained release
receipts with no active or pending installation. Correct the reported
cause and install a verified build. In this case a different build is
permitted. Earlier preparation receipts remain separate from the new
transaction. Recovery checks their rescue identities. Uninstall verifies
the registered trees before removing them. Without a current or pending
installation, the files are preserved for review.

### Failed updates and software rollback

A refusal before cutover can leave the verified predecessor unchanged,
including active protection, or in monitoring after Stop. Check the actual
state. Before snapshot completion, ordinary recovery verifies the unchanged
predecessor or restarts it in monitoring. No database snapshot is applied.

A failed switch attempts to restore the predecessor and the stopped
writer’s database and configuration in monitoring. A verified rollback
still means the requested update failed. If rollback also fails, cleanup
and disabling the service are best effort. Treat enforcement, cleanup and
boot startup as unknown until verified.

For a pending update with a completed snapshot, ordinary recovery can
warn that restoring the predecessor would **replace current data**.
Review the named snapshot, current rules and configuration first.
Only if you intend to revert that data, use
`sudo /usr/local/sbin/flowgate-recover --restore-snapshot` or the verified
external installer with `recover --restore-snapshot`. Later changes,
including new Blocks, will no longer be active. The rollback saves the
displaced database files in the backup’s `failed-state` directory or a
retry directory. The private `replaced.json` inventory maps displaced
configuration and other files to their saved copies. With an older
bundled installer the corrected external tool saves the non-database
files separately under `before-restore-*` in the same backup.

There is no automatic merge. To keep later edits, use the corrected
external installer with `recover --stop-only`, verify the service is
inactive and have the administrator back up the stopped
`/var/lib/flowgate` and `/etc/flowgate` trees, including database sidecars,
ownership, permissions and attributes, to private storage. Verify the copy
before deciding whether to restore the earlier snapshot. Keep the pending
transaction and the originals intact during review.

For an intentional **software rollback** after a completed update, use
`--rollback`. It needs a running, settled daemon, a verified predecessor
and desktop, and compatible state and rule schemas. After `--stop-only`,
recover monitoring first. Rollback checks current rule documents and
settings against the stopped writer’s snapshot and ends in monitoring.
It does not reactivate the previous profile.

### Missing or damaged protection mode

A fresh installation publishes schema 1 monitoring before the installed
service starts. Only the committed `/var/lib/flowgate/protection.json`
is authoritative. A change interrupted before rename leaves the previous
mode in force. After rename the new file governs. A leftover temporary
file, a policy database and a previous daemon do not select a profile.
An existing valid file needs no migration. An ordinary update requires
the committed mode to agree with the settled daemon.

Use a local console. Inspect `journalctl -b -u flowgate-guard -u flowgate`.
When intent cannot be validated, a verified temporary guard can remain
while the unit fails and the API is unavailable. New inbound connections,
outbound TCP and UDP and DHCP can be blocked. For a known-good restoration,
keep the failed service stopped, preserve damaged state privately, restore
the verified root-owned mode file atomically from a trusted matching
backup and restore storage. Reset the failed units and start
`flowgate.service`. Verify the desired and active profile separately.

For an explicit return to monitoring on a completed installation, run
`sudo /usr/local/sbin/flowgate-recover --stop-only`. This intentionally
disables protection. Recovery saves damaged regular bytes privately as
`/var/lib/flowgate/protection.saved-*` before replacement. If preservation
fails, or the path is a symlink, directory or special file, resolve the
storage or restore the trusted configuration locally before retrying.
Verify successful cleanup, then use `sudo systemctl reset-failed flowgate.service flowgate-guard.service`
and `sudo /usr/local/sbin/flowgate-recover`. Check monitoring and the
policy inventory before reactivating a profile. Preserve a damaged policy
and all sidecars together. Recover known-good policy before resuming the
writer. For pending installations follow the transaction instructions above.

**Guard metadata compatibility.** A guard published using the private
`/var/lib/flowgate/guard-recovery` store requires the corrected binary.
The last fallback uses a private, boot-bound Linux user key. Installing
or upgrading the binary enables it without provisioning a secret or
changing any system permissions. A verified emergency guard in the
journal covers the temporary startup rules only. Check normal protection
independently. Restore storage and retry the service for a verified handover,
or complete a verified Stop with the publishing version before rollback,
downgrade or uninstall. Older binaries cannot release a kernel-backed guard.
If key access is denied, restore the required access first. If the key
itself has been lost, preserve durable state, restore working storage and
boot from a local console with the current version to establish a new
generation. Verify enforcement before relying on connectivity.
Never remove a firewall table, journal or ownership file manually.
An empty `guard.json` can hold its
record in the `user.flowgate.guard` extended attribute. Older versions
may be unable to read it. Preserve the file and its attributes, restore
free space and complete a verified Stop with the current version before
downgrading. See [guard storage requirements](BACKEND-PHASE-9.md#local-master-follow-up).

### Verify startup and reactivate explicitly

Check `systemctl is-active flowgate.service`,
`systemctl is-enabled flowgate.service` and
`/usr/local/sbin/flowgate-control status` separately. Starting a service
does not re-enable a disabled unit. After verified recovery, if startup
is wanted and the verified unit was disabled, an administrator can run
`sudo systemctl enable flowgate.service` and check again. The daemon
pulls in its guard. If a first-install receipt remains pending after an
enablement warning, rerun recovery.

For protection, review the rules, select Incoming or Both, check readiness
and start protection in the desktop. Alternatively run
`/usr/local/sbin/flowgate-control incoming` or
`/usr/local/sbin/flowgate-control both`. These requests can return before
activation finishes. Recheck status until the desired mode matches the
intended profile and both protection and enforcement report active with
that profile. For a live Stop use `/usr/local/sbin/flowgate-control stop`.
Check for desired monitoring, both states stopped and confirmed cleanup.
If the API is unavailable, inspect the service logs and use local recovery.
A saved mode or a successful service start alone cannot establish packet
delivery or denial.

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

Uninstall stops the managed daemon and desktop and checks cleanup before
removing owned units and entries. Ordinary removal retains data. The
separate `--purge` option intentionally deletes machine configuration,
databases and backups. It leaves per-user preferences and is unsuitable
for recovery.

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
