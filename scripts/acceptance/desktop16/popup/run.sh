#!/usr/bin/env bash
# Synthetic IPC only. Never point Playwright at the installed session.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
test "$#" -ge 4 || { echo "Usage: $0 PACKAGE_ROOT ELECTRON_NODE_MODULES OUTPUT_PATH legacy|group|session|scope|short";exit 2; }
package=$(realpath "$1")
deps=$(realpath "$2")
root=$(realpath "$repo/.workspace")
output=$(realpath -m "$3")
case "$output" in "$root"/*) ;; *) echo "Use a fresh private directory under .workspace";exit 2;; esac
case "$package" in "$root"/*) ;; *) echo "Use an isolated extracted package in .workspace";exit 2;; esac
[[ "$4" == legacy || "$4" == group || "$4" == session || "$4" == scope || "$4" == short ]]
test -d "$deps/playwright-core"
test -x "$package/gui/runtime/electron"
test -f "$package/gui/electron/dist/main.cjs"
mkdir -p "$(dirname "$output")"
mkdir -m 700 "$output"
mkdir -m 700 "$output"/{tmp,run,home}
if [[ -n ${SYNTHETIC_LIST:-} ]]; then
  case "$(realpath "$SYNTHETIC_LIST")" in "$root"/*) ;; *) exit 2;; esac
  cp "$SYNTHETIC_LIST" "$output/issued.json"
  (cd "$output" && sha256sum issued.json) >"$output/issued.sha256"
fi
if [[ -n ${SYNTHETIC_SESSIONS:-} ]]; then
  case "$(realpath "$SYNTHETIC_SESSIONS")" in "$root"/*) ;; *) exit 2;; esac
  mkdir "$output/session-fixtures"
  cp "$SYNTHETIC_SESSIONS"/{allow,block}{15,16,19,21,24}.json "$output/session-fixtures/"
  (cd "$output" && sha256sum session-fixtures/*.json) >"$output/session-fixtures.sha256"
fi
cp "$package/gui/matched-manifest.json" "$output/source.json"
(cd "$package" && sha256sum gui/runtime/electron gui/electron/dist/{main.cjs,renderer.js,prompt.html} gui/matched-manifest.json) >"$output/identities"
(cd "$here" && sha256sum *.mjs kwin.js run.sh) >"$output/harness"
devices=()
for node in /dev/dri/renderD* /dev/nvidia[0-9]* /dev/nvidiactl /dev/nvidia-uvm;do
  if [[ -c "$node" && -r "$node" && -w "$node" ]];then devices+=(--dev-bind "$node" "$node");fi
done
# Hide every host display, D-Bus endpoint, daemon socket and home directory.
# KWin and Electron need only their own guest directories.
exec bwrap --die-with-parent --unshare-net --unshare-pid --unshare-ipc \
 --ro-bind /usr /usr --ro-bind /etc /etc --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 --symlink usr/bin /sbin \
 --proc /proc --dev /dev "${devices[@]}" --ro-bind /sys /sys --bind "$output" /out --bind "$output/tmp" /tmp \
 --ro-bind "$here" /lab --ro-bind "$deps" /node_modules --ro-bind "$package/gui" /gui --chdir /out \
 env -i PATH=/usr/bin:/bin LANG=C.UTF-8 HOME=/out/home TMPDIR=/tmp XDG_RUNTIME_DIR=/out/run \
 XDG_CACHE_HOME=/out/home/cache XDG_DATA_HOME=/out/home/data XDG_CONFIG_HOME=/out/home/config XDG_CURRENT_DESKTOP=KDE \
 DBUS_SESSION_BUS_ADDRESS=unix:path=/out/run/dbus FLOWGATE_INSTALLED=1 \
 bash -eu -c '
cat >dbus.conf <<END
<busconfig>
<type>session</type><listen>unix:path=/out/run/dbus</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
</busconfig>
END
dbus-daemon --config-file=/out/dbus.conf --nofork >dbus.log 2>&1 & db=$!
trap "kill $db" EXIT
for n in {1..80};do test -S run/dbus && break; sleep .1;done
test -S run/dbus
width=1440 height=1000
if [[ $1 == short ]];then width=960 height=540;fi
QT_FORCE_STDERR_LOGGING=1 QT_LOGGING_RULES="qml.debug=true" kwin_wayland --virtual --width "$width" --height "$height" --socket private >kwin.log 2>&1 & wm=$!
trap "kill $wm $db 2>/dev/null || true" EXIT
for n in {1..100};do test -S run/private && break; sleep .1;done
test -S run/private
export WAYLAND_DISPLAY=private QT_QPA_PLATFORM=wayland
for n in {1..70};do
  if qdbus6 org.kde.KWin /Scripting 2>/dev/null |grep -q Scripting.loadScript;then break;fi
  sleep .1
done
id=$(qdbus6 org.kde.KWin /Scripting org.kde.kwin.Scripting.loadScript /lab/kwin.js popup-audit)
[[ "$id" =~ ^[0-9]+$ ]]
qdbus6 org.kde.KWin "/Scripting/Script$id" org.kde.kwin.Script.run
timeout -k 5 720 node /lab/campaign.mjs "$@" >campaign.log 2>&1
' _ "${@:4}"
