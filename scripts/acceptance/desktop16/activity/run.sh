#!/usr/bin/env bash
# Usage: bash run.sh GUI_DIR PLAYWRIGHT_NODE_MODULES FRESH_OUTPUT MODE WIDTH HEIGHT SCALE
# All arguments except MODE and dimensions are host paths. MODE = pilot, churn, film, visual, compact or sessions.
set -euo pipefail
umask 077
[[ $# == 7 ]] || { head -n 3 "$0"; exit 2; }
src=$(realpath "$(dirname "$0")")
root=$(git -C "$src" rev-parse --show-toplevel)
gui=$(realpath "$1")
case "$gui" in "$root"/.workspace/*) ;; *) echo "Use a private extracted package under .workspace"; exit 2;; esac
deps=$(realpath "$2")
out=$(realpath -m "$3")
case "$out" in "$root"/.workspace/*) ;; *) echo "Use a fresh private .workspace path"; exit 2;; esac
[[ -x $gui/runtime/electron && -f $gui/electron/dist/main.cjs && -f $deps/playwright-core/package.json ]]
[[ $4 =~ ^(pilot|churn|film|visual|compact|sessions)$ && $5 =~ ^[0-9]{3,4}$ && $6 =~ ^[0-9]{3,4}$ && $7 =~ ^(100|125|150|175|200)$ ]]
mkdir "$out"
mkdir "$out"/{home,tmp,run}
(cd "$gui" && sha256sum runtime/electron matched-manifest.json electron/package.json electron/dist/{main.cjs,renderer.js}) > "$out/identity.sha256"
(cd "$src" && sha256sum *.mjs *.sh) > "$out/harness.sha256"
printf "root:x:0:0:root:/root:/bin/false\noperator:x:%s:%s:Test:/work/home:/bin/false\n" "$(id -u)" "$(id -g)" >"$out/passwd"
# KWin needs a renderer even for a virtual output. Never expose a host display socket.
devices=()
for d in /dev/dri/renderD128 /dev/nvidia{0,ctl,-uvm}; do
  if [[ -c $d ]]; then devices+=(--dev-bind "$d" "$d"); fi
done
exec nice -n 15 taskset -c "${FG_DESKTOP_CPUS:?select assigned CPUs}" bwrap --die-with-parent \
 --unshare-net --unshare-pid --unshare-ipc --unshare-uts --hostname fixture \
 --ro-bind /usr /usr --ro-bind /etc /etc --ro-bind "$out/passwd" /etc/passwd --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 --symlink usr/bin /sbin \
 --proc /proc --dev /dev "${devices[@]}" --ro-bind /sys /sys --bind "$out" /work --bind "$out/tmp" /tmp \
 --ro-bind "$gui" /package --ro-bind "$deps" /node_modules --ro-bind "$src" /harness --chdir /work \
 env -i PATH=/usr/bin:/bin LANG=C.UTF-8 HOME=/work/home TMPDIR=/tmp XDG_RUNTIME_DIR=/work/run XDG_CACHE_HOME=/work/home/cache \
 XDG_DATA_HOME=/work/home/data XDG_CONFIG_HOME=/work/home/config XDG_CURRENT_DESKTOP=KDE DBUS_SESSION_BUS_ADDRESS=unix:path=/work/run/dbus \
 FLOWGATE_INSTALLED=1 bash /harness/session.sh "${@:4}"
