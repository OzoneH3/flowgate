#!/usr/bin/env bash
# Native focus and keyboard checks against an isolated production build.
set -euo pipefail
umask 077
repo=$(cd "$(dirname "$0")/../.." && pwd)
workspace="$repo/.workspace"
src=$(realpath "${1:?pass the private Electron build directory under .workspace}")
[[ "$src/" == "$workspace/"* && -f "$src/dist/main.cjs" && -f "$src/test/permission-popup-layout.mjs" ]]
deps=$(realpath "$src/node_modules")
[[ -x "$deps/electron/dist/electron" && -d "$deps/playwright-core" ]]
work=$(mktemp -d "$workspace/popup-focus-XXXXXXXX")
echo "Private KWin evidence in $work"
mkdir "$work/electron"
cp -r "$src"/{dist,package.json,test} "$work/electron"
ln -s "$deps" "$work/electron/node_modules"
cd "$work/electron"
sha256sum dist/{main.cjs,renderer.js,prompt.html,permission-popup.css} \
  test/permission-popup-layout.mjs "$deps/electron/dist/electron" > "$work/identities"
unset DISPLAY WAYLAND_DISPLAY WAYLAND_SOCKET XAUTHORITY SESSION_MANAGER DESKTOP_STARTUP_ID
export NODE_ENV=production FLOWGATE_INSTALLED=0 XDG_CURRENT_DESKTOP=KDE
export ELECTRON_OVERRIDE_DIST_PATH="$deps/electron/dist"

check_focus() (
  local mode=$1 dir="$work/$1" db wm
  export HOME="$dir/home" XDG_RUNTIME_DIR="$dir/run" TMPDIR="$dir/tmp"
  export XDG_CACHE_HOME="$HOME/cache" XDG_CONFIG_HOME="$HOME/config"
  export XDG_STATE_HOME="$HOME/state" XDG_DATA_HOME="$HOME/data"
  mkdir -p "$HOME" "$XDG_RUNTIME_DIR" "$TMPDIR"
  export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/dbus"
  cat > "$dir/dbus.conf" <<END
<busconfig>
<type>session</type><listen>$DBUS_SESSION_BUS_ADDRESS</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*"/><allow receive_sender="*"/><allow own="*"/></policy>
</busconfig>
END
  dbus-daemon --nofork --config-file="$dir/dbus.conf" > "$dir/dbus.log" 2>&1 &
  db=$!
  trap 'kill "$db" 2>/dev/null || true' EXIT
  for _ in {1..60}; do [[ -S "$XDG_RUNTIME_DIR/dbus" ]] && break; sleep .1; done
  [[ -S "$XDG_RUNTIME_DIR/dbus" ]]
  # A headless KWin can start locked, denying even deliberate activation of
  # the fixture's main window. Only this disposable compositor has no locker.
  kwin_wayland --virtual --no-lockscreen --width "$2" --height "$3" --socket popup-focus \
    > "$dir/kwin.log" 2>&1 &
  wm=$!
  trap 'kill "$wm" "$db" 2>/dev/null || true; wait || true' EXIT
  export WAYLAND_DISPLAY=popup-focus QT_QPA_PLATFORM=wayland
  for _ in {1..100}; do
    if [[ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]] && \
        qdbus6 org.kde.KWin /Scripting > "$dir/scripting.log" 2>&1; then break; fi
    sleep .1
  done
  grep -q Scripting.loadScript "$dir/scripting.log"
  FLOWGATE_TEST_POPUP_POLISH="$mode" timeout -k 5s 120s node test/permission-popup-layout.mjs \
    2>&1 | tee "$dir/check.log"
)

check_focus wayland 1440 1080
check_focus scaled 800 600
check_focus focus-loss 1440 1080
