#!/usr/bin/env bash
set -euo pipefail
[[ $PWD == /work && $HOME == /work/home && $(hostname) == fixture && ! -S run/dbus && ! -S run/private ]]
cat >bus.conf <<'XML'
<busconfig>
<type>session</type><listen>unix:path=/work/run/dbus</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
</busconfig>
XML
dbus-daemon --config-file=/work/bus.conf --nofork >bus.log 2>&1 & db=$!
sleep .4
QT_FORCE_STDERR_LOGGING=1 QT_LOGGING_RULES="qml.debug=true" kwin_wayland --virtual --width "$((($2*100 + $4/2)/$4))" --height "$((($3*100 + $4/2)/$4))" --socket private >kwin.log 2>&1 & wm=$!
trap 'kill "$wm" "$db" 2>/dev/null || true;wait || true' EXIT
for n in {1..70}; do test -S run/private && break; sleep .1; done
test -S run/private
for n in {1..70}; do
  if qdbus6 org.kde.KWin /Scripting 2>/dev/null |grep -q Scripting.loadScript; then break; fi
  sleep .1
done
if grep -Eq 'Found no render device|going to quit KWin' kwin.log; then echo 'No usable compositor'; exit 3; fi
export WAYLAND_DISPLAY=private QT_QPA_PLATFORM=wayland
timeout -k 5 400 node /harness/runner.mjs "$@"
