#!/usr/bin/env bash
# Usage: bash matrix.sh EXTRACTED_GUI NODE_MODULES OUTPUT [churn|visual|all]
set -euo pipefail
umask 077
here=$(realpath "$(dirname "$0")")
root=$(git -C "$here" rev-parse --show-toplevel)
gui=$(realpath "$1")
deps=$(realpath "$2")
out=$(realpath -m "$3")
case "$out" in "$root"/.workspace/*) ;; *) echo 'Choose a private directory under .workspace'; exit 2;; esac
case ${4:-all} in churn|visual|all) ;; *) exit 2;; esac
mkdir -p "$out"
exec 9>"$out/.lock"
flock -n 9 || exit 3
failed=0
run() {
  local name=$1
  shift
  if [[ -s $out/$name/.completed ]]; then
    (cd "$here" && sha256sum --quiet -c "$out/$name/harness.sha256")
    (cd "$gui" && sha256sum --quiet -c "$out/$name/identity.sha256")
    echo "already recorded $name"
    return
  fi
  if [[ -e $out/$name ]]; then
    echo "incomplete run exists, preserving $name"
    failed=1
    return
  fi
  echo "$(date -u +%FT%TZ) starting $name"
  if bash "$here/run.sh" "$gui" "$deps" "$out/$name" "$@" >"$out/$name.log" 2>&1; then
    date -u +%FT%TZ >"$out/$name/.completed"
  else
    echo "incomplete $name, see $name.log"
    failed=1
  fi
}
if [[ ${4:-all} != visual ]]; then
  run film film 1280 720 100
  run churn churn 1440 900 100
fi
if [[ ${4:-all} != churn ]]; then
  for dims in 800x600x100 1024x768x100 1024x768x125 1280x720x100 1280x720x150 1366x768x100 1366x768x125 1920x1080x100 1920x1080x125 1920x1080x150 1920x1080x175 1920x1080x200 2560x1440x150 2560x1440x200; do
    IFS=x read -r width height scale <<<"$dims"
    run "$dims" visual "$width" "$height" "$scale"
  done
fi
exit "$failed"
