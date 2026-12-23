#!/bin/sh
# Compile only; never activates traffic control. Run inside the project's build caps.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
out=${1:-"$root/build/shaping-m1"}
case "$out" in "$root"/build/*) ;; *) echo 'output must be inside repository build' >&2; exit 2;; esac
mkdir -p "$out"
cd "$root"
source_map="-ffile-prefix-map=$root=/usr/src/flowgate"
. ./scripts/go-env.sh
export GOMAXPROCS=2 GOTOOLCHAIN=local
export GOCACHE="$root/build/backend-go/cache"
pin=
if [ -n "${2:-}" ]; then
    digest=$(sha256sum -- "$2")
    pin="-X main.holderIteratorSHA256=${digest%% *}"
fi
CGO_ENABLED=0 go build -p=1 -trimpath -ldflags "$pin" -o "$out/probe" ./experimental/upload-shaper/probe
CGO_ENABLED=0 go build -p=1 -trimpath -o "$out/inspect" ./experimental/upload-shaper/tests/inspect
clang "$source_map" -O2 -g -target bpf -c experimental/upload-shaper/shaping.bpf.c -o "$out/classify.bpf.o"
cc "$source_map" -O2 -Wall -Wextra -Werror experimental/upload-shaper/kernel.c -o "$out/kernel" -lbpf
cc "$source_map" -O2 -Wall -Wextra -Werror experimental/upload-shaper/tests/sender.c -o "$out/sender"
cp experimental/upload-shaper/controller.py "$out/controller.py"
