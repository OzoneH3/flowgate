#!/bin/sh
# Only compile and generate a libbpf skeleton. This script never attaches anything.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build/phase-a
clang "-ffile-prefix-map=$PWD=/usr/src/flowgate" -g -O2 -Wall -Werror -target bpf -c internal/phasea/bpf/gate.bpf.c -o build/phase-a/phase.bpf.o
bpftool gen skeleton build/phase-a/phase.bpf.o name phase_gate >build/phase-a/phase.skel.h
