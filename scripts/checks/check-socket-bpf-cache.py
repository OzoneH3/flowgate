#!/usr/bin/env python3
"""Check an incremental socket build without loading any program into the kernel."""
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PROGRAMS = {
    'phasea': ('udp_header.h', 'phase-a/phase.bpf.o'),
    'socketgrant': ('route_gate.bpf.c', 'socket-route-build/route_gate.bpf.o'),
}


def compiled(work):
    subprocess.run(['sh', 'scripts/build-socket-authorization.sh'], cwd=work, check=True)
    objects = {}
    for package, (_, artifact) in PROGRAMS.items():
        name = subprocess.check_output(
            ['go', 'list', '-tags', 'socketprototype', '-export', '-f', '{{.Export}}',
             './internal/' + package], cwd=work, text=True).strip()
        obj = (work / 'build' / artifact).read_bytes()
        if not obj or obj not in Path(name).read_bytes():
            raise SystemExit(f'{package} does not contain the regenerated BPF program')
        objects[package] = obj
    return objects


def main():
    (ROOT / 'build').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as tmp:
        work = Path(tmp)
        for file in ('go.mod', 'go.sum', 'scripts/build-socket-authorization.sh',
                     'scripts/build-phase-a.sh', 'experiments/socket-auth/gate.bpf.c',
                     'experiments/socket-auth/gate.h'):
            (work / file).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / file, work / file)
        shutil.copytree(ROOT / 'internal', work / 'internal')
        before = compiled(work)
        for package, (source, _) in PROGRAMS.items():
            path = work / 'internal' / package / 'bpf' / source
            # Change only the BTF line information in the private copy.
            path.write_bytes(b'\n' + path.read_bytes())
        for package, obj in compiled(work).items():
            if before[package] == obj:
                raise SystemExit(f'{package} fixture did not change the BPF object')
            print(f'{package} contains the updated program after a warm rebuild')


if __name__ == '__main__':
    main()
