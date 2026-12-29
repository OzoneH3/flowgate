#!/usr/bin/env python3
"""Replay the GE release server and protocol patch subset, never its install script."""

from fnmatch import fnmatch
from pathlib import Path
import re
import subprocess
import sys


def package_patches(root, key):
    ge = root / (key + "parent") / "patches"
    script = (ge / "protonprep-valve-staging.sh").read_text()
    hot = ge / "wine-hotfixes"

    # Preserve release order. The first em-fixups patch precedes wineland.
    yield from sorted((hot / "wine-wayland").glob("*.patch"))
    yield from sorted((hot / "em-fixups").glob("0001-*.patch"))
    yield from sorted((hot / "wineland-child-rendering").glob("*.patch"))
    for patch in sorted((hot / "em-fixups").glob("*.patch")):
        if not patch.name.startswith("0001-"):
            yield patch

    # Only this enabled staging group changes the server in these two releases.
    yield from sorted((root / "staging/patches/ws2_32-af_unix").glob("0*.patch"))
    for line in script.splitlines():
        p = re.search(r'^\s*apply_patch "\.\./patches/(wine-hotfixes/pending/[^"]+\.patch)"', line)
        if p:
            yield ge / p.group(1)
        if line.lstrip().startswith("for patch in ../patches/proton-ds5-haptic/"):
            yield from sorted((ge / "proton-ds5-haptic").glob("*.patch"))


def main(key):
    if key not in ("ge11", "ge19"):
        raise SystemExit("Unknown GE build")
    root = Path.cwd()
    base = root / (key + ".src")
    include = ("server/*", "include/wine/server_protocol.h", "include/ntuser.h",
               "include/winternl.h", "include/wine/hwnd_dmabuf.h")
    for patch in package_patches(root, key):
        files = re.findall(rb"^\+\+\+ b/([^\s]+)", patch.read_bytes(), re.M)
        if not any(fnmatch(fn.decode(), pattern) for fn in files for pattern in include):
            continue
        print(patch.relative_to(root), flush=True)
        subprocess.run(["git", "apply", "--no-index", "--whitespace=nowarn",
                        *["--include=" + i for i in include], str(patch)], check=True, cwd=base)
    subprocess.run(["./tools/make_requests"], check=True, cwd=base)
    if "#define SERVER_PROTOCOL_VERSION 938\n" not in (base / "include/wine/server_protocol.h").read_text():
        raise SystemExit("Unexpected generated protocol")


if __name__ == "__main__":
    main(sys.argv[1])
