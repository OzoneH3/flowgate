#!/usr/bin/env python3
"""Apply one additive observation capability to a fresh copy of the server."""

import hashlib
from pathlib import Path
import shutil
import sys


HERE = Path(__file__).resolve().parent
SOURCES = ("wine", "ge11", "ge19")


def server_digest(path):
    digest = hashlib.sha256()
    for entry in sorted((path / "server").iterdir()) + [path / "include/wine/server_protocol.h"]:
        if entry.is_symlink() or not entry.is_file():
            raise SystemExit(f"Unexpected server source {entry}")
        digest.update(str(entry.relative_to(path)).encode() + b"\0")
        digest.update(hashlib.sha256(entry.read_bytes()).digest())
    return digest.hexdigest()


def after(text, anchor, code):
    if text.count(anchor) != 1:
        raise SystemExit(f"Missing or nonunique hook {anchor}")
    return text.replace(anchor, anchor + "\n" + code)


def patch(path):
    """The three prepared trees all count Windows user and system threads separately."""
    request = path / "request.c"
    text = after(request.read_text(), "static struct timeout_user *master_timeout;",
                 "#define FG_USER_THREADS 1\n" + (HERE / "query.inc").read_text())
    text = after(text, "    make_object_permanent( &master_socket->obj );", "    fg_start();")
    text = after(text, "        set_fd_events( sock->fd, -1 );", "        fg_stop();")
    text = after(text, "void close_master_socket( timeout_t timeout )\n{", "    fg_stop();")
    request.write_text(text)

    process = path / "process.c"
    text = after(process.read_text(), '#include "process.h"',
                 "extern void fg_end_process( const struct process *p );")
    for anchor in (
        "static void process_destroy( struct object *obj )\n{\n    struct process *process = (struct process *)obj;",
        "    process->is_terminating = 1;",
        "static void process_killed( struct process *process )\n{",
        "void kill_process( struct process *process, int violent_death )\n{",
    ):
        text = after(text, anchor, "    fg_end_process( process );")
    text = after(text, "    if (!thread->is_system) process->user_threads--;",
                 "    if (!process->user_threads) fg_end_process( process );")
    process.write_text(text)

    for name in ("sock", "handle"):
        dest = path / (name + ".c")
        dest.write_text(dest.read_text() + "\n" + (HERE / (name + ".inc")).read_text())


def main(variant, source, output):
    if variant not in SOURCES:
        raise SystemExit("Unsupported server source")
    pins = dict(line.split() for line in (HERE / "pins").read_text().splitlines())
    src, dst = Path(source).resolve(), Path(output).resolve()
    if ".workspace" not in dst.parts or src == dst or src in dst.parents or dst.exists():
        raise SystemExit("Supply a new, private output tree in .workspace")
    if server_digest(src) != pins[variant]:
        raise SystemExit("Unexpected server source or protocol. Recreate it from pinned archives.")
    shutil.copytree(src, dst, symlinks=True)
    if server_digest(dst) != pins[variant]:
        raise SystemExit("Invalid staged server")
    patch(dst / "server")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("Usage: apply.py wine|ge11|ge19 prepared-tree output-tree")
    main(*sys.argv[1:])
