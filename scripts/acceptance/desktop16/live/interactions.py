"""Offline cross-check of continuously running game actors and real popup actions."""
import argparse
import csv
import re
from pathlib import Path
from reconcile import OFFSETS, check_ui, events, load, need, one


def interaction(root):
    guest = load(root / "result")
    gui = load(root / "events.jsonl")
    check_ui(gui)
    start = one(guest, "start")
    port = str(start["base"])
    game = one(guest, "backlog")["ids"]
    mode = start["mode"]
    session = mode == "session"
    need(len(game) == len(set(game)) == 8, "eight initial IDs")
    one(guest, "verified", policy=start["policy"], blocked=14, allowed=1, unexpected=0)
    one(guest, "delivery", stage="backlog", sent=8, distinct_sources=8, received=0)
    one(guest, "delivery", stage="fresh-sockets", sent=6, distinct_sources=6, received=0)
    one(guest, "delivery", stage="positive-control", sent=1, received=1)
    one(guest, "clear", sessions=int(session))
    one(guest, "settled", outstanding=0, retries=0 if session else 6)
    stream = events(guest, "replacement")
    need([v["target_ms"] for v in stream] == OFFSETS, "offsets")
    ids = {v["request"] for v in stream if v["request"]}
    need(not ids.intersection(game), "recycled ID")
    clicks = events(gui, "explicit", port=port)
    initial = [c for c in clicks if c["id"] in game]
    later = [c for c in clicks if c["id"] in ids]
    need(len(initial) + len(later) == len(clicks), "unrelated action")
    if session:
        c = one(gui, "session-click", port=port, action="block", scope="current-current")
        need(c["id"] in game and not clicks and not ids, "session extension")
        initial = [c]
    else:
        def covers(subset, count):
            total = 0
            for c in subset:
                match = re.fullmatch(r"Block(?: (\d+))? once", c["label"])
                need(match, "unexpected label")
                total += int(match[1] or "1")
            need(total == count, "card coverage")
        covers(initial, 8)
        covers(later, 6)
        need(len(ids) == 6 and len(initial) == (8 if mode == "single" else 1), "Once counts")
        one(guest, "audited", blocked=14)
    activation = [ev for row in events(gui, "sample") for ev in row["activation"]]
    mains = {w["id"] for r in events(gui, "sample") for w in r["windows"] if w["main"]}
    focus = [v for v in activation if v["kind"] == "browser-window-focus" and v["id"] not in mains]
    created = [v for v in activation if v["kind"] == "browser-window-created" and v["id"] not in mains]
    return dict(revision=start["build"], daemon=start["binary"], mode=mode,
                sockets=14, initial_requests=8, fresh_requests=len(ids), initial_actions=len(initial),
                subsequent_actions=len(later), actions=len(initial)+len(later),
                observed_nonmain_creations=len(created), observed_nonmain_focus=len(focus),
                max_offset_error_ms=round(max(abs(v["actual_ms"]-v["target_ms"]) for v in stream), 3),
                blocked=14, unexpected=0, explicit_control=1, outstanding=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roots", type=Path, nargs="+")
    parser.add_argument("--out", type=Path, required=True)
    opt = parser.parse_args()
    rows = [interaction(p) for p in opt.roots]
    with opt.out.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
