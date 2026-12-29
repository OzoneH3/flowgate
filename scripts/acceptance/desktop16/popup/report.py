#!/usr/bin/env python3
"""Replay popup telemetry without launching FlowGate or connecting to any service."""
import argparse
import csv
import json
from pathlib import Path
import re
import statistics
import subprocess
from datetime import datetime


def stamp(event):
    return int(round(datetime.fromisoformat(event["time"].replace("Z", "+00:00")).timestamp() * 1000))


def batch(events, case, kwin):
    selected = [e for e in events if e["case"] == case["case"]]
    def of(kind):
        return [e for e in selected if e["kind"] == kind]

    first, last = stamp(of("start")[0]), stamp(of("end")[-1])
    changes = [e for e in kwin if first <= e["at"] <= last]
    # The CPU clock used by Playwright is monotonic. KWin's millisecond
    # timestamps and Node wall-clock cuts are useful only on this same host.
    writes = of("write")
    visits = of("card")
    retries = of("retry")
    states = of("replace")
    accepted = of("settled")
    clicks = of("action")
    latency = [e["elapsed_ms"] for e in of("dispatch")]
    positions = [
        (b["x"], b["y"], b["width"], b["height"])
        for e in visits for b in e["buttons"]
        if re.fullmatch(r"Block(?: [0-9]+)? once", b["label"], flags=re.I)
    ]
    ready = of("card-ready")
    before = of("start")[0].get("scheduling")
    after = of("end")[-1].get("scheduling")
    cpu_busy = ""
    if before and after and before["cpu"] == after["cpu"]:
        diff = [new - old for old, new in zip(before["ticks"], after["ticks"])]
        if sum(diff) > 0 and min(diff) >= 0:
            cpu_busy = round((1 - (diff[3] + diff[4]) / sum(diff)) * 100, 2)
    ends = of("end")
    assert len(ends) == 1 and case["writes"] == len(writes)
    if accepted:
        assert len(accepted) == 1
        assert accepted[0]["initial"] == 8
    return dict(
        case=case["case"],
        result=case["result"],
        reason=case["reason"].splitlines()[0] if case["reason"] else "",
        elapsed_ms=case["duration_ms"],
        host_cpu=before["cpu"] if before else "",
        host_busy_pct=cpu_busy,
        longest_card_wait_ms=round(max(e["elapsed_ms"] for e in ready), 2) if ready else "",
        card_waits_over_5500ms=sum(e["slow"] for e in ready) if ready else "",
        initial_pending=len(states[0]["pending"]) if states else "",
        peak_pending=max((len(e["pending"]) for e in states), default=0),
        pending_on_exit=case["unresolved"],
        native_added=len([e for e in changes if e["event"] == "added"]),
        compositor_activations=len([e for e in changes if e["event"] == "activation"]),
        compositor_reveals=len([e for e in changes if e["event"] == "minimized" and not e["minimized"]]),
        geometry_events=len([e for e in changes if e["event"] == "geometry"]),
        created_after_warmup=case["creates"],
        browser_focus_gains=case["popup_focus"],
        prompt_loads=case["loads"],
        distinct_frame_rects=len({tuple(e["rect"]) for e in changes}) if changes else "",
        distinct_once_rects=len(set(positions)) if positions else "",
        actions=len(clicks),
        writes=len(writes),
        operation=writes[0]["operation"] if writes else "",
        first_submitted_ids=len(writes[0]["ids"]) if writes else "",
        queued_eight_actions=accepted[0]["writes"] if accepted else "",
        persistent_rules_added=case["rules"],
        median_dispatch_ms=round(statistics.median(latency), 2) if latency else "",
        retry_target_ms=retries[0]["delay"] if retries else "",
        retry_injected_ms=round(retries[0]["elapsed_ms"], 2) if retries else "",
        retry_to_actionable_ms=round(retries[0]["actionable_ms"], 2) if retries else "",
        fixture_offer_count=len(states[0]["offer"]) if states else "",
        sampled_clipped_summaries=sum(bool(e.get("summaryClipped")) for e in visits) if any("summaryClipped" in e for e in visits) else "",
        captured_frames=len(of("frame")),
        capture_gaps=len(of("frame-gap")),
        ipc_warning_lines=len(of("ipc-warning")),
        errors=len(of("error")),
    )


def log_rows(file):
    return [json.loads(row) for row in file.read_text().splitlines() if row.strip()]


def movie(directory, events, scope=False):
    case = 'scope-switch' if scope else 'queued'
    concat = 'scope.ffconcat' if scope else 'frames.ffconcat'
    frames = [e for e in events if e["kind"] == "frame" and e["case"] == case]
    assert frames, case + " capture was not requested or did not complete"
    stream = ["ffconcat version 1.0"]
    for i, frame in enumerate(frames):
        relative = frame["name"]
        assert re.fullmatch("frames-" + case + r"/[0-9]+\.png", relative)
        assert (directory / relative).resolve().is_relative_to(directory)
        duration = (frames[i + 1]["ms"] - frame["ms"]) / 1000 if i + 1 < len(frames) else 0.15
        stream.extend([f"file {relative}", f"duration {duration:.6f}"])
    (directory / concat).write_text("\n".join(stream) + "\n")
    subprocess.run([
        "ffmpeg", "-nostdin", "-v", "error", "-f", "concat", "-safe", "1",
        "-protocol_whitelist", "file", "-i", concat, "-an",
        "-vf", "pad=ceil(iw/2)*2:ceil(ih/2)*2,fps=20",
        "-c:v", "libx264", "-threads", "1", "-crf", "17", "-pix_fmt", "yuv420p",
        "-movflags", "+faststart", "-n", "scope.mp4" if scope else "popup.mp4",
    ], cwd=directory, check=True)


def replay_queued(events):
    """Check user interactions, controller IDs, persistence and pacing separately."""
    primary = [e for e in events if e["case"] == "queued"]
    if not primary or not any(e["kind"] == "end" and e["result"] == "PASS" for e in primary):
        return
    initial = next(e for e in primary if e["kind"] == "replace" and e["pending"])
    queued = set(initial["pending"])
    assert len(queued) == 8
    drafts = [e for e in primary if e["kind"] == "action"]
    calls = [e for e in primary if e["kind"] == "write"]
    seen = [i for e in calls[:-1] for i in e["ids"]]
    final = calls[-1]
    fresh = next(e for e in reversed(primary) if e["kind"] == "replace" and e["pending"])
    assert len(drafts) == len(calls) and len(calls) in (2, 9)
    assert len(seen) == 8 and queued == set(seen)
    assert len(fresh["pending"]) == 1 and fresh["pending"][0] not in queued
    assert final["ids"] == fresh["pending"] and final["at"] >= fresh["ms"]
    for draft, call in zip(drafts, calls):
        assert draft["id"] in call["ids"] and draft["ms"] <= call["at"]
        if len(call["ids"]) == 1:
            assert (call["operation"], call["action"], call["scope"]) == ("decide", "block", "once")
        else:
            assert call["operation"] == "block-group-once"
            assert len(call["ids"]) == len(initial["offer"]) == 8 and set(initial["offer"]) == queued
    loaded = [e for e in primary if e["kind"] == "window" and e["event"] == "load" and "prompt.html" in e["url"]]
    assert len(loaded) == len(calls)
    for draft, window in zip(drafts, loaded):
        assert "request=" + draft["id"] in window["url"]
    assert not primary[-1]["rules"] and not primary[-1]["unresolved"]


def replay_retries(events):
    for delay in (50, 250, 1000, 5000, 15000, 30000):
        retry = [e for e in events if e["case"] == f"retry-{delay}"]
        if not retry or not any(e["kind"] == "end" and e["result"] == "PASS" for e in retry):
            continue
        a, b = [e for e in retry if e["kind"] == "write"]
        old, fresh = [e for e in retry if e["kind"] == "replace" and e["pending"]]
        assert a["ids"] == old["pending"] != fresh["pending"] == b["ids"]
        assert a["scope"] == b["scope"] == "once" and a["action"] == b["action"] == "block"
        assert old["ms"] < a["at"] < fresh["ms"] < b["at"]
        assert len([e for e in retry if e["kind"] == "action"]) == 2
        assert not retry[-1]["rules"] and not retry[-1]["unresolved"]


def replay_scope(events):
    """Check that the foreground panel and submitted scope agree with the recorded action."""
    for name in ("scope-switch", "scope-next-request", "scope-remember-wire", "scope-press-change"):
        selected = [e for e in events if e["case"] == name]
        if not any(e["kind"] == "end" and e["result"] == "PASS" for e in selected):
            continue
        panels = [e for e in selected if e["kind"] == "match-panel"]
        writes = [e for e in selected if e["kind"] == "write"]
        assert panels
        for e in panels:
            expected = {"session": "sessionFields", "remember": "rememberPanel"}
            assert e["panel"] == expected.get(e["duration"], "fixedScope")
            assert not e["overflow"]
            assert all(f["disabled"] or (f["inViewport"] and f["hit"] and f["tabIndex"] >= 0)
                       for f in e["fields"])
        if name == "scope-switch":
            assert not writes
            geometry, = [e["cards"] for e in selected if e["kind"] == "scope-geometry"]
            assert len(geometry) == 6
            assert len({tuple(c["bounds"][k] for k in ("x", "y", "width", "height"))
                        for c in geometry}) == 1
            assert len({tuple(c["action"][k] for k in ("x", "y", "width", "height"))
                        for c in geometry}) == 1
            assert [e["duration"] for e in panels] == ["once", "60", "session", "session", "remember", "once"]
            assert [[f["value"] for f in e["fields"] if f["key"] in ("sessionAddress", "sessionPort")]
                    for e in panels[2:4]] == [["current", "current"], ["any", "any"]]
        elif name == "scope-next-request":
            assert not writes
            assert len({e["id"] for e in selected if e["kind"] == "card"}) == 2
            assert all(f["value"] == "current" for f in panels[-1]["fields"])
        elif name == "scope-remember-wire":
            assert len(writes) == 1
            write = writes[0]
            assert (write["operation"], write["scope"], write["action"]) == ("decide", "persistent", "block")
            assert write["remember"] == dict(address=False, port=True, protocol=True, process=False)
            assert [(e["filter"]["remote_address"], e["filter"]["local_port"]) for e in selected
                    if e["kind"] == "accepted-fixture-rule"] == [("*", 443)]
        else:
            assert len(writes) == 1 and writes[0]["operation"] == "process-session-confirm"
            assert writes[0]["match"] == {"address": "any", "port": "current"}
            release = next(e for e in selected if e["kind"] == "release-target")
            keyboard = next(e for e in selected if e["kind"] == "action" and e["method"] == "keyboard")
            assert release["id"] == "allow" and release["ms"] < keyboard["ms"] <= writes[0]["at"]


def report(directory, render=False):
    revision = json.loads((directory / "source.json").read_text())["source"]
    events = log_rows(directory / "events.jsonl")
    cases = log_rows(directory / "cases.jsonl")
    kwin = (directory / "kwin.log").read_text()
    assert "FLOWGATE_PROMPT_CONFIRMED" in kwin, "No native reveal confirmation"
    native = [json.loads(line.split("POPUP_AUDIT ", 1)[1])
              for line in kwin.splitlines() if "POPUP_AUDIT {" in line]
    ids = {e["id"] for e in native if "connection permission" in e["title"]}
    popup = [e for e in native if e["id"] in ids]
    assert popup, "No passive popup trace"
    assert (directory / "campaign.log").read_text().rstrip().endswith("done"), "Interrupted run"
    replay_queued(events)
    replay_retries(events)
    replay_scope(events)
    rows = [dict(revision=revision, **batch(events, c, popup)) for c in cases]
    assert len(rows) == len({row["case"] for row in rows})
    failures = [row["case"] for row in rows if row["result"] != "PASS"]
    print(revision, len(cases), "cases", failures or "all scripted checks passed")
    print("Native shells including warmup", len(ids), "activations including warmup",
          sum(e["event"] == "activation" for e in popup))
    if render:
        movie(directory, events)
        if any(e["case"] == "scope-switch" and e["kind"] == "frame" for e in events):
            movie(directory, events, True)
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path, nargs="+")
    parser.add_argument("--movie", action="store_true", help="Write one new popup.mp4 inside each run")
    parser.add_argument("--csv", type=Path, required=True, help="New CSV path")
    args = parser.parse_args()
    output = [row for d in args.runs for row in report(d.resolve(strict=True), args.movie)]
    with args.csv.open("x", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=list(output[0]))
        writer.writeheader()
        writer.writerows(output)
