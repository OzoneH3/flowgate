#!/usr/bin/env python3
"""Replay offline guest, isolated Electron and receiver evidence. See README.md."""
import argparse
import bisect
import csv
import hashlib
import json
import math
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

from network import compare, measured
from series import (QUEUE_COUNTERS, PRIMARY, KERNEL, cooldown, guest_interval,
                    number, quantile, ui_interval, visibility)

GUEST_METRICS = (
    "daemon_pct", "service_pct", "steal_pct", "rss_mib", "live_mib", "fd", "goroutines",
    "permissions", "pending", "alloc_mb_s", "gc_s", "iterator_tables_s", "fallback_tables_s",
    "proc_tables_s", "bulk_checks_s", "bulk_failures_s", "rejections_s", "occupancy", "cost_ms",
)
CLIENT_METRICS = ("main_pct", "renderer_pct", "main_mib", "renderer_mib", "heap_mib", "ui_ms",
                  "rows", "retained")
COUNT_FIELDS = QUEUE_COUNTERS + PRIMARY + KERNEL + ("fast_packets", "published", "checks")


def records(path, alert):
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            try:
                entry = json.loads(line)
                if not isinstance(entry, dict):
                    raise ValueError()
                yield entry
            except ValueError:
                alert("unreadable record", f"{Path(path).name} line {i}")


def summarize(rows, keys):
    result = {}
    for key in keys:
        available = [row for row in rows if row[key] is not None]
        seconds = sum(r["dt"] for r in available)
        result[key] = sum(r[key]*r["dt"] for r in available)/seconds if seconds else None
        values = [r[key] for r in available]
        result[key+"_n"] = len(values)
        for pct in (50, 95, 99, 100):
            result[f"{key}_p{pct}"] = quantile(values, pct)
    return result


def selection(windows, begin, end):
    """Report a boundary rather than credit a change to an arbitrary side."""
    for window in windows:
        if window["start"] <= begin and end <= window["end"]:
            return window["window"]
        if max(begin, window["start"]) < min(end, window["end"]):
            return 0
    return 0


def observed(samples):
    times = [s["t"] for s in samples]

    def at(t):
        pos = bisect.bisect_left(times, t)
        near = [r for r in samples[max(0, pos-1):pos+1] if abs(t-r["t"]) <= 5.5]
        states = {visibility(r) for r in near}
        return next(iter(states)) if len(states) == 1 else "unknown"
    return at


def metrics(label, status, windows, events, phases, offset, tables):
    timestamp = None

    def add(table, **fields):
        tables[table].append({"run": label, **fields})

    def alert(kind, detail):
        add("CHECKS", t=timestamp, issue=kind, detail=detail)

    for name, path in (("guest", status), ("windows", windows), ("client", events), ("phase", phases)):
        if path:
            add("INPUTS", input=name, bytes=Path(path).stat().st_size,
                sha256=hashlib.sha256(Path(path).read_bytes()).hexdigest())
    observations = []
    for row in records(status, alert):
        if row.get("event") == "observation" and number(row.get("t")) is not None:
            observations.append(row)
        else:
            alert("invalid observation", "status")
    if len(observations) < 2:
        alert("insufficient readings", "guest")
    samples = []
    for row in records(events, alert):
        if number(row.get("t")) is None:
            alert("missing Electron time", str(row.get("event")))
            continue
        row["t"] -= offset
        timestamp = row["t"]
        event = row.get("event")
        if event == "sample":
            samples.append(row)
        elif event in ("crash", "pageerror", "clickError") or (event == "exit" and not row.get("stopping")):
            alert("Electron fault", event)
    if len(samples) < 2:
        alert("insufficient readings", "Electron")

    chunks = []
    active = None
    merged = False
    for w in records(windows, alert):
        timestamp = w.get("t")
        kind = w.get("event")
        if kind == "window":
            merged = True
            if active is not None:
                alert("missing checkpoint", str(active["ordinal"]))
            active = w
            continue
        if kind == "checkpoint":
            if active is None or active["ordinal"] != w["ordinal"]:
                alert("checkpoint mismatch", str(w["ordinal"]))
            elif w["phase"] == "decisions":
                chunks.append(dict(window=len(chunks)+1, phase="decisions", rate=None,
                                   start=active["t"], end=w["t"], scheduled=active["mode"],
                                   source="checkpoint", drain_s=None))
            elif "network_seen" not in active:
                alert("missing network exposure", str(w["ordinal"]))
            active = None
            continue
        if kind != "network":
            if not merged and kind not in ("begin","phase"):
                alert("unknown window", str(kind))
            continue
        try:
            begin, end = measured(w)
        except (ValueError, KeyError) as err:
            alert("invalid window", str(err))
            continue
        if chunks and begin < chunks[-1]["end"]:
            alert("overlap or clock reversal", w["phase"])
        if w["seconds"] - (end-begin) > .25:
            alert("short send exposure", w["phase"])
        if active is not None:
            active["network_seen"] = True
        ident = dict(window=len(chunks)+1, phase=active["phase"] if active else w["phase"], rate=w["rate"])
        chunks.append(dict(**ident, start=begin, end=end, source="workload", drain_s=w["t"]-end,
                           scheduled=active.get("mode") if active else None))
        for row in compare(w, alert):
            add("DELIVERY", **ident, start=begin, duration_s=end-begin, **row)
    if active is not None:
        alert("incomplete campaign window", str(active["ordinal"]))
    if phases:
        for w in records(phases, alert):
            if (not w.get("phase") or number(w.get("start")) is None or
                    number(w.get("end")) is None or w["end"] <= w["start"]):
                alert("invalid phase", "require phase, start and end")
                continue
            chunks.append(dict(window=len(chunks)+1, phase=w["phase"], start=w["start"], end=w["end"],
                               rate=w.get("rate"), source="timeline", drain_s=None))
    if not chunks:
        alert("no exposure windows", label)
    origin = min([s["t"] for s in observations] + [w["start"] for w in chunks], default=0)
    guest_rows, ui_rows = [], []
    at = observed(sorted(samples, key=lambda x:x["t"]))
    for reading in observations:
        timestamp = reading["t"]
        if reading.get("protection") != "both":
            alert("protection uncertain", str(reading.get("protection")))
    for a, b in zip(observations, observations[1:]):
        timestamp = b["t"]
        value = guest_interval(a, b, alert)
        if value is None:
            continue
        row, queue = value
        ident = dict(window=selection(chunks, a["t"], b["t"]), t=timestamp, sec=timestamp-origin)
        state = at((a["t"]+b["t"])/2)
        row.update(ident, observed=state)
        if any(row[k] is None for k in GUEST_METRICS):
            alert("incomplete guest metrics", ", ".join(k for k in GUEST_METRICS if row[k] is None))
        add("GUEST", **row)
        guest_rows.append(row)
        for q in queue:
            add("QUEUES", **ident, dt=row["dt"], **q)
    for a,b in zip(samples,samples[1:]):
        timestamp = b["t"]
        row = ui_interval(a,b,alert)
        if row is None:
            continue
        row.update(window=selection(chunks,a["t"],b["t"]), t=timestamp, sec=timestamp-origin)
        if row["observed"] != {"tray":"hidden"}.get(row["requested"], row["requested"]):
            alert("visibility mismatch", f'{row["requested"]} → {row["observed"]}')
        ui_rows.append(row)
        add("ELECTRON", **row)
    timestamp = None
    if observations:
        first = observations[0]
        add("RUNS", source=first.get("source"), daemon=first.get("sha"), policy=first.get("policy"),
            start=origin, host_minus_guest_s=offset, observations=len(observations), ui_samples=len(samples),
            elapsed_s=observations[-1]["t"]-first["t"], valid_guest_s=sum(r["dt"] for r in guest_rows),
            cross_boundary_s=sum(r["dt"] for r in guest_rows if not r["window"]),
            pending_final=observations[-1].get("pending"), permissions_final=observations[-1].get("permissions"),
            health_final=observations[-1].get("health"),
            invalid_pairs=len(observations)-1-len(guest_rows),
            max_steal_pct=quantile((r["steal_pct"] for r in guest_rows),100),
            unassigned_refusals=(sum(r["attribution_capacity_rejections"] for r in guest_rows
                                     if not r["window"]) if guest_rows and
                                 all(r["attribution_capacity_rejections"] is not None
                                     for r in guest_rows) else None),
            **{k:sum(r[k] for r in guest_rows) if guest_rows and all(
                r[k] is not None for r in guest_rows) else None for k in COUNT_FIELDS})
    for w in chunks:
        key, timestamp = w["window"], w["start"]
        gs, us = ([r for r in rows if r["window"] == key] for rows in (guest_rows,ui_rows))
        duration = w["end"] - w["start"]
        for title, readings in (("API",guest_rows),("Electron",ui_rows)):
            # Use overlapping spans for coverage, but only complete spans for attribution.
            covered = sum(max(0, min(w["end"], r["t"])-max(w["start"], r["t"]-r["dt"]))
                          for r in readings)
            w[title.lower()+"_gap_s"] = max(0, duration-covered)
            if duration-covered > 1:
                alert("uncovered "+title+" time", f"{key} {duration-covered:.2f}s")
        if not gs or not us:
            alert("no complete samples", f"window {key} " + ("API" if not gs else "Electron"))
        totals = {k:sum(r[k] for r in gs) if gs and all(r[k] is not None for r in gs) else None
                  for k in COUNT_FIELDS}
        ui_events = {k:sum(r[k] for r in us) if us and all(r[k] is not None for r in us) else None
                     for k in ("focus_events", "created_windows")}
        add("PHASES", **w, **ui_events, duration_s=duration, recorded_guest_s=sum(r["dt"] for r in gs),
            recorded_ui_s=sum(r["dt"] for r in us), observed="/".join(sorted({r["observed"] for r in us})),
            **summarize(gs,GUEST_METRICS), **summarize(us,CLIENT_METRICS), **totals)
    timestamp = None
    if len(guest_rows) != len(observations)-1:
        alert("incomplete API series", "totals cover valid pairs only")
    for state in ("visible","minimized","hidden","unknown"):
        gs, us = ([r for r in rows if r["observed"] == state and r.get("same_state",True)]
                  for rows in (guest_rows,ui_rows))
        if gs or us:
            add("VISIBILITY", observed=state, guest_s=sum(r["dt"] for r in gs),
                ui_s=sum(r["dt"] for r in us), **summarize(gs,GUEST_METRICS), **summarize(us,CLIENT_METRICS))
    matched = cooldown(guest_rows,ui_rows,{w["window"]:w["phase"] for w in chunks})
    if len(guest_rows) != len(observations)-1:
        matched = []
    if not matched:
        alert("idle comparison unavailable","need three samples in the same observed display state per idle block")
    for row in matched:
        add("COOLDOWN", **row)


def short(x):
    return round(x, 6) if isinstance(x,float) else x


def save(out, tables):
    from dashboard import render
    out.mkdir(parents=True,exist_ok=True)
    for name in ("RUNS","INPUTS","CHECKS","DELIVERY","PHASES","GUEST","ELECTRON","QUEUES","VISIBILITY","COOLDOWN"):
        rows=tables[name]
        keys=list(dict.fromkeys(k for row in rows for k in row)) or ["run"]
        with (out / (name+".csv")).open("w",encoding="utf-8",newline="") as stream:
            writer=csv.DictWriter(stream,fieldnames=keys)
            writer.writeheader()
            for row in rows:
                writer.writerow({k:short(v) for k,v in row.items()})
    render(out/"index.html",tables)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",required=True,type=Path)
    parser.add_argument("--run",required=True,nargs=4,action="append",metavar=("LABEL","STATUS","WINDOWS","EVENTS"))
    parser.add_argument("--phase",nargs=2,action="append",default=[],metavar=("LABEL","TIMELINE"))
    parser.add_argument("--sync",nargs=2,action="append",default=[],metavar=("LABEL","SYNC_LOG"))
    parser.add_argument("--offset",nargs=2,action="append",default=[],metavar=("LABEL","HOST_MINUS_GUEST"))
    args=parser.parse_args()
    ids=[r[0] for r in args.run]
    if len(set(ids))!=len(ids) or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*",s) for s in ids):
        parser.error("Use unique alphanumeric run names with optional period, underscore or hyphen")
    if {r[0] for r in args.offset+args.phase+args.sync}-set(ids):
        parser.error("Unknown run in offset or phase argument")
    tables=defaultdict(list)
    for label,status,windows,events in args.run:
        offset=float(dict(args.offset).get(label,.55))
        if label in dict(args.sync):
            if label in dict(args.offset):
                parser.error("Choose either --offset or --sync for a run")
            path = Path(dict(args.sync)[label])
            probes = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            if not probes:
                parser.error("Empty clock synchronization log")
            offset = median(r["offset"] for r in probes)
            tables["INPUTS"].append(dict(run=label, input="sync", bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest(), sync_probes=len(probes),
                offset_min_s=min(r["offset"] for r in probes),
                offset_max_s=max(r["offset"] for r in probes),
                max_probe_uncertainty_s=max(r["uncertainty"] for r in probes)))
        if not math.isfinite(offset):
            parser.error("Invalid clock offset")
        metrics(label,status,windows,events,dict(args.phase).get(label),offset,tables)
    save(args.out,tables)
    print("Runs",len(ids),"windows",len(tables["PHASES"]),"check entries",len(tables["CHECKS"]))


if __name__=="__main__":
    main()
