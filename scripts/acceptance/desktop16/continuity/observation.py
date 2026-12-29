"""Cross-check campaign continuity against periodic service and renderer samples."""
import bisect
import re
from collections import Counter
from statistics import median

from lifecycle import MODES, only

MIB = 1024**2
LIMITS = {"rss_mib":16, "live_mib":8, "fd":8, "goroutines":10}
HIDDEN = {"visible":"visible", "minimized":"minimized", "tray":"hidden"}


def mode(sample):
    mains = [w for w in sample["windows"] if w["main"]]
    if len(mains) != 1:
        return "unknown"
    if mains[0]["min"]:
        return "minimized"
    return "visible" if mains[0]["visible"] else "hidden"


class Clock:
    def __init__(self, probes):
        if not probes or any(p["uncertainty"] < 0 for p in probes):
            raise ValueError("invalid clock probes")
        self.probes = probes
        self.host = [p["host"] for p in probes]
        if sorted(set(self.host)) != self.host:
            raise ValueError("out of order clock probes")

    def __call__(self, host):
        pos = bisect.bisect_left(self.host,host)
        left = self.probes[max(0,pos-1)]
        right = self.probes[min(pos,len(self.host)-1)]
        fraction = (host-left["host"])/(right["host"]-left["host"]) if left != right else 0
        drift = right["offset"] - left["offset"]
        guest = host - left["offset"] - fraction*drift
        # A descriptive tolerance, never a hard bound on unsampled clock movement.
        tolerance = max(left["uncertainty"],right["uncertainty"])+abs(drift)
        return guest,tolerance


def cards(audit, ui, clock):
    # A card is an observed request, not proof of a new window or an activation.
    for event in only(ui,"card"):
        timestamp, slack = clock(event["t"])
        text = event.get("text","")
        match = re.search(r"\bPort (\d+)\b",text)
        port = int(match.group(1)) if match else None
        nearby = []
        for t, base, stage in audit.controls:
            valid = port == base
            if stage == "resident-exclusion":
                valid = port == base + 1
            if stage == "excluded-destination":
                valid = port in (base,base+1)
            if valid:
                nearby.append((abs(timestamp-t),timestamp-t,stage))
        delta, lag, stage = min(nearby,default=(None,None,"unknown"))
        suspicious = delta is None or delta > 3 + slack
        if suspicious:
            audit.warn("unmatched or late card",f"guest t={timestamp:.3f}")
        audit.cards.append(dict(t=timestamp, control=stage, lag_s=lag, tolerance_s=slack,
                                late_or_unmatched=suspicious, grouped="8 once" in event.get("label","")))
    audit.info["card_ids"] = len({c.get("id") for c in only(ui,"card")})
    activation = [e for s in only(ui,"sample") for e in s.get("activation",[])]
    audit.info["focus_events"] = sum(e["kind"] == "browser-window-focus" for e in activation)
    audit.info["window_creations"] = sum(e["kind"] == "browser-window-created" for e in activation)


def service_identity(audit, rows):
    first = rows[0]
    for r in rows:
        audit.check(r["source"] == audit.source and r["sha"] == audit.daemon and
                    r["gen"] == audit.generation and r["policy"] == audit.policy and
                    r["protection"] == "both" and
                    (r["pid"],r["start"]) == (first["pid"],first["start"]),
                    "service or policy drift",r["t"])
        audit.check(set(r["queues"]) == {"101","102"} and all(
            q["generation"] and q["generation"] == first["queues"][key]["generation"]
            for key,q in r["queues"].items()),"queue binding changed",r["t"])
    for a,b in zip(rows,rows[1:]):
        if abs(b["elapsed"]-a["elapsed"]-b["t"]+a["t"]) > .25:
            audit.warn("guest wall-clock discontinuity",b["t"])
        for key in ("101","102"):
            left,right = a["queues"][key],b["queues"][key]
            if left["generation"] != right["generation"]:
                continue
            for event in ("receive_failures","verdict_failures","deadline_rejections"):
                delta = int(right["counters"][event]) - int(left["counters"][event])
                audit.check(delta == 0, "queue failure or counter reset",f"{key} {event} {delta}")
            for event in ("queue_drops","user_drops"):
                old,new = (q["gauges"]["kernel"][event] for q in (left,right))
                if int(old) != int(new):
                    audit.warn("kernel queue counter changed", f"{key} {event} {int(new)-int(old)}")
    final = rows[-1]
    audit.check(final["pending"] == final["permissions"] == 0, "unresolved final inventory")
    if final.get("health") != "ready" or any(q.get("saturated") for q in final["queues"].values()):
        audit.warn("queue not recovered",final["t"])


def resources(audit, idle):
    for state in MODES:
        early = idle.get(("initial-idle",state),[])
        late = idle.get(("recovered-idle",state),[])
        n = min(len(early),len(late),24)
        if n < 12:
            if not audit.pilot:
                audit.warn("insufficient comparable idle samples",state)
            continue
        limits = {**LIMITS,"pending":0,"permissions":0}
        for metric, threshold in limits.items():
            def level(series):
                return median((r["rss"]/MIB if metric=="rss_mib" else
                               r["live"]/MIB if metric=="live_mib" else r[metric]) for r in series[-n:])
            a,b = level(early),level(late)
            change = b-a
            audit.cooldown.append(dict(state=state, metric=metric, n=n, initial=a, recovery=b,
                                       delta=change, threshold=threshold, review=change>threshold))
            if change>threshold:
                audit.warn("cooldown threshold exceeded",f"{state} {metric} +{change:.2f}")


def observe(audit, guest, ui, probes):
    clock = Clock(probes)
    audit.info.update(probes=len(probes),offset_min_s=min(p["offset"] for p in probes),
                      offset_max_s=max(p["offset"] for p in probes),
                      probe_uncertainty_max_s=max(p["uncertainty"] for p in probes))
    if len(probes)<11:
        audit.warn("incomplete clock probes",len(probes))
    if audit.info["probe_uncertainty_max_s"]>.5:
        audit.warn("low clock precision",audit.info["probe_uncertainty_max_s"])
    for kind in ("launched","ready","exit"):
        audit.check(len(only(ui,kind)) == 1, "Electron lifecycle count",kind)
    audit.check(ui[-1]["event"] == "exit" and ui[-1].get("stopping"), "unclean Electron exit")
    forbidden = {"click","end-click","session-click","crash","pageerror","clickError"}
    for e in ui:
        if e["event"] in forbidden:
            audit.check(False,"unexpected Electron action or fault",e["event"])
    service_identity(audit,guest)
    cards(audit,ui,clock)
    samples = [dict(s,t=clock(s["t"])[0],observed=mode(s)) for s in only(ui,"sample")]
    if not samples or not audit.blocks:
        audit.check(False,"missing UI or block records")
        return
    for name,rows in (("API",guest),("UI",samples)):
        times = [r["t"] for r in rows]
        audit.info[name+"_samples"] = len(times)
        gap = max((b-a for a,b in zip(times,times[1:])),default=0)
        audit.check(all(b>a for a,b in zip(times,times[1:])), "clock discontinuity",name)
        audit.info[name+"_max_gap_s"] = gap
        if gap>7.5:
            audit.warn("sampling gap",f"{name} {gap:.2f}s")
        audit.check(gap < 35 and times[0] <= audit.blocks[0]["start"]+6 and
                    times[-1] >= audit.blocks[-1]["end"]-6,"insufficient coverage",name)
    if any(s["inventory"] or s["pending"] != "0" for s in samples[-1:]):
        audit.warn("final renderer inventory unsettled",samples[-1]["t"])
    idle = {}
    for block in audit.blocks:
        start, end = block["start"],block["end"]
        held = block["sessions"]
        ordinal = block["ordinal"]
        # Exclude setup and display changes from comparisons.
        guests = [r for r in guest if start+10 <= r["t"] < end-2]
        views = [r for r in samples if start+10 <= r["t"] < end-2]
        if audit.pilot:
            guests = [r for r in guest if start <= r["t"] < end]
            views = [r for r in samples if start <= r["t"] < end]
        expected = HIDDEN[block["mode"]]
        seen = Counter(r["observed"] for r in views)
        match = seen[expected] / len(views) if views else 0
        block.update(api_samples=len(guests),ui_samples=len(views),observed_mode_fraction=match,
                     peak_retained=max((r["retained"] for r in views),default=None),
                     peak_rows=max((r["activity"] for r in views),default=None))
        if not audit.pilot:
            audit.check(len(guests)>=45 and len(views)>=40,"short sampler coverage",ordinal)
            if match < .95:
                audit.warn("window mode mismatch",ordinal)
        if block["phase"] == "decisions":
            audit.check(all(r["permissions"]<=1 for r in guests),"extra decision permission",ordinal)
            continue
        audit.check(all(r["permissions"]==held and r["pending"]==0 for r in guests),
                    "stale or absent steady permission",ordinal)
        if any(s["inventory"]!=held or s["pending"]!="0" for s in views if s["observed"]=="visible"):
            audit.warn("visible inventory drift",ordinal)
        if block["phase"] in ("initial-idle","recovered-idle") and match>=.95:
            idle[block["phase"], block["mode"]] = guests
        if block["phase"]=="recovered-idle" and len(views)>=3 and all(
                s["retained"] for s in views[-3:]):
            audit.warn("retained rows in last three readings",ordinal)
    audit.info["final_retained"] = samples[-1]["retained"]
    audit.info["peak_retained"] = max(s["retained"] for s in samples)
    audit.info["retained_samples"] = sum(bool(s["retained"]) for s in samples)
    audit.info["late_recovery_creations"] = sum(
        e["kind"] == "browser-window-created" for s in samples
        if s["t"] >= audit.blocks[-1]["start"] + 10 for e in s.get("activation", []))
    if audit.info["late_recovery_creations"]:
        audit.warn("window creation in final cooldown",audit.info["late_recovery_creations"])
    resources(audit,idle)
