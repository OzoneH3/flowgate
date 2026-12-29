"""Pure analysis of guest counter readings and isolated Electron telemetry."""
import math
from statistics import median

MIB = 1024**2
REASONS = (
    "waiting_limit", "follower_headroom", "first_proof_packet", "first_proof_byte",
    "global_packet", "global_byte", "census_limit", "opening_share",
)
QUEUE_COUNTERS = (
    "attribution_capacity_rejections", "census_capacity_rejections", "deadline_rejections",
    "fairness_displacement_rejections", "netlink_overflow_notifications",
    "receive_failures", "retained_deadline_rejections", "retention_capacity_rejections",
    "verdict_failures", "verdict_target_gone", "verdict_write_retries",
)
PRIMARY = ("endpoint_refusals", "global_refusals", "handoff_refusals")
KERNEL = ("queue_drops", "user_drops", "sequence")


def number(value):
    if isinstance(value, str) and value.isdecimal():
        return int(value)
    if type(value) in (float, int) and math.isfinite(value):
        return value
    return None


def scale(value, factor):
    return value * factor if value is not None else None


def quantile(values, p):
    """Same nearest-rank convention as the traffic generator."""
    values = sorted(x for x in values if x is not None)
    if values:
        return values[math.ceil(p * len(values) / 100) - 1]


def delta(a, b, key, alert, *, optional_zero=False):
    first, last = (number(r.get(key, 0 if optional_zero else None)) for r in (a, b))
    if first is None or last is None:
        alert("missing counter", key)
    elif last < first:
        alert("counter decreased", key)
    else:
        return last - first


def queue_rows(a, b, alert):
    """Only invoked after the paired daemon and queue identity checks."""
    for q in ("101", "102"):
        left, right = (row["queues"][q] for row in (a, b))
        ga, gb = (r.get("gauges", {}) for r in (left, right))
        ca, cb = (r.get("counters", {}) for r in (left, right))
        ka, kb = (g.get("kernel", {}) for g in (ga, gb))
        row = dict(queue=q, generation=right["generation"], saturated=right.get("saturated"),
                   occupancy=number(kb.get("packets")), in_flight=number(gb.get("attribution_packets")),
                   retained=number(gb.get("retained_packets")))
        for key in QUEUE_COUNTERS:
            row[key] = delta(ca, cb, key, alert)
        for key in KERNEL:
            row[key] = delta(ka, kb, key, alert)
        if q == "101":
            for key in PRIMARY:
                row[key] = delta(ga, gb, key, alert)
            # P15+ control API defines omitted admission reasons as zero on Q101.
            ra, rb = (r.get("shared_admission_limits") or {} for r in (left, right))
            for reason in REASONS:
                key = reason + "_refusals"
                row[key] = delta(ra, rb, key, alert, optional_zero=True)
        for key in ("receive_failures", "verdict_failures", "deadline_rejections",
                    "queue_drops", "user_drops", "attribution_capacity_rejections"):
            if row[key]:
                alert("fresh queue event", f"{q} {key} +{row[key]}")
        yield row


def guest_interval(a, b, alert):
    """Return no delta across a clock discontinuity, restart or policy boundary."""
    if any(not a.get(k) or a.get(k) != b.get(k)
           for k in ("gen", "pid", "start", "source", "sha", "policy")):
        alert("guest discontinuity", "daemon, policy or build")
        return
    if any(row.get("protection") != "both" for row in (a, b)):
        alert("protection uncertain", "Both required")
        return
    qa, qb = a.get("queues", {}), b.get("queues", {})
    if set(qa) != {"101", "102"} or set(qa) != set(qb) or any(
        not qa[q].get("generation") or qa[q].get("generation") != qb[q].get("generation") for q in qa
    ):
        alert("guest discontinuity", "queue generation or layout")
        return
    dt = delta(a, b, "elapsed", alert)
    wall = b["t"] - a["t"]
    if not dt or wall <= 0 or abs(wall - dt) > .25:
        alert("clock discontinuity", "guest")
        return
    if dt > 6:
        alert("late API reading", f"{dt:.3f}s between readings")
    if dt > 7.5:
        alert("missing API window", "kept full counter span, no interpolation")
    row = dict(dt=dt, daemon_gen=b["gen"], health=b.get("health"), cost_ms=number(b.get("cost_ms")),
               rss_mib=scale(number(b.get("rss")), 1/MIB), live_mib=scale(number(b.get("live")), 1/MIB))
    for k in ("permissions", "pending", "fd", "goroutines"):
        row[k] = number(b.get(k))
    for k, label, factor in (("cpu", "daemon_pct", 100), ("service_cpu", "service_pct", 100),
                             ("allocated", "alloc_mb_s", 1e-6), ("gc", "gc_s", 1)):
        row[label] = scale(delta(a, b, k, alert), factor/dt)
    ha, hb = a.get("holders", {}), b.get("holders", {})
    row["mechanism"] = hb.get("mechanism")
    for k in ("iterator_tables", "fallback_tables", "proc_tables", "bulk_checks", "bulk_failures"):
        row[k + "_s"] = scale(delta(ha, hb, k, alert, optional_zero=k.startswith("bulk_") and bool(ha and hb)), 1/dt)
    aa, ab = a.get("accelerated", {}), b.get("accelerated", {})
    row["acceleration_disabled"] = ab.get("disabled")
    row["active_grants"] = number(ab.get("active"))
    for k in ("fast_packets", "published", "checks"):
        row[k] = delta(aa, ab, k, alert)
    ticks = [list(map(number, x.get("vcpu", []))) for x in (a, b)]
    row["steal_pct"] = None
    if all(len(x) == 8 and None not in x for x in ticks):
        total = sum(ticks[1]) - sum(ticks[0])
        steal = ticks[1][7] - ticks[0][7]
        if 0 <= steal <= total and total > 0:
            row["steal_pct"] = 100 * steal / total
    if row["steal_pct"] is None:
        alert("invalid CPU telemetry", "guest /proc/stat")
    elif row["steal_pct"] >= 10:
        alert("guest CPU contention", f"{row['steal_pct']:.2f}% steal")
    queues = list(queue_rows(a, b, alert))
    for key in (*QUEUE_COUNTERS, *KERNEL, "occupancy"):
        vals = [q[key] for q in queues]
        row[key] = sum(vals) if None not in vals else None
    for key in PRIMARY:
        row[key] = queues[0][key]
    row["rejections_s"] = scale(row["attribution_capacity_rejections"], 1/dt)
    return row, queues


def visibility(event):
    main = [w for w in event.get("windows", []) if w.get("main")]
    if len(main) != 1:
        return "unknown"
    w = main[0]
    if w.get("min"):
        return "minimized"
    if w.get("visible") is True:
        return "visible"
    return "hidden" if w.get("visible") is False else "unknown"


def ui_interval(a, b, alert):
    dt = b["t"] - a["t"]
    if dt <= 0:
        alert("clock discontinuity", "Electron")
        return
    if dt > 7.5:
        alert("missing Electron window", f"{dt:.3f}s between samples")
    state = visibility(b)
    if state == "unknown":
        alert("unknown visibility", "main window")
    row = dict(dt=dt, requested=b.get("state"), observed=state, same_state=state == visibility(a),
               ui_ms=number(b.get("roundtrip")), rows=number(b.get("rows")),
               retained=number(b.get("retained")), heap_mib=scale(number(b.get("heap")), 1/MIB))
    row.update(inventory=number(b.get("inventory")), activity=number(b.get("activity")))
    activation = b.get("activation")
    for event, field in (("browser-window-focus", "focus_events"),
                         ("browser-window-created", "created_windows")):
        row[field] = sum(e.get("kind") == event for e in activation) if activation is not None else None
    for name, kind in (("main", "Browser"), ("renderer", "Tab")):
        previous, current = ({p["pid"]: p for p in x.get("processes", []) if p["type"] == kind}
                             for x in (a, b))
        row[name+"_pct"] = None
        rss = [number(p.get("rss")) for p in current.values()]
        row[name+"_mib"] = sum(rss)/1024 if rss and None not in rss else None
        if not current or current.keys() != previous.keys():
            alert("Electron process change", name)
            continue
        cpu = [delta(previous[pid], current[pid], "cpu", alert) for pid in current]
        if None not in cpu:
            row[name+"_pct"] = 100 * sum(cpu) / dt
    return row


def cooldown(guests, ui, phase_names):
    """Compare equal-size tails of two idle blocks only when observed state matches."""
    idle = [i for i, phase in phase_names.items() if phase in ("idle", "recovery", "post-idle", "cooldown", "initial-idle", "recovered-idle")]
    if len(idle) < 2:
        return []
    first = {i for i, phase in phase_names.items() if phase == "initial-idle"}
    last = {i for i, phase in phase_names.items() if phase == "recovered-idle"}
    output = []
    for state in ("visible", "minimized", "hidden"):
        # Never backfill from another display mode.
        before, after = first or {idle[0]}, last or {idle[-1]}
        for table, names in ((guests, ("daemon_pct", "service_pct", "rss_mib", "live_mib", "fd",
                                      "goroutines", "pending", "permissions", "alloc_mb_s", "gc_s")),
                             (ui, ("main_pct", "renderer_pct", "main_mib", "renderer_mib", "retained"))):
            left, right = ([r for r in table if r["window"] in w and r["observed"] == state and
                            r.get("same_state", True) and r["dt"] <= 7.5] for w in (before, after))
            n = min(len(left), len(right), 24)
            if n < 3:
                continue
            for key in names:
                x, y = ([r[key] for r in rows[-n:]] for rows in (left, right))
                if None in x + y:
                    continue
                a, b = median(x), median(y)
                output.append(dict(observed=state, first_window=left[-1]["window"], last_window=right[-1]["window"],
                                   samples_each=n, metric=key, before=a, after=b, change=b-a))
    return output
