"""Reconcile session lifecycle and receiver evidence without controlling the appliance."""
from collections import Counter

# Independent contract. Every full window measures 300 seconds, excluding drains.
PLAN = (("initial-idle", 6), ("gaming", 9), ("social", 6), ("party", 3), ("mixed", 6),
        ("turnover", 6), ("decisions", 6), ("cleanup", 3), ("recovered-idle", 3))
RESIDENT = {"gaming": 1, "party": 2, "mixed": 2, "turnover": 2}
MODES = ("visible", "minimized", "tray")
RATES = (64, 144, 240)
ROLES = {"gaming": {"game", "auth"}, "social": {"web", "short", "mux", "voice"},
         "turnover": {"turn", "short"}}
ROLES["party"] = ROLES["gaming"] | ROLES["social"]
ROLES["mixed"] = ROLES["party"] | {"pull"}


def only(log, event):
    return [r for r in log if r["event"] == event]


def parts(log, event):
    indices = [i for i, row in enumerate(log) if row["event"] == event]
    return [log[i:j] for i, j in zip(indices, indices[1:] + [len(log)])]


def check_exchanges(audit, rows, expected):
    """Check every stage against the independently scheduled action and exact count."""
    check = audit.check
    check(len(rows) == len(expected), "receiver stage count")
    yes = no = returned = 0
    for row, (stage, allowed, n) in zip(rows, expected):
        port = row["base"]
        detail = f"{port} {stage}"
        check(row["stage"] == stage and row["allow"] is allowed, "decision scope", detail)
        check(row["sent"] == row["distinct_sources"] == n, "socket count", detail)
        if allowed:
            yes += n
        else:
            no += n
        returned += row["received"]
        check(row["received"] == (n if allowed else 0), "unintended receipt" if not allowed
              else "missing allowed receipt", detail)
        check(row["received_total"] == returned == yes and row["unexpected_total"] == 0,
              "cumulative receipt mismatch", detail)
        if stage in ("initial", "sibling", "relaunch", "excluded-destination", "resident-exclusion"):
            # Boundaries are the test's successful receipt checks, not exact packet times.
            audit.controls.append((row["t"], port, stage))
    return yes, no


def submission(audit, rows, port, action, scope):
    review, confirm = rows
    audit.check(review["event"] == "review" and review["base"] == port and
                review["n"] == 8 and review["eligibility"] == ["process"] and
                review["scope"] == scope and review["action"] == action and
                review["via"] == "ipc", "review scope", port)
    response = "allowed" if action == "allow" else "blocked"
    audit.check(confirm["event"] == "confirm" and confirm["matching"] == 8 and
                confirm["settled"] == [response] * 8, "eight-member settlement", port)
    return confirm["elapsed_ms"]


def cycle(audit, rows, index):
    """Return one verified cycle only after reconciling its complete ordered evidence."""
    first = len(audit.errors)
    port = 48000 + index * 2
    action = ("allow", "block")[index % 2]
    scope = ("current-current", "any-any")[(index // 2) % 2]
    crash = (index + 1) % 5 == 0
    can = action == "allow"
    extra = [("alternate", can, 1)] if scope == "any-any" else [("excluded-destination", True, 1)]
    checks = [("initial", can, 8), ("turnover", can, 12)] + (extra * 2 if crash else [])
    checks.extend([("sibling", True, 1), ("relaunch", True, 1)])
    expected = ["scenario", "review", "confirm"] + ["delivery"] * (len(checks)-1)
    expected += ["exercise", "retired", "delivery", "verified", "cycle"]
    if [r["event"] for r in rows] != expected:
        audit.check(False, "incomplete or misordered lifecycle", port)
        return
    check = audit.check
    start, exercise, retired, verified, event = rows[0], rows[-5], rows[-4], rows[-2], rows[-1]
    check(all(r.get("base", port) == port for r in rows), "cycle membership", port)
    check(start["source"] == audit.source and start["binary"] == audit.daemon and
          start["policy"] == verified["policy"] == audit.policy, "cycle identity or policy", port)
    check(start["via"] == "ipc" and start["action"] == action == event["action"] and
          start["mode"] == scope == event["mode"] and
          start["plan"] == ("crash" if crash else "cycle"), "cycle plan", port)
    latency = submission(audit, rows[1:3], port, action, scope)
    yes, no = check_exchanges(audit, only(rows, "delivery"), checks)
    check(exercise["permissions"] == 1, "active permission count", port)
    check(retired["launcher_alive"] is True and 0 <= retired["latency_ms"] <= 8500,
          "retirement with launcher alive", port)
    check(verified["peer"] == verified["permitted"] == yes and verified["blocked"] == no,
          "final receiver check", port)
    check(verified["remaining"] == 0 and verified["created"] == 1 and
          event["completed"] == index + 1, "orphan or missing session", port)
    audit.cycles.append(dict(cycle=index+1, start=start["t"], end=event["t"], action=action,
                             scope=scope, exit=start["plan"], verified=len(audit.errors) == first,
                             permitted=yes, blocked=no, peer=verified["peer"],
                             queue_sequence_delta=exercise["sequence_delta"],
                             confirm_ms=latency, retirement_ms=retired["latency_ms"]))


def residents(audit, phase, rows, ordinal):
    """Require independent Allow and Block traffic through each multidomain phase."""
    count = RESIDENT.get(phase, 0)
    if phase == "decisions":
        rows = [r for r in rows if r["event"] == "resident-exit"]
    expected = [47000 + ordinal * 8 + 2*i for i in range(count)]
    reviews = [i for i, r in enumerate(rows) if r["event"] == "review"]
    audit.check([rows[i]["base"] for i in reviews] == expected, "resident identities", phase)
    audit.check(len(only(rows, "confirm")) == count, "resident confirmation count", phase)
    audit.check(all(r["base"] in expected for r in only(rows,"delivery")), "untracked residents", phase)
    for i, start in enumerate(reviews[:count]):
        port = expected[i]
        action = ("allow", "block")[i]
        latency = submission(audit, rows[start:start+2], port, action, "current-current")
        checks = [r for r in only(rows, "delivery") if r["base"] == port]
        activity = [r["t"] for r in checks if r["stage"] == "resident"]
        audit.check(len(activity) >= 2, "missing resident checks", port)
        stages = [("initial", i == 0, 8)] + [("resident", i == 0, 16)] * len(activity)
        stages.append(("resident-exclusion", True, 1))
        yes, no = check_exchanges(audit, checks, stages)
        if len(activity) >= 2:
            gap = max(b-a for a,b in zip(activity, activity[1:]))
            audit.check(gap < 75, "resident exercise gap", port)
            audit.check(activity[0] <= only(rows,"window")[0]["t"] and
                        activity[-1] >= only(rows,"checkpoint")[-1]["t"], "short residence", port)
            audit.residents.append(dict(phase=phase, action=action, span_s=activity[-1]-activity[0],
                                        checks=len(activity), gap_max_s=gap, permitted=yes, blocked=no,
                                        confirm_ms=latency))
    exits = only(rows, "resident-exit")
    audit.check(len(exits) == 1 and exits[0]["created"] == exits[0]["retired"] == count,
                "resident cleanup", phase)


def offered(audit, network, rate, ordinal):
    """Only credit scheduled exposure when the expected traffic was offered."""
    rates = {"game":rate, "auth":1, "short":4, "mux":6, "web":20,
             "voice":50, "turn":60, "pull":24}
    for role, record in network["clients"].items():
        c = record["counts"]
        audit.check(c["Sent"] == rates[role] * network["seconds"], "offered load", ordinal)
        if c["Unique"] != c["Sent"] or c["Errors"]:
            audit.warn("incomplete workload responses",f"{ordinal} {role}")
        if role in ("game", "voice", "web", "turn"):
            peer = network["peer"]["receiver"][role]["counts"]
            audit.check(c["Unique"] <= peer["Unique"] <= c["Sent"],"unreconciled UDP totals",ordinal)
        else:
            protocol = "HTTP/2.0" if role == "mux" else "HTTP/1.1"
            receipts = network["peer"]["http"].get(f"/{role} {protocol}", 0)
            if receipts != c["Sent"]:
                audit.warn("HTTP request mismatch",f"{ordinal} {role}")


def block(audit, rows, ordinal, phase, part):
    start = rows[0]
    stop = only(rows, "checkpoint")
    if len(stop) != 1:
        audit.check(False, "missing or duplicate checkpoint", ordinal)
        return
    stop = stop[0]
    mode = "visible" if audit.pilot else MODES[ordinal % 3]
    rate = RATES[part % 3]
    audit.check(start["phase"] == phase == stop["phase"] and start["ordinal"] == ordinal == stop["ordinal"]
                and start["rate"] == rate and start["mode"] == mode, "schedule mismatch", ordinal)
    audit.check(stop["sessions"] == RESIDENT.get(phase, 0), "stale or absent permissions", ordinal)
    seconds = (10 if phase == "decisions" else 5) if audit.pilot else 300
    measured = stop["seconds"]
    audit.check(measured >= seconds - .01 and abs(stop["t"]-start["t"]-measured) < .5,
                "exposure duration", ordinal)
    network = only(rows, "network")
    if phase == "decisions":
        count = 2 if audit.pilot else 20
        audit.check(not network, "unexpected network record", ordinal)
        executions = parts(rows[:rows.index(stop)], "scenario")
        audit.check(len(executions) == count, "lifecycle count", ordinal)
        for i, execution in enumerate(executions):
            cycle(audit, execution, part*count+i)
        seconds = min(measured, seconds)
    else:
        expected = ROLES.get(phase, set())
        if len(network) != 1:
            audit.check(False, "network exposure missing", ordinal)
            seconds = 0
        else:
            n = network[0]
            audit.check(n["phase"] == (phase if expected else "idle") and
                        n["rate"] == (rate if expected else 0) and n["seconds"] == seconds and
                        set(n["clients"]) == expected and not n.get("pending"), "traffic plan", ordinal)
            audit.check(n.get("policy",audit.policy) == audit.policy, "network policy", ordinal)
            offered(audit, n, rate, ordinal)
            seconds = min(seconds, n["seconds"], measured)
    audit.check(stop["cycles"] == len(audit.cycles), "lifecycle sequence", ordinal)
    audit.blocks.append(dict(ordinal=ordinal, phase=phase, mode=mode, start=start["t"], end=stop["t"],
                             nominal_s=seconds, wall_s=measured, sessions=stop["sessions"],
                             cycle_total=stop["cycles"]))


def campaign(audit, log):
    begin = log[0]
    audit.check(begin["event"] == "begin" and begin["short"] is audit.pilot, "wrong campaign mode")
    build = begin["guest"]
    audit.check(build["source"] == audit.source and build["executable_sha256"] == audit.daemon and
                build["modified"] is False, "source or executable mismatch")
    audit.policy = begin["saved"]
    audit.generation = begin["generation"]
    phases = parts(log,"phase")
    audit.check(len(phases) == len(PLAN), "phase count")
    audit.check(len(only(log, "begin")) == len(only(log, "finished")) == 1, "run boundaries")
    audit.check(len(only(log, "timeline")) == len(PLAN), "timeline coverage")
    ordinal = 0
    for rows, (phase, n) in zip(phases, PLAN):
        audit.check(rows[0]["phase"] == phase, "phase order", phase)
        expected = 1 if audit.pilot else n
        sections = parts(rows, "window")
        audit.check(len(sections) == expected, "block count", phase)
        for i, section in enumerate(sections):
            block(audit, section, ordinal+i, phase, i)
        residents(audit, phase, rows, ordinal)
        ordinal += expected
    expected_cycles = 2 if audit.pilot else 120
    audit.check(len(audit.blocks) == (9 if audit.pilot else 48), "complete block count")
    audit.check(len(only(log,"cycle")) == len(only(log,"verified")) == expected_cycles,
                "cycle terminal records")
    audit.check(len(only(log,"review")) == len(only(log,"confirm")) == expected_cycles+7,
                "session counts")
    for a,b in zip(audit.blocks,audit.blocks[1:]):
        audit.check(a["end"] <= b["start"], "overlapping exposure", b["ordinal"])
    audit.check(sum(b["nominal_s"] for b in audit.blocks) >= (50 if audit.pilot else 14400)-.01,
                "insufficient measured exposure")
    audit.check(sum(c["verified"] for c in audit.cycles) == expected_cycles,
                "complete verified lifecycle count")
    audit.check(Counter(r["action"] for r in audit.residents) == {"allow":4, "block":3},
                "concurrent permissions")
    finish = log[-1]
    audit.check(finish["event"] == "finished" and finish["windows"] == len(audit.blocks) and
                finish["completed"] == expected_cycles and finish["policy"] == audit.policy,
                "missing or inconsistent finish")
