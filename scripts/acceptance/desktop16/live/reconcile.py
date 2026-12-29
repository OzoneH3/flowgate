"""Reconcile GUI actions with guest results. Read-only, no connection to a daemon."""
import argparse
import csv
import json
from pathlib import Path


OFFSETS = [50, 250, 1000, 5000, 15000, 30000]
CASES = (
    (45204, "allow", "current-current", "full"),
    (45208, "block", "any-any", "full"),
    (45212, "allow", "any-any", "full"),
    (45216, "block", "current-current", "full"),
    (45220, "block", "current-any", "crash"),
    (45224, "allow", "any-current", "revoke"),
    (45228, "allow", "current-current", "end"),
    (45232, "block", "current-current", "retry"),
    (45236, "allow", "current-current", "retry"),
)


def need(ok, what):
    if not ok:
        raise ValueError(what)


def load(path):
    return [json.loads(v) for v in path.read_text().splitlines() if v]


def events(rows, name, **fields):
    return [v for v in rows if v["event"] == name and
            all(v.get(k) == val for k, val in fields.items())]


def one(rows, name, **fields):
    subset = events(rows, name, **fields)
    need(len(subset) == 1, (name, fields, len(subset)))
    return subset[0]


def save(out, name, data):
    with (out / (name + ".csv")).open("w", newline="") as fp:
        writer = csv.DictWriter(fp, list(data[0]))
        writer.writeheader()
        writer.writerows(data)


def check_ui(ui):
    need(one(ui, "exit")["stopping"], "unplanned UI exit")
    for kind in ("crash", "pageerror", "clickError"):
        need(not events(ui, kind), kind)


def backlog(rows, ui, n):
    check_ui(ui)
    start = one(rows, "start")
    ready = one(rows, "ready", count=8, unrelated=1)
    need(start["grouped"] == (n == 1) == ready["group_available"], "group mode")
    clicks = events(ui, "click", port=str(start["port"]))
    need(len(clicks) == len({v["id"] for v in clicks}) == n, "click count")
    one(rows, "fresh", survivors=2)
    result = one(rows, "verified", blocked=8, blocked_received=0, permitted=2,
                 saved_unchanged=True, final_records=8)
    health = result["log_health"]
    for field in ("dropped", "write_failures", "lost_in_failures"):
        need(health.get(field, 0) == 0, field)
    return dict(revision=start["build"], initial=8, explicit_decisions=n,
                unrelated_pending=1, fresh_pending=1, unexpected=0, permitted=2,
                audited=8, log_dropped=health.get("dropped", "unavailable"))


def once(rows):
    initial = one(rows, "initial")
    offsets = events(rows, "pair")
    need([v["target_ms"] for v in offsets] == OFFSETS, "Once offsets")
    one(rows, "verified", blocked_receipts=0, positive_control=1)
    for x in offsets:
        need(x["fresh"] and x["decisions"] == 1 + x["same"] and not x["outstanding"], x)
        yield dict(revision=initial["source"], scope="group" if initial.get("group") else "single",
                   target_ms=x["target_ms"], actual_ms=round(x["actual_ms"], 3),
                   old_prompt=int(x["same"]), new_prompt=1, decisions=x["decisions"],
                   remaining=0)


def session(rows, ui, case, rev, daemon):
    port, action, scope, plan = case
    p = str(port)
    begin = one(rows, "scenario", base=port, action=action, mode=scope, plan=plan,
                via="gui", source=rev, binary=daemon)
    one(rows, "review", base=port, n=8, eligibility=["process"])
    click = one(ui, "session-click", port=p, action=action, scope=scope)
    preview = one(ui, "review", port=p, id=click["id"], scope=scope, action=action)
    need("pending and future" in preview["summary"].lower(), "missing session disclosure")
    require_allow = action == "allow"
    expect = {"initial": (8, require_allow), "sibling": (1, True), "relaunch": (1, True)}
    if plan == "full":
        expect.update({"stream" + str(h): (2*h, require_allow) for h in (64, 144, 240)})
        expect["500-replacements"] = (500, require_allow)
        one(rows, "delivery", stage="500-replacements", distinct_sources=500)
    elif plan == "retry":
        expect["retry"] = (12, require_allow)
        offsets = events(rows, "retry", pending=0)
        need([v["target_ms"] for v in offsets] == OFFSETS, "session offsets")
    else:
        expect["turnover"] = (12, require_allow)
    if plan in ("end", "revoke"):
        expect.update({"after-revocation": (1, True), "same-tuple-after-revocation": (1, True)})
    if plan == "end":
        one(ui, "end-click", port=p)
        one(ui, "end-gone", port=p)
    for stage, (sent, allow) in expect.items():
        one(rows, "delivery", stage=stage, sent=sent, allow=allow)
    alternate = scope.split("-").count("any") if plan != "retry" else 0
    excluded = 2 - alternate if plan != "retry" else 0
    need(len(events(rows, "delivery", stage="alternate", allow=require_allow)) == alternate
         and len(events(rows, "delivery", stage="excluded-destination", allow=True)) == excluded,
         "destination match counts")
    delivered = denied = 0
    details = []
    for r in events(rows, "delivery"):
        n = r["sent"]
        received = r["received"]
        need(received == n * r["allow"] and r["unexpected_total"] == 0, ("receipt", port, r))
        delivered += received
        denied += n - received
        need(r["received_total"] == delivered, "late delivery")
        details.append(dict(revision=rev, case=port, action=action, scope=scope,
                            stage=r["stage"], allowed=r["allow"], sent=n,
                            sources=r["distinct_sources"], received=received,
                            **{"receive_p"+k+"_us": r["quantiles_us"].get(k, "")
                               for k in ("50", "95", "99")}))
    need(len(details) == len(expect) + alternate + excluded, "unaccounted delivery stage")
    retire = one(rows, "retired", launcher_alive=True)
    one(rows, "verified", created=1, permitted=delivered, blocked=denied, peer=delivered,
        remaining=0, policy=begin["policy"])
    return dict(revision=rev, case=port, plan=plan, action=action, scope=scope,
                gui_confirmations=1, explicitly_revoked=plan in ("end", "revoke"),
                permits=delivered, denied=denied, unexpected=0,
                exit_inventory_check_ms=round(retire["latency_ms"], 2),
                inventory_end=0), details


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--reference", nargs=3, action="append", default=[],
                        metavar=("BACKLOG", "UI", "ONCE"))
    parser.add_argument("--candidate", nargs=4, action="append", required=True,
                        metavar=("GUEST", "UI", "REVISION", "DAEMON"))
    args = parser.parse_args()
    groups, retries, cases, details = [], [], [], []
    for path, ui, policy in args.reference:
        rows = load(Path(path))
        groups.append(backlog(rows, load(Path(ui)), 1 if one(rows, "start")["grouped"] else 8))
        offsets = list(once(load(Path(policy))))
        need(offsets[0]["revision"] == groups[-1]["revision"], "mismatched reference")
        retries.extend(offsets)
    for folder, display, revision, sha in args.candidate:
        root, ui = Path(folder), load(Path(display))
        groups.append(backlog(load(root/"group"), ui, 1))
        offsets = list(once(load(root/"retry")))
        need(groups[-1]["revision"] == revision == offsets[0]["revision"]
             and offsets[0]["scope"] == "group", "arm mismatch")
        retries.extend(offsets)
        need(len(events(ui, "session-click")) == len(CASES), "extra or missing action")
        for spec in CASES:
            result, records = session(load(root/str(spec[0])), ui, spec, revision, sha)
            cases.append(result)
            details.extend(records)
    args.out.mkdir(exist_ok=True, parents=True)
    for name, data in [("BACKLOG", groups), ("ONCE", retries), ("LIFETIME", cases),
                       ("RECEIPTS", details)]:
        save(args.out, name, data)
        print(name, len(data))


if __name__ == "__main__":
    main()
