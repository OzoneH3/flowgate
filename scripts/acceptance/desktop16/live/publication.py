"""Private guest regression. Retire a process Allow when an overlapping Block expires."""
from datetime import datetime, timezone
from pathlib import Path
import sys
import time

from guest import api, check_guest, emit, require, wait
from sessions import Trial, child, choice, inventory, once, pending, state


def save_block(actor, remote_port):
    def target():
        current = api()["activity"]
        for row in current.get("rows", []):
            owners = row.get("owners") or []
            if len(owners) == 1 and row["ownership_category"] == "visible-holder":
                if current["processes"][owners[0]]["pid"] == actor.pid:
                    return dict(row_id=row["id"], process_id=owners[0])
        return None

    observed = wait(target)
    expiry = int(time.time()) + 12
    draft = dict(direction="outgoing", protocol="udp" if remote_port else "*", action="block",
                 remote_address="*", local_port=0, remote_port=remote_port, disabled=False,
                 expires=datetime.fromtimestamp(expiry, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 target_scope="application", application_policy=not remote_port)
    kw = dict(generation=state()["generation"], observed_draft=draft)
    view = api("observed-rule-preview", observed_target=observed, **kw)["observed_preview"]
    rule = api("observed-rule-save", preview_token=view["token"], **kw)["saved_rule"]
    require(rule["executable"] == "/home/lab/bench/player" and rule["filter"]["uid"] == 1000
            and rule["action"] == "block" and int(rule["filter"].get("remote_port", 0)) == remote_port
            and rule["expires"] == draft["expires"], "unexpected rule")
    emit("policy-added", id=rule["id"], action=rule["action"], expiry=rule["expires"],
         protocol=draft["protocol"], remote_port=remote_port, address=draft["remote_address"])
    return expiry


def after_expiry(t, actor, expiry, extra):
    time.sleep(max(0, expiry+.7-time.time()))
    src = 24130
    ids = t.send(actor, src, extra=extra)
    time.sleep(.65)
    ask = pending(t.base).get(src)
    arrived = len(t.receive() & ids)
    listed = len(inventory())
    emit("after-expiry", remaining=listed, pending=bool(ask), delivered=arrived, expiry=expiry)
    if ask and not arrived:
        once(ask, "allow")
        t.verify(ids, True, "after-expiry-fresh-allow")
        t.witness(ids, ask, "after-expiry-fresh-allow")
    # The log is asynchronous. Wait only for the test flow, never for a
    # particular decision. A process-session credit must remain a failure.
    deadline = time.monotonic() + 3
    while True:
        log = api("decision-log", generation=state()["generation"],
                  decision_query={"limit": 100})["decision_log"]
        decisions = [r for r in log["records"] if r["kind"] == "final" and
                     r.get("flow", {}).get("remote", "").endswith(":"+str(t.base+extra))]
        if any(r["flow"]["local"].endswith(":"+str(src)) for r in decisions):
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(.1)
    if extra:
        # The Block is restricted to B. The fresh socket on A
        # must still receive a process decision before the deadline.
        on_a = [r for r in log["records"] if r["kind"] == "final" and
                r.get("flow", {}).get("remote", "").endswith(":"+str(t.base)) and
                r["flow"]["local"].endswith(":24080")]
        emit("allowed-service", remote_port=t.base, credits=[r["decision"]["source"] for r in on_a])
        require(any(r["decision"]["source"] == "process_session" for r in on_a),
                "no permission record for service A")
    emit("log", health=log["health"], records=[
        {k: v for k, v in r.items() if k in ("decision", "kind", "rule", "flow")}
        for r in decisions[:40]])
    source = [r["decision"]["source"] for r in decisions if r["flow"]["local"].endswith(":"+str(src))]
    healthy = log["health"].get("state") == "ok" and all(
        log["health"].get(k) == 0 for k in ("dropped", "write_failures", "lost_in_failures"))
    ok = healthy and not listed and not arrived and bool(ask) and not inventory() and source == ["user"]
    emit("receiver-verified", authority_retired=ok, base=t.base, delivery=t.permitted,
         blocked=t.denied, remaining=len(inventory()), credited_to=source)
    require(ok, "permission active after expiry or missing user control")


def client_restart(actor, trial, perm):
    for marker, start in (("uiClosed", 24010), ("uiOpened", 24030)):
        closed = marker == "uiClosed"
        emit("gui-close" if closed else "gui-open")
        wait(lambda: Path(marker).exists(), 30)
        trial.verify(trial.send(actor, start, 10, 64, True, True), True,
                     "after-gui-close" if closed else "after-gui-open")
        require(inventory() == {perm["id"]}, "GUI lifetime changed process authority")


def check(order):
    check_guest()
    require(order in ("after", "before"), "block ordering")
    before = order == "before"
    base = 45820 if before else 45800
    view = state()
    require(not inventory() and not pending(base), "initial state")
    emit("begin", order=order, source=view["build"]["source"], sha=view["build"]["executable_sha256"])
    with child("sudo", "-n", "ip", "netns", "exec", "far", "runuser", "-u", "lab", "--",
               "./player", "peer", str(base)) as peer, child("./player") as actor:
        t = Trial(base, peer)
        if before:
            t.control(actor, 23970, "pre-rule-positive")
            expiry = save_block(actor, base+1)
        perm = choice(base, actor, 24000, t, "allow", "any-any", "ipc" if before else "gui", 8)
        if not before:
            client_restart(actor, t, perm)
            expiry = save_block(actor, 0)
        start = time.monotonic()
        initial = len(inventory())
        emit("after-edit", remaining=initial)
        # Existing socket to A stays eligible only in the B-before-A sequence.
        t.verify(t.send(actor, 24000), before, "same-flow-control" if before else "same-flow-explicit-block", .35)
        if before:
            t.verify(t.send(actor, 24080), True, "fresh-service-control")
        require(time.time()+2 < expiry, "not enough time for active Block controls")
        t.verify(t.send(actor, 24100, 16, 16, True, extra=int(before)), False, "explicit-block", 1.25)
        require(not pending(base), "unexpected ask")
        time.sleep(max(0, start+6.05-time.monotonic()))
        later = len(inventory())
        emit("audit-inventory", remaining=later, elapsed=time.monotonic()-start)
        after_expiry(t, actor, expiry, int(before))
        require(initial == later == int(before), "incorrect pre-expiry inventory")
    require(view["generation"] == state()["generation"], "daemon restarted")
    emit("verified", order=order)


if __name__ == "__main__":
    check(sys.argv[1])
