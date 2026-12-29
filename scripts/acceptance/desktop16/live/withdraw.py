"""Private guest. Require a second decision on two UDP sockets after End now."""
import sys
import time

from guest import check_guest, emit, require, wait
from sessions import Trial, child, choice, inventory, once, pending, revoke, state
from workload import digest


def withdraw(base, route):
    check_guest()
    require(route in ("end", "revoke") and 45000 <= base < 49000, "fixture only")
    original = state()
    policy = digest(original)
    require(not inventory() and not pending(base), "initial state")
    emit("begin", base=base, route=route, source=original["build"]["source"],
         sha=original["build"]["executable_sha256"], policy=policy)
    with child("sudo", "-n", "ip", "netns", "exec", "far", "runuser", "-u", "lab",
               "--", "./player", "peer", str(base)) as peer, child("./player") as proc:
        trial = Trial(base, peer)
        src = 23000
        grant = choice(base, proc, src, trial, "allow", "current-current", "gui", 8)
        require(inventory() == {grant["id"]}, "missing grant")
        trial.verify(trial.send(proc, src + 8), True, "replacement-before")
        if route == "end":
            emit("end-requested", base=base)
        else:
            revoke(grant)
        wait(lambda: not inventory(), 15)
        emit("removed", base=base, session=grant["id"])
        # Pace the batches independently of the prompt admission budget.
        denied_ids = set()
        for stage, port in (("fresh", src + 10), ("same", src)):
            time.sleep(1.1)
            ports = set(range(port, port + 8))
            labels = set()
            for current in sorted(ports):
                labels.update(trial.send(proc, current))
            wait(lambda: set(pending(base)) == ports)
            requests = pending(base)
            time.sleep(.25)
            snapshot = {k: v["id"] for k, v in requests.items()}
            require(not (trial.receive() & labels) and
                    {k: v["id"] for k, v in pending(base).items()} == snapshot,
                    "released before new decision")
            for label in sorted(labels):
                current = trial.expected[label][0]
                request = requests[current]
                require(request["id"] not in denied_ids, "duplicate request")
                emit("held", stage=stage, source=current, request_id=request["id"], label=label)
                once(request, "block")
                denied_ids.add(request["id"])
            wait(lambda: not pending(base))
            trial.verify(labels, False, stage + "-block")
        trial.control(proc, src + 20, "same-service-once")
        time.sleep(1)
        require(trial.receive() == set(range(1, 10)) | {26} and
                trial.denied == len(denied_ids) == 16, "late or missing receipt")
        require(not inventory() and not pending(base), "cleanup")
    after = state()
    require(digest(after) == policy and after["generation"] == original["generation"],
            "policy or generation changed")
    emit("verified", after_revoke_blocked=trial.denied,
         positive_control=len(set(trial.observed) & {26}), receipts=sorted(trial.observed))


if __name__ == "__main__":
    withdraw(int(sys.argv[1]), sys.argv[2])
