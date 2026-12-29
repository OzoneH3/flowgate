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
        for stage, port in (("fresh", src + 9), ("same", src)):
            packet = trial.send(proc, port)
            request = wait(lambda: pending(base).get(port))
            time.sleep(.25)
            require(not (trial.receive() & packet) and pending(base)[port]["id"] == request["id"],
                    "released before new decision")
            emit("held", stage=stage, source=port, request_id=request["id"], label=next(iter(packet)))
            once(request, "block")
            wait(lambda: not pending(base))
            trial.verify(packet, False, stage + "-block")
        trial.control(proc, src + 10, "same-service-once")
        time.sleep(1)
        require(trial.receive() == set(range(1, 10)) | {12}, "late or missing receipt")
        require(not inventory() and not pending(base), "cleanup")
    after = state()
    require(digest(after) == policy and after["generation"] == original["generation"],
            "policy or generation changed")
    emit("verified", after_revoke_blocked=2, positive_control=1, receipts=sorted(trial.observed))


if __name__ == "__main__":
    withdraw(int(sys.argv[1]), sys.argv[2])
