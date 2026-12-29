"""Private lab check for a ninth equivalent request after group review."""
from sessions import Trial, child, state, pending, inventory, once
from guest import wait, require, api, emit, check_guest
from workload import digest
import time


def check():
    check_guest()
    base = 46920
    first = state()
    policy = digest(first)
    require(not pending(base) and not inventory(), "busy")
    emit("start", source=first["build"]["source"], sha=first["build"]["executable_sha256"])
    with child("sudo", "-n", "ip", "netns", "exec", "far", "runuser", "-u", "lab", "--",
               "./player", "peer", str(base)) as peer, child("./player") as proc:
        trial = Trial(base, peer)
        early = trial.send(proc, 28100, 8, 64, True)
        wait(lambda: len(pending(base)) == 8)
        review = pending(base)
        ids = sorted(e["id"] for e in review.values())
        group = review[28100]["block_group"]
        require(all(e["block_group"] == group and e["block_group_count"] == 8
                    for e in review.values()), "offer")
        newcomer = trial.send(proc, 28108)
        other = trial.send(proc, 28109, extra=1)
        wait(lambda: len(pending(base)) == 10)
        before = pending(base)
        require(not trial.receive(), "premature delivery")
        require(before[28100]["block_group_count"] == 9, "later arrival not equivalent")
        emit("snapshot", reviewed=ids, count_at_submit=9,
             later=before[28108]["id"], different=before[28109]["id"])
        reply = api("block-group-once", generation=first["generation"], block_group=group,
                    event_ids=ids)["block_group_result"]
        require([(v["id"], v["status"]) for v in reply["members"]] ==
                [(k, "blocked") for k in ids], "settlement")
        trial.verify(early, False, "snapshot")
        after = pending(base)
        require(set(after) == {28108, 28109} and all(
            after[k]["id"] == before[k]["id"] for k in after), "wrong survivors")
        for port, packet in [(28108, newcomer), (28109, other)]:
            once(after[port], "allow")
            trial.verify(packet, True, "separate-allow")
            trial.witness(packet, after[port], "separate-allow")
        fresh = trial.send(proc, 28110)
        last = wait(lambda: pending(base).get(28110))
        require(not trial.receive() & fresh, "premature later delivery")
        once(last, "allow")
        trial.verify(fresh, True, "new-request")
        trial.witness(fresh, last, "new-request")
        time.sleep(1)
        require(not pending(base) and not inventory() and trial.receive() == {9, 10, 11},
                "late receipt or pending")
        require(state()["generation"] == first["generation"] and digest(state()) == policy,
                "generation or saved policy changed")
        for label in sorted(early | newcomer | other | fresh):
            source, address, service = trial.expected[label]
            request = last if source == 28110 else before[source]
            emit("sender", label=label, source=source, address=address, destination=service,
                 request_id=request["id"], reviewed=request["id"] in ids,
                 received=label in trial.observed)
        emit("verified", members=8, blocked_received=0, individually_answered=3, received=3)


if __name__ == "__main__":
    check()
