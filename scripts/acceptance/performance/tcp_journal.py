"""Audit one isolated-lab TCP journal. No network or guest access required."""

import argparse
import gzip
import json
from pathlib import Path


BUDGETS_MS = (10, 25, 50, 100, 250, 500, 1000)


def expected_goal(seq, rate):
    if rate == -1:
        return 0 if seq < 512 else 5_000_000 if seq < 1024 else 10_000_000
    return seq * 1_000_000 // rate


def attempts(journal):
    """Match web attempts against independent receiver markers, including late arrivals."""
    tag, rate = journal["tag"], journal["rates"]["web"]
    web = journal["senders"]["web"]
    sent = web["Sent"]
    if rate == -1:
        if journal["d"] != 20:
            raise ValueError("unexpected burst duration")
        count = 3072
    elif rate > 0:
        count = rate * journal["d"]
    else:
        raise ValueError("invalid opening rate")
    if len(sent) != count or count < 1 or web["StartUs"] != journal["t"]:
        raise ValueError("incomplete schedule or inconsistent clock origin")

    received = {}
    for batch in ("hits", "late"):
        for hit in journal[batch]:
            name, stream, index = hit["Token"].split("/")
            if name != tag:
                raise ValueError("foreign trial marker")
            if stream != "web":
                continue
            seq = int(index)
            if str(seq) != index or not 0 <= seq < count or seq in received:
                raise ValueError(f"unknown or duplicate web marker {index}")
            if (hit["Port"] != 43201 + seq % 3 or not sent[seq]["Local"]
                    or hit["Source"] != sent[seq]["Local"]):
                raise ValueError(f"receiver endpoint mismatch at {seq}")
            received[seq] = (batch, hit["Us"] - journal["t"])

    for seq, row in enumerate(sent):
        goal = expected_goal(seq, rate)
        if row["Seq"] != seq or row["Goal"] != goal:
            raise ValueError(f"unexpected schedule at {seq}")
        never = row.get("Never", False)
        connected = bool(row["Local"])
        if never:
            if connected or row["Err"] != "generator capacity" or row["Bytes"]:
                raise ValueError(f"inconsistent unstarted attempt at {seq}")
        elif not goal <= row["Start"] <= row["Connect"] <= row["End"]:
            raise ValueError(f"non-monotone sender times at {seq}")

        echoed = not row["Err"]
        if echoed and (not connected or row["Bytes"] != len(f"{tag}/web/{seq}\n".encode())):
            raise ValueError(f"incomplete echo marked successful at {seq}")
        batch, peer_us = received.get(seq, (None, None))
        yield dict(seq=seq, goal_us=goal, start_us=None if never else row["Start"],
                   established_us=row["Connect"] if connected else None,
                   end_us=None if never else row["End"], local=row["Local"] or None,
                   port=43201 + seq % 3, peer_batch=batch, peer_us=peer_us,
                   echoed=echoed, error=row["Err"], timeout=row.get("Timeout"))


def summarize(rows):
    """Use nearest ranks for successful dials and all arrivals for deadline counts."""
    rows = list(rows)
    established = [r for r in rows if r["established_us"] is not None]
    durations = sorted(r["established_us"] - r["start_us"] for r in established)
    deadlines = [r["established_us"] - r["goal_us"] for r in established]
    skipped = sum(r["start_us"] is None for r in rows)
    return {
        "scheduled": len(rows),
        "never_started": skipped,
        "dial_failed": len(rows) - skipped - len(durations),
        "established": len(durations),
        "peer": sum(r["peer_batch"] is not None for r in rows),
        "echoed": sum(r["echoed"] for r in rows),
        "echo_without_peer": sum(r["echoed"] and r["peer_batch"] is None for r in rows),
        "timeout_flagged": sum(r["timeout"] is True for r in rows),
        "timeout_unknown": sum(r["timeout"] is None and bool(r["error"]) for r in rows),
        "successful_dial_us": {
            rank: durations[(len(durations) * rank - 1) // 100] if durations else None
            for rank in (50, 90, 95, 99, 100)
        },
        "scheduled_to_established_within_ms": {
            ms: sum(t <= ms * 1000 for t in deadlines) for ms in BUDGETS_MS
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    args = parser.parse_args()
    with gzip.open(args.journal, "rt", encoding="utf-8") as source:
        result = summarize(attempts(json.load(source)))
    print(json.dumps(result, indent=2))
    if result["echo_without_peer"]:
        raise SystemExit("unconfirmed echo in receiver journal")


if __name__ == "__main__":
    main()
