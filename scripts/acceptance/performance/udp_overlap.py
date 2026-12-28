"""Paired UDP deadline accounting for the historical opening-wave journal."""
import argparse
import gzip
import json
from pathlib import Path

from tcp_journal import attempts


def waves(doc):
    """Time from first dial to last exchange (including errors) in each batch."""
    if doc["rates"]["web"] != -1:
        raise ValueError("expected historical waves")
    # A missing start cannot define an actual historical wave boundary.
    for row in attempts(doc):
        if row["start_us"] is None:
            raise ValueError("unstarted historical dial")
        if row["echoed"] and row["peer_us"] is None:
            raise ValueError("unconfirmed TCP echo")
    sent = doc["senders"]["web"]["Sent"]
    return [(min(x["Start"] for x in sent[a:b]), max(x["End"] for x in sent[a:b]))
            for a, b in ((0, 512), (512, 1024), (1024, 3072))]


def inside(t, spans):
    return any(lo <= t <= hi for lo, hi in spans)


def timeline(doc, stream):
    sender = doc["senders"][stream]
    sent = sender["Sent"]
    port = {"game": 43101, "voice": 43102}[stream]
    rates = [50] * 20 if stream == "voice" else [64] * 5 + [144] * 5 + [240] * 10
    goals = [s * 1_000_000 + i * 1_000_000 // hz
             for s, hz in enumerate(rates) for i in range(hz)]
    if sender["StartUs"] != doc["t"] or list(enumerate(goals)) != [
            (x["Seq"], x["Goal"]) for x in sent]:
        raise ValueError("inconsistent UDP schedule")
    if any(x["Start"] < x["Goal"] for x in sent):
        raise ValueError("early send")
    markers = {f"{doc['tag']}/{stream}/{i}": i for i in range(len(sent))}
    peer = set()
    for hit in doc["hits"] + doc["late"]:
        tag, name, _ = hit["Token"].split("/")
        if tag != doc["tag"]:
            raise ValueError("foreign receiver marker")
        if name != stream:
            if name not in ("web", "game", "voice"):
                raise ValueError("unexpected burst stream")
            continue
        if hit["Token"] not in markers:
            raise ValueError("unknown receiver marker")
        i = markers[hit["Token"]]
        if hit["Port"] != port or hit["Source"] != sent[i]["Local"]:
            raise ValueError("mismatched receiver tuple")
        peer.add(i)
    replies = {}
    for reply in sender["Replies"] or []:
        if reply["Token"] not in markers:
            raise ValueError("unknown reply marker")
        i = markers[reply["Token"]]
        end = reply["End"]
        if i not in peer or end < sent[i]["Start"]:
            raise ValueError("reply without a corresponding request")
        replies[i] = min(end, replies.get(i, end))
    return sent, peer, replies


def metrics(sent, peer, replies, ids):
    """First reply only. Deadline denominators include every selected send."""
    elapsed = sorted(replies[i] - sent[i]["Start"] for i in ids if i in replies)
    row = dict(offered=len(ids), received=len(ids & peer), replied=len(elapsed))
    for p in (50, 90, 95, 99, 100):
        rank = (len(elapsed) * p + 99) // 100
        row[f"rtt_p{p}_us"] = elapsed[rank - 1] if elapsed else None
    for ms in (5, 10, 25, 50, 100):
        row[f"by_{ms}ms"] = sum(i in replies and replies[i] - sent[i]["Goal"] <= ms * 1000
                               for i in ids)
    return row


def compare(left, right):
    a, b = waves(left), waves(right)
    for stream in ("game", "voice"):
        for side, doc, spans in (("reference", left, a), ("candidate", right, b)):
            sent, peer, replies = timeline(doc, stream)
            all_ids = set(range(len(sent)))
            active = {i for i in all_ids if inside(sent[i]["Start"], spans)}
            common = {i for i in all_ids if inside(sent[i]["Goal"], a) and inside(sent[i]["Goal"], b)}
            for name, ids in (("all", all_ids), ("active", active),
                              ("quiet", all_ids - active), ("common", common)):
                yield dict(stream=stream, side=side, mask=name, active=len(ids & active),
                           **metrics(sent, peer, replies, ids))


def read(path):
    with (gzip.open if path.suffix == ".gz" else open)(path, "rb") as f:
        return json.load(f)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    print(json.dumps(list(compare(read(args.reference), read(args.candidate))), indent=2))
