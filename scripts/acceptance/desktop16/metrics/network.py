"""Reconcile each synthetic workload chunk with its far receiver."""
from series import number, scale

UDP = {"game", "voice", "web", "turn"}
TCP = {"auth", "mux", "short", "pull"}


def measured(row):
    """Use scheduled send exposure only. The receiver drains after the last send."""
    end = number(row.get("t"))
    seconds = number(row.get("seconds"))
    if end is None or not seconds or seconds < 0:
        raise ValueError("invalid exposure length")
    start = end - seconds if row["phase"] == "idle" else number(row.get("start"))
    if start is None or start >= end:
        raise ValueError("invalid exposure start")
    return start, min(end, start + seconds)


def compare(row, alert):
    clients, peer = row.get("clients", {}), row.get("peer", {})
    if not clients and row["phase"] != "idle":
        alert("missing clients", row["phase"])
    if row.get("pending"):
        alert("pending at network end", str(row["pending"]))
    if set(peer.get("receiver", {})) - clients.keys():
        alert("receiver without sender", row["phase"])
    for role, client in sorted(clients.items()):
        if role not in UDP | TCP:
            alert("unknown role", role)
            continue
        udp = role in UDP
        c = client.get("counts", {})
        endpoint = peer.get("receiver", {}).get(role, {})
        r = endpoint.get("counts", {})
        counts = {k: number(c.get(k)) for k in ("Sent", "Unique", "Errors", "Connections")}
        if any(v is None or v < 0 for v in counts.values()):
            alert("missing sender counters", role)
            continue
        sent, replies, errors = counts["Sent"], counts["Unique"], counts["Errors"]
        protocol = "UDP" if udp else "HTTP/2.0" if role == "mux" else "HTTP/1.1"
        received = number(r.get("Unique") if udp else peer.get("http", {}).get(f"/{role} {protocol}"))
        if received is None:
            alert("missing receiver counters", role)
        elif not (0 <= replies <= received <= sent):
            alert("inconsistent receipt counts", role)
        if errors:
            alert("application errors", f"{role} {errors}")
        if replies != sent:
            alert("missing application completions", f"{role} {sent - replies} of {sent}")
        raw = dict(role=role, protocol=protocol, sent=sent, errors=errors,
                   connections=counts["Connections"], received=received, replies=replies,
                   missing_at_peer=sent-received if received is not None else None,
                   missing_after_peer=received-replies if received is not None else None,
                   missing_completions=sent-replies, completed_bytes=number(c.get("Bytes")) if not udp else None)
        for side, data in (("peer", r), ("client", c)):
            if not udp:
                continue
            for key, name in (("Duplicates", "duplicates"), ("Reordered", "reordered"),
                              ("MaxMissing", "longest_missing"), ("Negative", "clock_errors")):
                raw[f"{side}_{name}"] = number(data.get(key))
            raw[f"{side}_max_gap_ms"] = scale(number(data.get("MaxGapUS")), .001)
            if data.get("Negative"):
                alert("negative latency", f"{role} {side}")
            if data.get("Duplicates"):
                alert("duplicate UDP", f"{role} {side}")
        for path, block in (("receive", endpoint), ("rtt", client)) if udp else (("connect", client),):
            for pct in ("50", "95", "99", "100"):
                value = number(block.get("us", {}).get(pct))
                raw[f"{path}_p{pct}_ms"] = scale(value, .001)
                if value is None and (received if path == "receive" else replies):
                    alert("missing latency percentile", f"{role} {path} p{pct}")
        yield raw
