"""Offline regression for the single-protocol Allow/Block and End now cases.

Run with Python 3.10+ and a trusted build/hash manifest from the campaign.
No daemon access or Wine installation is needed.
"""
import argparse
import json
from collections import Counter
from pathlib import Path


def load(path):
    return json.loads(path.read_text())


def stream(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def timestamp(value):
    # Go RFC3339Nano omits trailing zeros. Keep all digits when ordering events.
    assert value.endswith("Z")
    seconds, _, fraction = value[:-1].partition(".")
    return seconds, fraction.ljust(9, "0")


def check_owner(table, x, p, port):
    row, = table["windows_handle_holders"]
    assert row["pid"] == x["windows_pid"] and row["port"] == port
    assert row["creation_time"] == x["creation_time"] == str(row["created"])
    assert table["table_generation"] == x["generation"]
    assert table["broker_pid"] == x["broker_pid"]
    assert table["broker_start_ticks"] == x["broker_start"]
    assert table["prefix"] == p["prefix"] and table["uid"] == p["uid"]
    assert table["runtime"] == x["version"] and int(table["socket_cookie"], 16)
    return table["socket_cookie"]


def check_run(directory, args, provider, protocol, action):
    def read(name):
        return load(directory / (name + ".json"))

    start, offer, active, stopped, end = map(
        read, ("start", "initial-list", "initial-active", "manual-retired", "end"))
    preview = read("initial-process-session-wine-preview")
    confirm = read("initial-process-session-wine-confirm")
    generation = start["generation"]
    for state in (start, offer, preview, confirm, active, stopped, end):
        assert state["generation"] == generation
        assert state["build"]["source"] == args.commit
        assert state["build"]["executable_sha256"] == args.binary
        assert state["build"]["modified"] is False
        assert not state.get("rules") and not state.get("process_sessions")
    for snapshot in (start, offer, active, stopped, end):
        assert snapshot["enforcement"]["state"] == "active"
        assert not snapshot.get("wine_process_sessions") or snapshot is active
    for snapshot in (start, stopped, end):
        assert "wine_process_session_capability" not in snapshot
    for snapshot in (offer, active):
        assert snapshot["wine_process_session_capability"] == "wine-process-session-v1"

    event = read("initial-event")
    assert event["state"] == "awaiting-decision" and event["process_session"] == "unsupported"
    assert event["wine_process_session"] == "process"
    proof = event["attribution"]
    assert proof["status"] == "corroborated-runtime-table" and proof["visibility_complete"]
    sock, = proof["sockets"]
    x = event["wine_execution"]
    assert x["provider_sha256"] == provider
    assert x["linux_pid"] != x["broker_pid"]
    expected = {x["broker_pid"]: x["broker_start"]}
    if protocol == "udp":
        expected[x["linux_pid"]] = x["linux_start"]
    assert len(proof["owners"]) == len(expected)
    assert {q["pid"]: q["start_ticks"] for q in proof["owners"]} == expected
    census = read("initial-holder")
    assert not census["errors"]
    holders = {int(pid) for process in census["processes"]
               for pid, _, inode in process["holders"] if int(inode) == sock["inode"]}
    assert holders == set(expected)

    review = preview["process_session_preview"]
    p, = active["wine_process_sessions"]
    assert review["permission"] == p == confirm["process_session"]
    assert review["matching"] == 1 and p["wine_execution"] == x
    assert p["pid"] == x["linux_pid"] and p["start"] == x["linux_start"]
    assert p["action"] == action and p["event_id"] == event["id"]
    assert p["lifetime"] == "windows-process" and p["protocol"] == protocol
    assert p["application"] == proof["application"]["key"]
    for field in ("executable", "revision", "prefix"):
        assert p[field] and p[field] == proof["application"][field]
    assert confirm["settled"] == [dict(id=event["id"], state=action + "ed",
                                       rule="session:" + p["id"])]
    requests = stream(directory / "requests.ndjson")
    op = "process-session-wine-"
    asked, = [r for r in requests if r["operation"] == op + "preview"]
    approved, = [r for r in requests if r["operation"] == op + "confirm"]
    assert asked["session_match"] == dict(address="current", port="current")
    assert (asked["generation"], asked["id"], asked["action"]) == (generation, event["id"], action)
    assert approved == dict(asked, operation=op + "confirm", preview_token=review["token"])
    assert read("manual-process-session-revoke")["revoked_session_id"] == p["id"]
    ended, = [r for r in stopped["wine_process_session_ends"] if r["id"] == p["id"]]
    assert ended["reason"] == "manual revocation" and ended["uid"] == p["uid"]

    first = int(event["flow"]["local"].rsplit(":", 1)[1])
    targets = {1, 2, 4} if protocol == "udp" else {1, 2}
    ports = {first + i - 1 for i in targets}
    records = [r for r in read("decisions") if r["kind"] == "final" and r["generation"] == generation]
    session = [r for r in records if r["decision"].get("lease_id") == p["id"]]
    assert len(session) == len(targets)
    cookies = {}
    for record in session:
        flow = record["flow"]
        assert flow["remote"] == f"{p['remote_address']}:{p['service_port']}"
        assert flow["direction"] == p["direction"] == "outgoing"
        assert flow["protocol"] == protocol and flow["interface_index"] == p["interface_index"]
        assert flow["network_scope"]["revision"] == p["network_revision"]
        assert record["application"]["key"] == p["application"]
        local, port = flow["local"].rsplit(":", 1)
        assert local == p["local_address"] and int(port) in ports
        decision = record["decision"]
        assert decision["action"] == action
        if int(port) == first:
            assert decision["source"] == "user" and record["request_id"] == event["id"]
        else:
            assert decision["source"] == "process_session"
        cookies[int(port)] = check_owner(record["attribution"]["runtime_table"], x, p, int(port))
    assert set(cookies) == ports and len(set(cookies.values())) == len(ports)
    assert cookies[first] == sock["cookie"]

    controls = {"fresh": 6}
    if protocol == "udp":
        controls.update(same=5, port=3)
    ids = {event["id"]}
    for name in controls:
        later = read(name + "-event")
        assert later["wine_execution"] == x and later["state"] == "awaiting-decision"
        assert later["id"] not in ids
        ids.add(later["id"])
        final, = [r for r in records if r.get("request_id") == later["id"]]
        assert final["decision"]["scope"] == "once" and final["decision"]["action"] == "block"
        assert final["flow"]["local"] == later["flow"]["local"]
        seen = timestamp(later["first_seen"])
        if name == "port":
            assert seen < timestamp(ended["ended_at"])
            assert later["flow"]["remote"] != event["flow"]["remote"]
        else:
            assert seen > timestamp(ended["ended_at"])
            assert later["flow"]["remote"] == event["flow"]["remote"]
            again, = later["attribution"]["sockets"]
            assert (again["cookie"] in cookies.values()) == (name == "same")

    # Join sender attempts to independent peer records, including failed TCP opens.
    trace = [line.split() for line in (directory / "game.trace").read_text().splitlines()]
    attempts = [t for t in trace if t[3] == "begin" and t[5] != "0"]
    assert Counter(int(t[4]) for t in attempts) == Counter(targets | set(controls.values()))
    assert all(int(t[1]) == x["windows_pid"] for t in trace)
    accepted = targets if action == "allow" else set()
    sent = [t for t in trace if t[3] == "sent"]
    expected_sent = accepted if protocol == "tcp" else targets | set(controls.values())
    assert Counter(int(t[4]) for t in sent) == Counter(expected_sent)
    if protocol == "tcp":
        failed = (targets | set(controls.values())) - accepted
        assert Counter(int(t[4]) for t in trace if t[3] == "connect-fail") == Counter(failed)
    tokens = Counter("/".join(t[:2] + t[4:7]) for t in sent if int(t[4]) in accepted)
    ready, *rx = stream(directory / "peer.ndjson")
    assert ready["ready"] and ready["ns"] != event["flow"]["netns"]
    assert Counter(packet["payload"] for packet in rx) == tokens
    for packet in rx:
        assert packet["proto"] == protocol and packet["address"] == p["remote_address"]
        assert packet["dst"] == p["service_port"] and packet["src"] in ports
        assert int(packet["payload"].rsplit("/", 1)[1]) == packet["src"]
    print(directory.name, protocol, action, p["id"], len(rx), "received of",
          len(targets), "in scope,", len(controls), "separate Once decisions")
    return p["id"], ids


def main():
    if not __debug__:
        raise SystemExit("Run without -O so validation is enabled")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence", type=Path)
    cli.add_argument("commit")
    cli.add_argument("binary", help="daemon SHA-256")
    cli.add_argument("providers", nargs=3, help="provider SHA-256 in Wine, GE11, GE19 order")
    args = cli.parse_args()
    assert len(set(args.providers)) == 3
    sessions, events = set(), set()
    for prefix, provider in zip("wpq", args.providers):
        for protocol in ("udp", "tcp"):
            for action in ("allow", "block"):
                suffix = "tcp" if protocol == "tcp" else ""
                directory = args.evidence / f"cg{prefix}{suffix}{action}"
                permission, ids = check_run(directory, args, provider, protocol, action)
                assert permission not in sessions and events.isdisjoint(ids)
                sessions.add(permission)
                events.update(ids)
    print(len(sessions), "distinct permissions and", len(events), "reviewed requests")


if __name__ == "__main__":
    main()
