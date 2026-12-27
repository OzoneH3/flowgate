"""Run one case against a fresh disposable daemon. No host configuration."""
import json
import os
import secrets
import time
import pathlib
import socket
import subprocess
import sys

CASES = ("Guest", "Concurrency", "Limits", "WatchExpiry", "Automatic", "ReadingTime", "AutomaticIdle", "ReplyIdle", "AutomaticPeers")


def call(path, operation, **args):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(str(path))
        s.sendall(json.dumps(dict(version=1, operation=operation, **args)).encode() + b"\n")
        reply = json.loads(s.makefile("rb").readline())
        if reply.get("error"):
            raise RuntimeError(reply["error"])
        return reply


def wait(path, generation, state):
    end = time.monotonic() + 15
    while time.monotonic() < end:
        reply = call(path, "list")
        if reply["generation"] != generation:
            raise RuntimeError("Daemon changed")
        if reply["protection"]["state"] == state:
            return reply["protection"].get("id")
        time.sleep(0.1)
    raise RuntimeError("Protection did not reach " + state)


def run():
    layout = os.getenv("FLOWGATE_UDP_GUEST")
    if os.geteuid() != 1000 or layout not in ("isolated-pair", "isolated-single"):
        raise SystemExit("Run as UID 1000 inside the disposable daemon guest")
    if len(sys.argv) != 4 or sys.argv[3] not in CASES:
        raise SystemExit("client.py <api.test> <private daemon socket> <case>")
    devices = ("ens18", "ens19")
    if layout == "isolated-single":
        if {device for _, device in socket.if_nameindex()} != {"lo", "ens18"}:
            raise SystemExit("Expected only one private Ethernet device")
        devices = ("ens18",)
    for n, device in enumerate(devices, start=2):
        actual = pathlib.Path("/sys/class/net", device, "address").read_text().strip()
        if actual != f"52:54:00:f6:0{n}:01":
            raise SystemExit("Wrong test network")
    path = pathlib.Path(sys.argv[2]).resolve(strict=True)
    if path.name != "main.sock" or path.parent.parent != pathlib.Path("/run") or not path.parent.name.startswith("phase-"):
        raise SystemExit("Expected the disposable daemon socket")
    # Open only the control connection before protection starts, so the daemon
    # never has to grant the test client any ordinary network rules.
    with socket.create_connection(("10.77.1.2", 36000), 5) as conn:
        status = call(path, "temporary-udp-status", temporary_udp={"version": 1})
        if status["temporary_udp"].get("reason") != "protection_inactive":
            raise RuntimeError("A fresh enrolled daemon is required")
        generation = status["generation"]
        call(path, "protection-start", generation=generation, request_id=secrets.token_hex(16),
             profile="both")
        protection_id = wait(path, generation, "active")
        env = dict(FLOWGATE_UDP_GUEST=layout, FLOWGATE_UDP_LONG_WATCH="1",
                   FLOWGATE_UDP_PEER_FD=str(conn.fileno()), FLOWGATE_UDP_SOCKET=str(path))
        args = [sys.argv[1], "-test.run=^TestTemporaryUDP" + sys.argv[3] + "$",
                "-test.v", "-test.timeout=180s"]
        try:
            subprocess.run(args, env=env, pass_fds=(conn.fileno(),), check=True)
        finally:
            call(path, "protection-stop", generation=generation, protection_id=protection_id)
            wait(path, generation, "stopped")


if __name__ == "__main__":
    run()
