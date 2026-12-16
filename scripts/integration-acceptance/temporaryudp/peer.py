"""Independent receiver for the disposable two-guest IPC test. No firewall access."""
import json
import os
from pathlib import Path
import re
import selectors
import socket
import time

CLIENT = "10.77.1.1"
SERVER = "10.77.1.2"
ENDPOINTS = ((SERVER, 37001), ("10.77.1.3", 37001), (SERVER, 37002))
LABEL = re.compile(rb"[A-Za-z0-9_-]{1,90}")


def record(**fields):
    print(json.dumps(dict(**fields, peer_mono_ns=str(time.monotonic_ns()))), flush=True)


def run():
    layout = os.getenv("FLOWGATE_UDP_GUEST")
    if os.geteuid() == 0 or layout not in ("isolated-pair", "isolated-single"):
        raise SystemExit("Use an unprivileged user in the disposable receiver guest")
    devices = ("ens18",) if layout == "isolated-single" else ("ens18", "ens19")
    for n, device in enumerate(devices, start=2):
        actual = Path("/sys/class/net", device, "address").read_text().strip()
        if actual != f"52:54:00:f6:0{n}:02":
            raise SystemExit("Wrong peer network")
    sel = selectors.DefaultSelector()
    received = {}
    sockets = {}
    for host, port in ENDPOINTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((host, port))
        sockets[host, port] = s
        sel.register(s, selectors.EVENT_READ, "udp")
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((SERVER, 36000))
    server.listen(1)
    sel.register(server, selectors.EVENT_READ, "accept")
    record(ready=True)
    buffers = {}
    while True:
        for key, _ in sel.select():
            sock = key.fileobj
            if key.data == "udp":
                label, src = sock.recvfrom(1024)
                if src[0] == CLIENT and LABEL.fullmatch(label):
                    tag = label.decode("ascii")
                    if tag not in received and len(received) >= 4096:
                        raise RuntimeError("Start a fresh pair")
                    endpoint = sock.getsockname()
                    rows = received.setdefault(tag, [])
                    if len(rows) < 2:
                        rows.append((endpoint, src))
                    record(received=tag, remote=src, via=endpoint)
                continue
            if key.data == "accept":
                conn, src = sock.accept()
                if src[0] != CLIENT or buffers:
                    conn.close()
                    continue
                buffers[conn] = b""
                sel.register(conn, selectors.EVENT_READ, "control")
                continue
            data = sock.recv(2048)
            if not data or len(buffers[sock]) + len(data) > 4096:
                sel.unregister(sock)
                del buffers[sock]
                sock.close()
                continue
            buffers[sock] += data
            while b"\n" in buffers[sock]:
                raw, buffers[sock] = buffers[sock].split(b"\n", 1)
                op, tag, *args = json.loads(raw)
                rows = received.get(tag, [])
                result = False
                if op == "seen" and not args:
                    result = rows
                if op == "reply" and len(rows) == 1 and args == [tag + "-reply"]:
                    endpoint, src = rows[0]
                    msg = args[0].encode("ascii")
                    result = sockets[endpoint].sendto(msg, src) == len(msg)
                    record(sent=args[0], reply_to=tag, remote=src, via=endpoint)
                sock.sendall(json.dumps(result).encode() + b"\n")


if __name__ == "__main__":
    run()
