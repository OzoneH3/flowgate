"""Common controls for the isolated FlowGate KVM test guest."""
import json
import os
import socket
import struct
import time
from pathlib import Path


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def check_guest():
    require(os.uname().nodename == 'fg-measure-1' and os.getuid() == 1000
            and Path('/sys/class/net/ens16/address').read_text().strip() == '52:54:00:f6:01:01'
            and Path('/sys/class/net/fgdesk').exists()
            and Path.cwd() == Path('/home/lab/bench'), 'isolated KVM only')


def api(op='list', **fields):
    check_guest()
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(4)
        s.connect('/run/flowgate-api/daemon.sock')
        require(struct.unpack('3i', s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] == 0, 'peer')
        s.sendall((json.dumps(dict(version=1, operation=op, **fields))+'\n').encode())
        data = json.loads(s.makefile('rb').readline(8388608))
    require(not data.get('error'), (op, data.get('error_code'), data.get('error')))
    return data


def wait(predicate, seconds=6):
    end = time.monotonic() + seconds
    while True:
        value = predicate()
        if value:
            return value
        require(time.monotonic() < end, 'timeout')
        time.sleep(.075)


def emit(event, **fields):
    print(json.dumps(dict(t=time.time(), event=event, **fields)), flush=True)
