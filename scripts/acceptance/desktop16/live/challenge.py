"""Guest-only eight-member test. The actual decision originates in the GUI."""
import json
import os
import socket
import subprocess as sp
import sys
import time
from pathlib import Path
from guest import api, check_guest, wait, emit, require

HOST = '10.79.0.2'


def receiver(port):
    require(os.uname().nodename == 'fg-measure-1' and Path('/sys/class/net/fgpeer').exists(), 'peer')
    sockets = []
    for p in (port, port+1):
        x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        x.bind((HOST, p))
        x.setblocking(False)
        sockets.append(x)
    print('ready', flush=True)
    observed = []
    for _ in sys.stdin:
        for x in sockets:
            while True:
                try:
                    body, (_, src) = x.recvfrom(128)
                    require(int(body) == src, 'payload mismatch')
                    observed.append([src, x.getsockname()[1]])
                except BlockingIOError:
                    break
        print(json.dumps(observed), flush=True)


def challenge(port, group, interleave=True, gesture=False):
    check_guest()
    arm = api(omit_activity=True)
    gen = arm['generation']
    require(arm['protection']['state'] == 'active' and arm['protection']['desired_mode'] == 'both', 'protection')
    require(arm['permissions']['can_decide'], 'controller')
    tx = []

    def send(dst):
        x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        x.connect((HOST, dst))
        tx.append(x)
        src = x.getsockname()[1]
        x.send(str(src).encode())
        return src

    def pending():
        v = api(omit_activity=True)
        require(gen == v['generation'], 'generation')
        return {int(e['flow']['local'].split(':')[-1]): e for e in v.get('events', [])
                if e['state'] == 'awaiting-decision' and e['flow']['remote'] in
                (f'{HOST}:{port}', f'{HOST}:{port+1}')}

    def receipts():
        proc.stdin.write('read\n')
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())

    with sp.Popen(['sudo','-n','ip','netns','exec','far','runuser','-u','lab','--',
                   'python3','-Bu','challenge.py','peer',str(port)],
                  stdin=sp.PIPE, stdout=sp.PIPE, text=True) as proc:
        try:
            require(proc.stdout.readline().strip() == 'ready', 'peer not ready')
            emit('start', port=port, build=arm['build']['source'], grouped=group)
            main = [send(port) for _ in range(2 if gesture else 8)]
            if gesture:
                wait(lambda: snapshot(pending, main))
                emit('pair-ready')
                wait(lambda: Path(f'pressed{port}').exists(), 9)
                require(snapshot(pending, main) and not receipts(), 'premature press decision')
                main.extend(send(port) for _ in range(6))
            time.sleep(.15)
            other = [send(port+1)] if interleave else []
            review = wait(lambda: snapshot(pending, main+other))
            ids = [review[p]['id'] for p in main]
            require(len(set(ids)) == 8 and not receipts(), 'before decision')
            token = review[main[0]].get('block_group')
            if group:
                require(token and all(review[p].get('block_group') == token and
                        review[p]['block_group_count'] == 8 for p in main)
                        and all(review[p].get('block_group') != token for p in other), 'member scope')
            emit('ready', count=len(ids), group_available=bool(token), unrelated=len(other))
            if gesture:
                wait(lambda: Path(f'released{port}').exists(), 9)
                time.sleep(.65)
                require(snapshot(pending, main+other) and not receipts(), 'stale gesture decided')
                emit('guarded', pending=len(pending()))
            deadline = time.monotonic()+26
            n = 8
            while n:
                now = pending()
                require(set(other) <= now.keys(), 'unrelated resolved')
                size = len(set(main) & now.keys())
                if size != n:
                    emit('pending', remaining=size)
                    n = size
                require(time.monotonic() < deadline, 'unresolved')
                time.sleep(.12)
            time.sleep(1.25)
            require(not receipts(), 'blocked receipt')
            new = send(port)
            survivors = wait(lambda: snapshot(pending, other+[new]))
            require(survivors[new]['id'] not in ids, 'retry identity')
            emit('fresh', survivors=len(survivors))
            for p in other+[new]:
                api('decide', generation=gen, id=survivors[p]['id'], action='allow', scope='once')
            time.sleep(1)
            got = receipts()
            require(sorted(got) == sorted([[new,port]]+[[p,port+1] for p in other]), ('receipts',got))
            end = api(omit_activity=True)
            require(arm.get('rules') == end.get('rules') and arm.get('process_leases') ==
                    end.get('process_leases') and not pending(), 'policy or pending changed')
            log = api('decision-log',generation=gen,decision_query={'limit':100})['decision_log']
            finals=[v for v in log.get('records',[]) if v.get('request_id') in ids and v['kind']=='final']
            require(sorted(v['request_id'] for v in finals)==sorted(ids) and all(
                    v['decision']['action']=='block' and v['decision']['scope']=='once'
                    and v['decision']['source']=='user' for v in finals), 'decision audit')
            emit('verified', blocked=8, blocked_received=0, permitted=len(got), saved_unchanged=True,
                 final_records=len(finals), log_health=log['health'])
        finally:
            proc.stdin.close()
            proc.wait(timeout=3)
            for x in tx:
                x.close()


def snapshot(pending, expected):
    view = pending()
    if view.keys() == set(expected):
        return view


if __name__ == '__main__':
    mode = sys.argv[1]
    port = int(sys.argv[2])
    require(45000 <= port <= 49000, 'lab ports')
    if mode == 'peer':
        receiver(port)
    else:
        require(mode in ('single','group','gesture'), 'arm')
        challenge(port, mode!='single', len(sys.argv)==3, mode=='gesture')
