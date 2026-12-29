"""One real eight-request burst and six later socket replacements, same process."""
import sys
import time
from sessions import (Trial, api, check_guest, child, digest, emit, inventory, pending,
                      require, state, wait)

OFFSETS = (50, 250, 1000, 5000, 15000, 30000)


def run(port, mode):
    check_guest()
    require(mode in ('single', 'group', 'session') and 45000 <= port <= 48999, 'arguments')
    before = state()
    policy = digest(before)
    require(not pending(port) and not inventory(), 'busy guest')
    emit('start', mode=mode, base=port, build=before['build']['source'],
         binary=before['build']['executable_sha256'], policy=policy)
    with child('sudo', '-n', 'ip', 'netns', 'exec', 'far', 'runuser', '-u', 'lab', '--',
               './player', 'peer', str(port)) as peer, child('./auth', 'hold') as launcher:
        with child('./player') as game:
            t = Trial(port, peer)
            original = t.send(game, 20400, 8, replace=True)
            group = wait(lambda: pending(port) if len(pending(port)) == 8 else None)
            require(len(group) == 8 and not t.receive(), 'initial membership')
            if mode != 'single':
                token = group[20400]['block_group']
                require(token and all(v['block_group'] == token and v['block_group_count'] == 8
                                      for v in group.values()), 'membership')
            emit('backlog', ids=sorted(v['id'] for v in group.values()))
            wait(lambda: not pending(port), 24)
            t0 = time.monotonic()
            emit('clear', sessions=len(inventory()))
            t.verify(original, False, 'backlog', 0)
            ids = set()
            requests = {}
            for i, ms in enumerate(OFFSETS):
                time.sleep(max(0, t0 + ms / 1000 - time.monotonic()))
                start = time.monotonic()
                src = 20420+i
                ids |= t.send(game, src)
                if mode == 'session':
                    require(not pending(port) and len(inventory()) == 1, 'session fresh ask')
                    request = None
                else:
                    request = wait(lambda: pending(port).get(src), .8)
                    requests[src] = request['id']
                emit('replacement', target_ms=ms, actual_ms=1000*(start-t0),
                     request=request['id'] if request else None, pending=len(pending(port)))
            wait(lambda: not pending(port), 12)
            t.verify(ids, False, 'fresh-sockets', 1)
            require(len(inventory()) == int(mode == 'session'), 'bound drift')
            emit('settled', retries=len(requests), outstanding=len(pending(port)))
        wait(lambda: not inventory())
        with child('./player') as fresh:
            # Positive control at the same receiver on a new process. GUI ignores this other port.
            t.control(fresh, 20501, 'positive-control', extra=1)
            time.sleep(.8)
            require(len(t.receive()) == 1 and not pending(port), 'late delivery or orphan')
        require(launcher.poll() is None, 'launcher')
        after = state()
        require(policy == digest(after) and before['generation'] == after['generation']
                and before.get('process_leases') == after.get('process_leases'), 'persistence')
        if mode != 'session':
            expected = {v['id'] for v in group.values()} | set(requests.values())
            log = api('decision-log', generation=before['generation'],
                      decision_query={'limit': 100})['decision_log']
            items = [i for i in log['records'] if i.get('request_id') in expected and i['kind'] == 'final']
            require(len(items) == len(expected) == 14 and {i['request_id'] for i in items} == expected
                    and all(i['decision']['source'] == 'user' and i['decision']['scope'] == 'once'
                            and i['decision']['action'] == 'block' for i in items), 'missing audit decisions')
            emit('audited', blocked=len(items), health=log['health'])
        emit('verified', blocked=t.denied, allowed=t.permitted, unexpected=0, policy=policy)


if __name__ == '__main__':
    run(int(sys.argv[1]), sys.argv[2])
