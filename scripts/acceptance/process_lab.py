"""Readiness and packet evidence for the isolated process-rule fixtures."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time


def report(stage, **fields):
    print("OBS", json.dumps(dict(stage=stage, monotonic=time.monotonic(), **fields)), flush=True)


def preflight(binary, native, control):
    if not __debug__ or os.geteuid() != 0:
        raise RuntimeError("Run as namespace root with Python assertions enabled")
    missing = [n for n in ('ip', 'nft', 'unshare', 'nsenter') if not shutil.which(n)]
    if missing:
        raise RuntimeError(f"Missing guest tools: {missing}")
    for path in (binary, native):
        if not Path(path).is_file() or not os.access(path, os.X_OK):
            raise RuntimeError(f"Missing executable fixture input: {path}")
    if len(os.fsencode(control + '.monitor')) >= 108:
        raise RuntimeError(f"Choose a shorter --run directory for AF_UNIX: {control}")
    with open(binary, 'rb') as src:
        sha = hashlib.file_digest(src, 'sha256').hexdigest()
    if sha != os.environ.get('FLOWGATE_FIXTURE_SHA256', sha):
        raise RuntimeError(f"Unexpected daemon SHA256: {sha}")
    report('preflight', daemon=sha, native=native, uid=os.geteuid())


def wait_addresses(peer_pid):
    # The kernel also creates link-local addresses. Do not start the inventory
    # publisher while duplicate address detection can still change their flags.
    until = time.monotonic() + 10
    for ns, dev, expected in [
        ([], 'fghost', {'10.79.0.1', 'fd79::1'}),
        (['nsenter', f'--net=/proc/{peer_pid}/ns/net'], 'fgpeer',
         {'10.79.0.2', '10.79.0.3', 'fd79::2', 'fd79::3', 'fe80::2'}),
    ]:
        while True:
            link, = json.loads(subprocess.check_output(
                [*ns, 'ip', '-j', 'address', 'show', 'dev', dev], timeout=3))
            info = link['addr_info']
            assigned = {x['local'] for x in info}
            if any(x.get('dadfailed') for x in info):
                raise RuntimeError(f"Duplicate address on {dev}: {info}")
            if ('LOWER_UP' in link['flags'] and expected <= assigned
                    and not any(x.get('tentative') for x in info)):
                report('link-ready', interface=dev, addresses=sorted(assigned))
                break
            if time.monotonic() >= until:
                raise RuntimeError(f"Interface {dev} not ready, need {expected}: {link}")
            time.sleep(.05)


def writable(state):
    permissions = state.get('permissions') or {}
    zones = state.get('network_zones') or {}
    return (state.get('generation') and state.get('mode') == 'host-enforcement'
            and state.get('enforcement', {}).get('state') == 'active'
            and state.get('read_only') is False and not state.get('error')
            and permissions.get('can_manage_rules') and permissions.get('can_decide')
            and permissions.get('role') == 'administrator'
            and zones.get('revision') and zones.get('network_state') == 'ready'
            and not any(a['flags'] & 0x48 for a in zones['network']['addresses']))


def ready(api, process, log):
    until = time.monotonic() + 12
    last = {}
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError(log.read_text()[-4000:])
        try:
            state = api()
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(.05)
            continue
        zones = state.get('network_zones') or {}
        snapshot = dict(generation=state.get('generation'), mode=state.get('mode'),
                        enforcement=state.get('enforcement', {}).get('state'),
                        permissions=state.get('permissions'), readonly=state.get('read_only'),
                        revision=zones.get('revision'), network=zones.get('network_state'))
        if writable(state):
            return state
        if snapshot != last:
            report('await-controller', **snapshot)
            last = snapshot
        time.sleep(.05)
    raise RuntimeError(f"Controller never became writable with ready network: {last}")


def documents(rules):
    indexed = {r['id']: r for r in rules}
    assert len(indexed) == len(rules), 'duplicate rule ID'
    return indexed


def edit_witness(state, generation, rule):
    """Wait for an exclusive listener before review. Only the daemon authorizes."""
    pin = rule['filter']['process']
    assert state['generation'] == generation == pin['session']
    assert writable(state)
    assert documents(state['rules'])[rule['id']] == rule
    key = f"{pin['pid']}:{pin['start_ticks']}"
    activity = state['activity']
    process = activity['processes'].get(key)
    if not process:
        return None
    for field in ('pid', 'start_ticks', 'uid', 'boot_id', 'netns', 'pidns', 'mountns', 'executable'):
        assert process[field] == pin[field], (field, process, pin)
    assert process['executable_revision'] == pin['revision']
    assert process['application']['key'] == rule['filter']['application']
    for row in activity['rows']:
        sock = row['socket']
        if (row['ownership_category'] == 'visible-holder' and row['owners'] == [key]
                and sock['protocol'] == 'tcp' and sock['state'] == 10
                and sock['inode'] and sock['cookie'] and sock['netns'] == pin['netns']):
            return dict(owner=key, row=row['id'], socket=sock, generation=generation,
                        revision=state['network_zones']['revision'], pin=pin)
    return None


def history(api, generation):
    reply = api('decision-log', decision_query={'limit': 100})
    assert reply['generation'] == generation and not reply.get('error'), reply.get('error')
    return reply['decision_log'].get('records') or []


def probe(api, wait, count, send, direction, protocol, v6, pid, port, allowed, rule, *, settle=None):
    """Match one new live decision and its log entry. Neither proves receipt."""
    initial = api()
    generation = initial['generation']
    revision = initial['network_zones']['revision']
    assert writable(initial), (generation, revision, initial.get('permissions'))
    old_ids = {e['id'] for e in initial.get('events') or []}
    before = count()
    source = send()
    def observed():
        state = api()
        assert state['generation'] == generation
        current = state['network_zones']['revision']
        assert current == revision, ('unexpected revision change', revision, current)
        for event in state.get('events') or []:
            flow = event['flow']
            if event['id'] in old_ids or flow['direction'] != direction or flow['protocol'] != protocol:
                continue
            if not flow['local'].startswith('[fd79::1]:' if v6 else '10.79.0.1:'):
                continue
            endpoint = flow['local' if direction == 'incoming' else 'remote']
            if not endpoint.endswith(':' + str(port)):
                continue
            if direction == 'outgoing' and flow['remote'] != (
                    '[fd79::2]:' if v6 else '10.79.0.2:') + str(port):
                continue
            if source and not flow['remote'].endswith(':' + str(source)):
                continue
            owners = event['attribution'].get('owners') or []
            if not any(o['pid'] == pid for o in owners):
                continue
            assert event['state'] == ('allowed' if allowed else 'blocked'), event
            if rule is not None:
                assert event['rule'] == rule['id'], (event, rule)
            return event
    # Inspect the live list while the client still owns the socket. A SYN
    # retry can update that list. Pin the first matching ID for the log.
    live = None
    try:
        live = wait(observed)
    finally:
        try:
            if live is None:
                current = api()
                report('unmatched', generation=generation, revision=revision, pid=pid,
                       before=before, after=count(), port=port, protocol=protocol,
                       events=current.get('events'), history=history(api, generation)[:12])
        finally:
            if settle:
                settle()
    if allowed:
        wait(lambda: count() >= before + 1)
    else:
        # Preserve the original negative receiver observation window.
        time.sleep(.4)
    want = before + int(allowed)
    report('receipt', direction=direction, protocol=protocol, v6=v6, pid=pid,
           port=port, source=source, expected=want, before=before, after=count())
    assert count() == want, (pid, port, 'unexpected delivery count', before, count())

    latest = api()
    assert latest['generation'] == generation
    assert latest['network_zones']['revision'] == revision
    # A cached decision can have left the live list by the time the
    # client closes. Keep the second observation separate from its log.
    same = [dict(id=e['id'], state=e['state'], rule=e.get('rule'),
                 owners=[o['pid'] for o in e['attribution'].get('owners') or []])
            for e in latest.get('events') or []
            if all(e['flow'][k] == live['flow'][k]
                   for k in ('direction', 'protocol', 'remote', 'local'))]
    report('post-settle', event=live['id'], listed=any(e['id'] == live['id'] for e in same),
           local=live['flow']['local'], remote=live['flow']['remote'], same_tuple=same)

    def final():
        return next((r for r in history(api, generation) if r.get('request_id') == live['id']
                     and r['kind'] == 'final'), None)
    row = wait(final)
    assert row['generation'] == generation
    assert row['flow']['family'] == ('ipv6' if v6 else 'ipv4')
    for field in ('direction', 'protocol', 'remote', 'local'):
        assert row['flow'][field] == live['flow'][field], row
    assert row['flow']['network_scope']['revision'] == revision
    decision = row['decision']
    assert decision['source'] == 'rule' and decision['rule']['id'] == live['rule'], row
    if rule is not None:
        assert decision['rule']['version'] == str(rule['version']), row
    assert decision['action'] == ('allow' if allowed else 'block'), row
    assert row['verdict']['state'] == ('accept_submitted' if allowed else 'drop_submitted'), row
    assert count() == want, 'late or duplicate delivery'
    report('final', sequence=row['sequence'], generation=generation, revision=revision,
           endpoints=[row['flow'][k] for k in ('local', 'remote')], event=live['id'],
           rule=live['rule'], version=decision['rule']['version'], verdict=row['verdict']['state'])
    return row


def verify_eviction(api, wait, cmd, row, count):
    """An ordinary cached Block is invalidated on zone refresh. History stays."""
    generation = row['generation']
    revision = row['flow']['network_scope']['revision']
    before = count()
    address = '192.0.2.21/32'
    cmd('ip', 'addr', 'add', address, 'dev', 'fghost')
    def refreshed():
        state = api()
        assert state['generation'] == generation
        zones = state['network_zones']
        if (writable(state) and zones['revision'] != revision and
                any(a['prefix'] == address for a in zones['network']['addresses'])):
            return state
    current = wait(refreshed)
    assert not any(e['id'] == row['request_id'] for e in current.get('events') or [])
    assert row in history(api, generation)
    assert count() == before
    report('eviction', request=row['request_id'], old=revision,
           new=current['network_zones']['revision'], unchanged=before)
