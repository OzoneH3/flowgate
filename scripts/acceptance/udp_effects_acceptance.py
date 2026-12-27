"""Private process-rule lab only. Verify UDP decisions with two real receivers."""
from datetime import datetime
import json
import time


def check(g):
    api, wait, lab = g['api'], g['wait'], g['lab']
    ask, children = g['ask'], g['children']
    gen = g['generation']
    revision = api()['network_zones']['revision']
    clock = datetime.fromisoformat
    rules = {}
    requests = []
    markers = g['RUN'] / 'udp-markers.jsonl'
    receipts = g['RUN'] / 'peer-received.log'

    def state():
        s = api()
        assert lab.writable(s) and s['generation'] == gen, s.get('permissions')
        assert s['network_zones']['revision'] == revision
        assert lab.documents(s.get('rules') or []) == rules, s.get('rules')
        return s

    def retained(n):
        def sample():
            sessions = [q for q in state()['queue_health']['sessions'] if not q.get('stopped_at')]
            assert sessions
            counts = {q['generation']: q['gauges']['retained_packets'] for q in sessions}
            return counts if sum(counts.values()) == n else None
        return wait(sample, 2)

    def history():
        return lab.history(api, gen)

    def pending(name, direction, local, remote, rule=None):
        def find():
            return next((e for e in state().get('events') or []
                         if e['state'] == 'awaiting-decision' and e['flow']['local'] == local
                         and e['flow']['remote'] == remote), None)
        ev = wait(find, 5)
        flow, attr = ev['flow'], ev['attribution']
        assert flow['direction'] == direction and flow['protocol'] == 'udp', flow
        assert flow['network_scope']['revision'] == revision, flow
        assert [o['pid'] for o in attr['owners']] == [g['infos'][name]['pid']], attr
        app = attr['application']
        assert app['key'] and app['revision']
        assert ev['id'] not in requests
        requests.append(ev['id'])
        assert (clock(ev['deadline']) - clock(ev['first_seen'])).total_seconds() == 4, ev
        effects = ev['decision_effects']
        assert effects['once_window_seconds'] == 30 and effects['allow_once'] == 'recheck', effects
        assert effects['block_once'] == ('discard_may_reprompt' if rule else 'discard'), effects
        assert effects['block_remember'] == 'discard' and effects['allow_remember'] == 'recheck'
        if rule:
            assert ev['rule'] == ev['ask_rule']['id'] == rule['id']
            assert ev['ask_rule']['version'] == rule['version']
            assert (app['key'], app['revision']) == (rule['filter']['application'], rule['filter']['revision'])
        else:
            assert ev['rule'] == 'default-ask' and not ev.get('ask_rule'), ev
        held = retained(1)
        row, = wait(lambda: [r for r in history() if r.get('request_id') == ev['id']], 2)
        assert row['kind'] == 'pending' and row['verdict']['state'] == 'held', row
        assert row['decision']['source'] == ('rule_ask' if rule else 'default_ask'), row
        if rule:
            assert row['decision']['rule']['id'] == rule['id']
            assert row['decision']['rule']['version'] == str(rule['version'])
        s = state()
        assert clock(s['server_time']) < clock(ev['deadline'])
        lab.report('udp-held', request=ev['id'], generation=gen, flow=flow, effects=effects,
                   first_seen=ev['first_seen'], deadline=ev['deadline'], server_time=s['server_time'],
                   permissions=s['permissions'], retained=held, pending=row)
        return ev

    def final(ev, action, timeout=False):
        drained = retained(0)
        rows = wait(lambda: [r for r in history() if r.get('request_id') == ev['id']
                             and r['kind'] == 'final'], 2)
        row, = rows
        for r in [r for r in history() if r.get('request_id') == ev['id']]:
            assert r['principal_uid'] == 0 and r['generation'] == gen, r
            assert all(r['application'][k] == ev['attribution']['application'][k] for k in ('key', 'revision'))
            assert all(r['flow'][k] == ev['flow'][k] for k in ('local', 'remote', 'direction', 'protocol'))
            assert r['flow']['network_scope']['revision'] == revision
        d = row['decision']
        assert d['action'] == action and row['verdict']['state'] == 'deferred', row
        if timeout:
            assert clock(row['time']) >= clock(ev['deadline'])
            assert d['source'] == 'timeout' and 'decided_by_uid' not in d, row
        else:
            assert d['source'] == 'user' and d['scope'] == 'once' and d['decided_by_uid'] == 0, row
        lab.report('udp-disposition', final=row, retained=drained, server_time=state()['server_time'])

    def once(ev, action):
        r = api('decide', generation=gen, id=ev['id'], action=action, scope='once')
        assert r['generation'] == gen and not r.get('error'), r
        assert not r.get('saved_rule') and not r.get('settled')
        v = r['decision']
        assert v['id'] == ev['id'] and v['flow'] == ev['flow'], v
        assert v['state'] == {'allow': 'allowed', 'block': 'blocked'}[action]
        assert v['rule'] == 'once:' + ev['id']
        lab.report('udp-once', request=v['id'], action=action, state=v['state'],
                   grant_deadline=v['deadline'], flow=v['flow'])
        final(ev, action)
        return v

    def preview(ev):
        q = dict(generation=gen, id=ev['id'], action='allow', scope='persistent',
                 network_zone='any', zone_revision=revision,
                 remember=dict(address=True, port=True, protocol=True, process=False))
        r = api('decision-preview', **q)
        assert not r.get('error'), r
        p = r['decision_preview']
        assert p['generation'] == gen and p['event_id'] == ev['id']
        assert all(p[k] == q[k] for k in ('action', 'scope', 'network_zone', 'zone_revision', 'remember'))
        assert p['expires_at'] == ev['deadline'] and p['replaces'] is None, p
        assert p['rule']['action'] == 'allow' and p['rule']['filter'] == ev['remembered_filter'], p
        lab.report('udp-preview', request=q, proposed=p['rule'], expires=p['expires_at'])
        return dict(q, preview_token=p['token'])

    def refused(q, ev, expired):
        before = state()
        assert (clock(before['server_time']) >= clock(ev['deadline'])) == expired
        original = history()
        peer()
        r = api('decide', **q)
        # A published snapshot prunes elapsed tokens. A live review resolved
        # on another connection instead keeps a stale-decision tombstone.
        expected = 'preview_missing' if expired else 'stale_decision'
        lab.report('udp-review-refused', request=q['id'], generation=gen, revision=revision,
                   server_time=before['server_time'], code=r.get('error_code'), rules=list(rules))
        assert r['generation'] == gen and r.get('error') and r.get('error_code') == expected, r
        assert not any(r.get(k) for k in ('decision', 'saved_rule', 'settled', 'replayed')), r
        assert history() == original
        after = state()
        peer()
        lab.report('udp-unmodified', request=q['id'], revision=revision,
                   rules_before=before['rules'], rules_after=after['rules'],
                   records=len(original), server_time=after['server_time'])

    def peer(expected=None):
        rows = [json.loads(row) for row in markers.read_text().splitlines()] if markers.exists() else []
        lines = receipts.read_text().splitlines() if receipts.exists() else []
        if expected is None:
            assert rows == lines == [], (rows, lines)
        else:
            row, = rows
            assert row['payload'] == expected['marker']
            assert '%s:%d' % tuple(row['remote']) == expected['local']
            assert '%s:%d' % tuple(row['local']) == expected['remote']
            assert lines == ["udp ('10.79.0.2', 43001)"], lines
        lab.report('udp-peer', markers=rows, receipts=lines)

    def send(name, marker, previous=None):
        sent = ask(children[name], 'mark', marker=marker)
        assert sent['marker'] == marker and sent['remote'] == '10.79.0.2:43001'
        if previous:
            assert sent['local'] == previous['local']
        lab.report('udp-send', sent=sent, server_time=state()['server_time'])
        return sent

    assert not state().get('rules')
    # Keep a real, unrelated-direction rule in inventory during both
    # refused saves. Only requests to the listening socket should use it.
    draft = dict(target_scope='application', direction='incoming', protocol='*', action='ask',
                 remote_address='*', local_port=0, remote_port=0, disabled=False, application_policy=True,
                 expires='0001-01-01T00:00:00Z')
    pv = api('observed-rule-preview', generation=gen, observed_target=g['target']('alpha'),
             observed_draft=draft)
    assert not pv.get('error'), pv
    sv = api('observed-rule-save', generation=gen, preview_token=pv['observed_preview']['token'],
             observed_draft=draft)
    assert not sv.get('error'), sv
    rule = sv['saved_rule']
    assert rule['action'] == 'ask' and rule['version'] == 1
    assert rule['filter']['direction'] == 'incoming' and rule['filter']['protocol'] == '*'
    rules[rule['id']] = rule
    state()

    peer()
    blocked = send('beta', 'denied-original')
    ev = pending('beta', 'outgoing', blocked['local'], blocked['remote'])
    review = preview(ev)
    peer()
    # api() opens a fresh AF_UNIX client connection for every operation.
    denial = once(ev, 'block')
    assert clock(state()['server_time']) < clock(ev['deadline'])
    refused(review, ev, False)
    for marker in ('denied-second', 'denied-third'):
        send('beta', marker, blocked)
        time.sleep(.45)
        peer()
        assert clock(state()['server_time']) < clock(denial['deadline'])
        retained(0)

    expiring = send('alpha', 'expired-original')
    ev = pending('alpha', 'outgoing', expiring['local'], expiring['remote'])
    review = preview(ev)
    peer()

    def elapsed():
        s = state()
        return any(v['id'] == ev['id'] and v['state'] == 'expired' for v in s['events']) and (
            clock(s['server_time']) >= clock(ev['deadline']))
    wait(elapsed, 7)
    final(ev, 'block', timeout=True)
    refused(review, ev, True)
    peer()

    fresh = send('alpha', 'approved-retry', expiring)
    retry = pending('alpha', 'outgoing', fresh['local'], fresh['remote'])
    peer()
    once(retry, 'allow')
    wait(lambda: receipts.exists() and receipts.stat().st_size, 3)
    peer(fresh)

    port = g['infos']['alpha']['ports']['udp4']
    source_port = 46123
    pair = ['10.79.0.1:%d' % port, '10.79.0.2:%d' % source_port]

    def receiver(n):
        actual = ask(children['alpha'], 'last-udp')
        lab.report('udp-receiver', received=actual, expected=n, server_time=state()['server_time'])
        assert actual['count'] == n, actual
        assert actual['endpoints'] == (pair if n else ['', '']), actual

    def incoming():
        sent = g['remote']('udp', port=port, source_address='10.79.0.2', source_port=source_port)
        assert sent['ok'] and sent['source'] == ['10.79.0.2', source_port], sent
        lab.report('udp-incoming', sent=sent, endpoints=pair)
        v = pending('alpha', 'incoming', *pair, rule)
        receiver(0)
        return v

    receiver(0)
    original = incoming()
    dropped = once(original, 'block')
    time.sleep(.65)
    receiver(0)
    again = incoming()
    assert clock(again['first_seen']) < clock(dropped['deadline'])
    once(again, 'allow')
    wait(lambda: ask(children['alpha'], 'last-udp')['count'] > 0, 3)
    time.sleep(.65)
    receiver(1)
    peer(fresh)
    for kind in ('pending', 'final'):
        rows = [r for r in history() if r['kind'] == kind]
        assert sorted(r['request_id'] for r in rows) == sorted(requests), rows
    assert not [e for e in state()['events'] if e['state'] == 'awaiting-decision']
    retained(0)
    g['log']('PASS UDP outgoing Block Once, stale and expired reviews, approved retry, '
             'incoming whole-application Ask Block Once then same-source re-prompt and receipt')
