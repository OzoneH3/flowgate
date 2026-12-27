"""Local (same-host) connection pairs: acceptance with real private receivers.

Imported only by scripts/acceptance/process-rules-isolated.py --local-pair inside
scripts/lab.sh (private network namespace, profile both: outgoing AND
incoming interception). A native fixture instance renamed "cupsd-sim" listens
on 127.0.0.1/::1 (and the existing fixtures on the lab's own address
10.79.0.1); other fixture instances and two SIMULATED Proton launches
(scripts/acceptance/provenance-sim; native fixture images at Proton-like paths, not real
Wine) connect to it. Same primary API as Electron. Never touches the host.
"""
import json, os, shutil, signal, subprocess, time

SIM_RUNTIME = 'dwproton-sim-11.0-4'


def check(g):
    api, wait, log, RUN, ask, infos, children, NATIVE, ROOT = [g[k] for k in ('api', 'wait', 'log', 'RUN', 'ask', 'infos', 'children', 'NATIVE', 'ROOT')]
    gen = lambda: api()['generation']
    report = g['lab'].report
    out = {}

    def save(name, v):
        (RUN / name).write_text(json.dumps(v, indent=2) + '\n'); out[name] = v

    def events(): return api().get('events', [])
    def event(i): return next((v for v in events() if v['id'] == i), None)
    def owned(v, pid): return any(o['pid'] == pid for o in v['attribution'].get('owners') or [])

    def outgoing_from(pid, known, port):
        return wait(lambda: next((v for v in events() if v['id'] not in known and v['flow']['direction'] == 'outgoing'
                                  and owned(v, pid) and v['flow']['remote'].endswith(':%d' % port)), None), 8)

    def incoming_for(local, remote, seconds=8, required=True):
        until = time.monotonic() + seconds
        while True:
            match = next((v for v in events() if v['flow']['direction'] == 'incoming'
                          and v['flow']['local'] == local and v['flow']['remote'] == remote), None)
            if match or time.monotonic() >= until:
                assert match or not required, ('missing reversed tuple',local,remote)
                return match
            time.sleep(.05)

    def no_incoming(local, remote, seconds=1.0):
        time.sleep(seconds)
        return not any(v['flow']['direction'] == 'incoming' and v['flow']['local'] == local and v['flow']['remote'] == remote for v in events())

    def send(child, pid, proto, host, port, v6=False, **kw):
        known = {v['id'] for v in events()}
        ask(child, 'send', protocol=proto, v6=v6, host=host, port=port, **kw)
        v = outgoing_from(pid, known, port)
        check_ask(v, host)
        return v

    def received(key): return ask(server, 'counts')['counts'].get(key, 0)

    def delivered(key, before, seconds=5):
        until = time.monotonic() + seconds
        while True:
            after = received(key)
            if after != before or time.monotonic() >= until:
                report('pair-receipt', transport=key, before=before, after=after, port=ports[key])
                assert after in (before, before+1), (key, before, after)
                return after == before+1
            time.sleep(.05)

    def decide(ev, action, scope='once'): return api('decide', generation=gen(), id=ev['id'], action=action, scope=scope)
    def pair(ids, action, scope='once'):
        r=api('decide-pair', generation=gen(), event_ids=ids, action=action, scope=scope)
        p=r.get('pair') or {}
        admission=p.get('incoming_admission') or {}
        report('pair-decision', ids=ids, action=action, scope=scope, error=r.get('error_code'),
               states=[v['state'] for v in p.get('events',[])], admission=admission.get('outcome'),
               configured_rule=admission.get('configured_rule'))
        return r
    def rules(): return sorted(json.dumps(r, sort_keys=True) for r in api().get('rules') or [])

    first = api()
    assert rules() == [], 'requires an empty private policy'
    assert 'local-pair-v1' in first['capabilities'], first['capabilities']
    assert first['enforcement']['profile'] == 'both', first['enforcement']

    # Server: the native fixture renamed cupsd-sim, bound to loopback only.
    exe = str(RUN / 'cupsd-sim'); shutil.copy2(NATIVE, exe)
    server = subprocess.Popen([exe, '46000', '127.0.0.1', '::1'], env=dict(os.environ, FLOWGATE_FIXTURE_TIMEOUT_SECONDS='10'),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=(RUN / 'cupsd-sim.log').open('w'), text=True)
    sinfo = json.loads(server.stdout.readline()); spid = sinfo['pid']; ports = sinfo['ports']
    alpha, apid = children['alpha'], infos['alpha']['pid']
    beta, bpid = children['beta'], infos['beta']['pid']
    log('PASS capability local-pair-v1; profile both; cupsd-sim PID %d listens on 127.0.0.1/::1 TCP %d/%d UDP %d/%d'
        % (spid, ports['tcp4'], ports['tcp6'], ports['udp4'], ports['udp6']))

    def server_target():
        def find():
            s = api()['activity']
            for row in sorted(s.get('rows') or [], key=lambda r: 0 if r['socket']['protocol'] == 'tcp' and r['socket']['state'] == 10 else 1):
                for oid in row['owners']:
                    if s['processes'][oid]['pid'] == spid and len(row['owners']) == 1 and row['ownership_category'] == 'visible-holder':
                        return dict(row_id=row['id'], process_id=oid)
        return wait(find)
    def baseline(proto, host, v6):
        key = proto + ('6' if v6 else '4')
        known = {v['id'] for v in events()}
        before = received(key)
        ask(alpha, 'send', protocol=proto, host=host, v6=v6, port=ports[key], timeout_ms=3000)
        result = ask(alpha, 'settle')['last_send']
        after = received(key)
        endpoint = ('['+host+']' if v6 else host)+':'+str(ports[key])
        # Do not filter by PID. Default localhost Allow deliberately avoids
        # owner resolution and the explicit-pair path.
        def fresh():
            return next((v for v in events() if v['id'] not in known and v['flow']['direction']=='outgoing'
                         and v['flow']['protocol']==proto and v['flow']['remote']==endpoint),None)
        v = wait(fresh,3)
        attr = v['attribution']
        report('pair-baseline', address=host, transport=key, sender=result, before=before, after=after,
               rules=len(rules()), event=v['id'], rule=v['rule'], status=attr['status'],
               owner_count=len(attr.get('owners') or []), local_peer=v.get('local_peer'))
        assert result['status'] == 'received' and after == before + 1, (key, result)
        assert v['state']=='allowed' and v['rule']=='default-localhost-allow',v
        assert attr['status']=='localhost' and not attr.get('owners') and not v.get('local_peer'),v
        assert not any(v['id'] not in known and v['state']=='awaiting-decision' for v in events())
    for proto in ('tcp', 'udp'):
        baseline(proto, '127.0.0.1', False)
        baseline(proto, '::1', True)
    broad = dict(target_scope='application', direction='incoming', protocol='*', action='block',
                 remote_address='*', local_port=0, remote_port=0, disabled=False, application_policy=True,
                 expires='0001-01-01T00:00:00Z')
    pv = api('observed-rule-preview', generation=gen(), observed_target=server_target(), observed_draft=broad)
    assert not pv.get('error'), pv
    sv = api('observed-rule-save', generation=gen(), preview_token=pv['observed_preview']['token'], observed_draft=broad)
    assert not sv.get('error') and sv['saved_rule']['filter']['remote_address'] == '*', sv
    baseline('tcp', '127.0.0.1', False)
    baseline('udp', '::1', True)
    g['delete'](sv['saved_rule'])
    assert not rules()
    log('PASS default localhost TCP and UDP delivered for IPv4 and IPv6. A wildcard application Block left localhost unchanged')
    # The same application Block now names the actual local address.
    # Prove direct denial before any pair policy is introduced.
    exact = dict(broad,application_policy=False,remote_address='127.0.0.1')
    pv = api('observed-rule-preview',generation=gen(),observed_target=server_target(),observed_draft=exact)
    assert not pv.get('error'),pv
    sv = api('observed-rule-save',generation=gen(),preview_token=pv['observed_preview']['token'],observed_draft=exact)
    assert not sv.get('error'),sv
    block = sv['saved_rule']
    assert block['filter']['remote_address']=='127.0.0.1' and block['executable']==exe
    for proto in ('tcp','udp'):
        key=proto+'4'
        before=received(key)
        known={e['id'] for e in events()}
        ask(alpha,'send',protocol=proto,host='127.0.0.1',port=ports[key],timeout_ms=3000)
        denied=wait(lambda:next((e for e in events() if e['id'] not in known and e['flow']['direction']=='incoming'
                                and e['flow']['protocol']==proto and e['flow']['local']=='127.0.0.1:'+str(ports[key])),None))
        assert denied['state']=='blocked' and denied['rule']==block['id'] and owned(denied,spid),denied
        result=ask(alpha,'settle')['last_send']
        row=wait(lambda:next((r for r in g['lab'].history(api,gen())
                             if r['kind']=='final' and r.get('request_id')==denied['id']),None))
        report('pair-explicit-block',transport=key,rule=block['id'],event=denied['id'],sender=result,
               verdict=row['verdict']['state'],before=before,after=received(key))
        assert row['decision']['rule']['id']==block['id'] and row['verdict']['state']=='drop_submitted',row
        assert result['status']!='received' and received(key)==before,(key,result)
    g['delete'](block)
    assert not rules()
    baseline('tcp','127.0.0.1',False)
    # Explicit, address-scoped Ask on both sides creates real local prompts.
    # Built-in loopback and the configured private IPv4 range are Local.
    asks = {}
    for address in ('127.0.0.1', '::1', '10.79.0.1'):
        for direction in ('outgoing', 'incoming'):
            args = dict(generation=gen(), zone_revision=api()['network_zones']['revision'],
                        zone_target=dict(zone='local', scope='machine'),
                        observed_draft=dict(direction=direction, protocol='*', action='ask',
                                            remote_address=address, local_port=0, remote_port=0,
                                            disabled=False, expires='0001-01-01T00:00:00Z'))
            pv = api('zone-rule-preview', **args)
            assert not pv.get('error'), pv
            sv = api('zone-rule-save', preview_token=pv['zone_preview']['token'], **args)
            assert not sv.get('error'), sv
            rule = sv['saved_rule']
            assert rule['action']=='ask' and rule['filter']['remote_address']==address and rule['filter']['direction']==direction, rule
            asks[address,direction] = rule
    rules0 = rules()
    assert len(rules0)==len(asks)==6
    save('explicit-local-asks.json', list(asks.values()))
    def check_ask(v, address):
        assert v['state']=='awaiting-decision' and v['ask_rule']['id']==asks[address,v['flow']['direction']]['id'], v
    def stale(ids, code):
        result = pair(ids,'allow')
        assert result.get('error_code')==code, result
        assert rules()==rules0
    # 1. Matched pair (IPv6 loopback TCP, like rundll32.exe -> [::1]:631): one review, both sides.
    port = ports['tcp6']; before = received('tcp6')
    o = send(alpha, apid, 'tcp', '::1', port, v6=True, timeout_ms=12000)
    lp = o.get('local_peer') or {}
    assert o['state'] == 'awaiting-decision' and lp.get('state') == 'verified' and lp['role'] == 'server' and lp['owner']['pid'] == spid, lp
    assert lp['socket']['kind'] == 'listener' and lp['socket']['local'] == '[::1]:%d' % port, lp
    assert no_incoming('[::1]:%d' % port, o['flow']['local'], .5) and received('tcp6') == before, 'incoming side must wait behind the held SYN'
    invalid = api('decide-pair', generation='stale-'+gen(), event_ids=[o['id']], action='allow', scope='once')
    assert invalid.get('error_code') == 'generation_conflict', invalid
    assert event(o['id'])['state']=='awaiting-decision' and received('tcp6')==before
    r = pair([o['id']], 'allow'); save('pair-decision.json', r)
    assert not r.get('error'), r
    p = r['pair']; adm = p['incoming_admission']
    assert [e['state'] for e in p['events']] == ['allowed'] and adm['outcome'] == 'pair' and adm['server']['pid'] == spid and adm['action'] == 'allow', p
    i = incoming_for('[::1]:%d' % port, o['flow']['local']); save('pair-incoming-event.json', i)
    ip, op = i['local_peer'], event(o['id'])['local_peer']
    assert i['state'] == 'allowed' and ip['state'] == 'verified' and ip['role'] == 'client' and ip['owner']['pid'] == apid, i
    assert ip['correlated_event_id'] == o['id'] and op['correlated_event_id'] == i['id'], (ip, op)
    cookie = o['attribution']['sockets'][0]['cookie']
    assert ip['socket']['cookie'] == cookie and ip['socket']['local'] == o['flow']['local'] and ip['socket']['remote'] == o['flow']['remote'], (ip['socket'], cookie)
    assert i['attribution']['owners'][0]['pid'] == spid and i['attribution']['permission_target']['label'].startswith('cupsd-sim'), i['attribution']['permission_target']
    # Permission targets stay explicit per side: the incoming rule is for the server, the outgoing one for the client.
    assert not o['attribution']['permission_target']['label'].startswith('cupsd-sim') and o['attribution']['owners'][0]['pid'] == apid, o['attribution']['permission_target']
    assert delivered('tcp6', before), 'server did not receive after both sides were allowed'
    assert rules() == rules0, 'decide-pair Once Allow changed the rule list'
    stale([o['id'], i['id']], 'stale_decision')
    assert received('tcp6')==before+1
    log('PASS matched pair TCP %s -> [::1]:%d: outgoing names server cupsd-sim PID %d (listener); decide-pair Allow -> outgoing allowed + incoming admitted; incoming %s client PID %d cookie %s = outgoing socket; both reference each other; server received; rule list unchanged (%d rules)'
        % (o['flow']['local'], port, spid, i['id'][:8], apid, cookie, len(rules0)))

    # 2. One side at a time: server receives only when BOTH sides are allowed.
    port = ports['tcp4']; before = received('tcp4')
    o = send(alpha, apid, 'tcp', '127.0.0.1', port, timeout_ms=12000)
    assert not decide(o, 'allow').get('error')
    i = incoming_for('127.0.0.1:%d' % port, o['flow']['local'])
    assert i['state'] == 'awaiting-decision' and i['local_peer']['correlated_event_id'] == o['id'] and event(o['id'])['state'] == 'allowed', i
    check_ask(i, '127.0.0.1')
    stale([o['id']], 'pair_changed')
    assert event(i['id'])['state']=='awaiting-decision'
    time.sleep(.6); assert received('tcp4') == before, 'delivered with only the outgoing side allowed'
    r = pair([o['id'], i['id']], 'block'); save('pair-one-side-pending.json', r)
    assert not r.get('error') and [e['state'] for e in r['pair']['events']] == ['allowed', 'blocked'], r
    time.sleep(.8); assert received('tcp4') == before, 'delivered although the incoming side was denied'
    o2 = send(alpha, apid, 'tcp', '127.0.0.1', port, timeout_ms=12000)
    assert not decide(o2, 'allow').get('error')
    i2 = incoming_for('127.0.0.1:%d' % port, o2['flow']['local'])
    assert i2['state'] == 'awaiting-decision' and not delivered('tcp4', before, 0.6)
    assert not decide(i2, 'allow').get('error') and delivered('tcp4', before)
    log('PASS outgoing allowed alone: incoming %s stays pending and is shown as the pair (correlated), nothing delivered; decide-pair with one side decided returned both verdicts [allowed, blocked] and nothing was delivered; allowing the second side delivered' % i['id'][:8])

    # 3. Concurrent clients to the same server port; mismatched tuples never pair.
    port = ports['tcp4']; before = received('tcp4')
    oa = send(alpha, apid, 'tcp', '127.0.0.1', port, timeout_ms=12000)
    ob = send(beta, bpid, 'tcp', '127.0.0.1', port, timeout_ms=12000)
    assert oa['flow']['local'] != ob['flow']['local']
    r = pair([oa['id']], 'allow'); assert not r.get('error'), r
    ia = incoming_for('127.0.0.1:%d' % port, oa['flow']['local'])
    assert ia['state'] == 'allowed' and ia['local_peer']['owner']['pid'] == apid and ia['local_peer']['correlated_event_id'] == oa['id']
    assert delivered('tcp4', before); before = received('tcp4')
    assert event(ob['id'])['state'] == 'awaiting-decision' and no_incoming('127.0.0.1:%d' % port, ob['flow']['local'], .3)
    assert not decide(ob, 'allow').get('error')
    ib = incoming_for('127.0.0.1:%d' % port, ob['flow']['local']); save('concurrent-beta-incoming.json', ib)
    assert ib['state'] == 'awaiting-decision', ('pair admission of alpha leaked to beta', ib)
    assert ib['local_peer']['owner']['pid'] == bpid and ib['local_peer']['correlated_event_id'] == ob['id'] and ib['local_peer']['socket']['cookie'] != ia['local_peer']['socket']['cookie'], ib['local_peer']
    bad = pair([oa['id'], ib['id']], 'allow'); assert bad.get('error_code') == 'not_a_pair', bad
    assert event(ib['id'])['state'] == 'awaiting-decision'
    assert not decide(ib, 'block').get('error'); time.sleep(.6); assert received('tcp4') == before
    log('PASS two concurrent clients to 127.0.0.1:%d (alpha %s, beta %s): each incoming pairs only with its own client socket/PID; alpha pair admission did not answer beta; decide-pair across connections refused not_a_pair; beta denied -> not delivered'
        % (port, oa['flow']['local'], ob['flow']['local']))

    # 4. UDP connected peer (IPv4 and IPv6 loopback) and a non-loopback local address.
    for key, host, v6 in (('udp4', '127.0.0.1', False), ('udp6', '::1', True)):
        port = ports[key]; before = received(key)
        o = send(beta, bpid, 'udp', host, port, v6=v6, timeout_ms=8000)
        assert o['local_peer']['state'] == 'verified' and o['local_peer']['socket']['kind'] == 'bound' and o['local_peer']['owner']['pid'] == spid, o['local_peer']
        # This is an exact-address zone Ask. Its one retained datagram is
        # eligible for recheck. Do not retry or generalise to app-wide Ask.
        assert o['decision_effects']['allow_once']=='recheck' and received(key)==before, o
        r = pair([o['id']], 'allow'); assert not r.get('error'), r
        i = incoming_for(o['flow']['remote'], o['flow']['local'])
        assert i['state'] == 'allowed' and i['local_peer']['socket']['kind'] == 'client' and i['local_peer']['owner']['pid'] == bpid and i['local_peer']['correlated_event_id'] == o['id'], i
        assert delivered(key, before) and received(key)==before+1
    target = infos['alpha']['ports']['tcp4']  # alpha listens on the lab's own 10.79.0.1
    previous = ask(alpha, 'counts')['counts'].get('tcp4',0)
    o = send(beta, bpid, 'tcp', '10.79.0.1', target, timeout_ms=12000)
    assert o['local_peer']['state'] == 'verified' and o['local_peer']['owner']['pid'] == apid, o.get('local_peer')
    assert not pair([o['id']], 'allow').get('error')
    i = incoming_for('10.79.0.1:%d' % target, o['flow']['local'])
    assert i['state'] == 'allowed' and i['local_peer']['owner']['pid'] == bpid, i
    wait(lambda:ask(alpha, 'counts')['counts'].get('tcp4',0)==previous+1)
    log('PASS UDP connected client socket paired exactly on 127.0.0.1 and ::1 (bound receiver cupsd-sim, client beta) and delivered; non-loopback local address 10.79.0.1 (via lo) paired beta -> alpha')

    # 5. Short-lived client. With both directions intercepted the SYN is held at
    #    OUTPUT, so the client socket exists until the outgoing decision; a
    #    client that exits first ends its request and nothing reaches the server.
    port = ports['tcp4']; before = received('tcp4')
    py = subprocess.Popen(['python3', '-c', 'import socket,sys,time\ns=socket.socket();s.settimeout(30)\n'
                           'try:s.connect(("127.0.0.1",%d))\nexcept OSError:pass' % port])
    o = wait(lambda: next((v for v in events() if v['flow']['direction'] == 'outgoing' and owned(v, py.pid)), None), 8)
    py.kill(); py.wait(5)
    r = pair([o['id']], 'allow'); save('short-lived-refusal.json', r)
    assert r.get('error_code') in ('connection_ended','stale_decision'), r
    assert no_incoming('127.0.0.1:%d' % port, o['flow']['local'], .8) and received('tcp4') == before
    log('PASS short-lived client PID %d exited while its outgoing request was held: decide-pair refused (%s), no incoming request, nothing delivered. The incoming "Local client unknown" state cannot be reached with both directions intercepted; it is covered by real-socket unit tests (TestLocalPeerShortLivedClientUnknown) - SIMULATED here, not a receiver result'
        % (py.pid, r['error_code']))

    # A. Timberborn-like pair, Deny: one plain Deny click on the client's outgoing
    #    request to cupsd-sim answers the connection Once; no rule is created.
    port = ports['tcp4']; before = received('tcp4')
    o = send(alpha, apid, 'tcp', '127.0.0.1', port, timeout_ms=6000)
    assert o['state'] == 'awaiting-decision' and o['local_peer']['state'] == 'verified' and o['local_peer']['owner']['pid'] == spid, o.get('local_peer')
    assert rules() == rules0
    r = pair([o['id']], 'block'); save('pair-deny.json', r)
    assert not r.get('error'), r
    p = r['pair']; adm = p['incoming_admission']
    assert [e['state'] for e in p['events']] == ['blocked'] and adm['outcome'] == 'pair' and adm['action'] == 'block' and not adm.get('configured_rule'), p
    assert event(o['id'])['state'] == 'blocked'
    assert not delivered('tcp4', before, 1.5) and no_incoming('127.0.0.1:%d' % port, o['flow']['local'], .3), 'denied pair reached cupsd-sim'
    assert rules() == rules0 and len(rules0)==6, ('decide-pair Once Deny created a rule', api().get('rules'))
    log('PASS Timberborn-like pair Deny: decide-pair [outgoing %s] block once -> outgoing blocked, incoming admission block (outcome pair), no incoming request, nothing delivered at cupsd-sim; only explicit Ask rules remain (no new incoming rule)' % o['id'][:8])

    # B. An existing incoming rule for the server decides the incoming side; the pair
    #    Allow only answers the outgoing side and the reply says so.
    # Generic application policy is insufficient for localhost. Name the
    # actual address so this server Block wins over its incoming Ask.
    draft = dict(target_scope='application', direction='incoming', protocol='*', action='block', remote_address='127.0.0.1', local_port=0, remote_port=0,
                 disabled=False, expires='0001-01-01T00:00:00Z')
    pv = api('observed-rule-preview', generation=gen(), observed_target=server_target(), observed_draft=draft); assert not pv.get('error'), pv
    sv = api('observed-rule-save', generation=gen(), preview_token=pv['observed_preview']['token'], observed_draft=draft); assert not sv.get('error'), sv
    deny = sv['saved_rule']; save('cupsd-incoming-deny-rule.json', deny)
    assert deny['action'] == 'block' and deny['filter']['direction'] == 'incoming' and deny['executable'] == exe, deny
    port = ports['tcp4']; before = received('tcp4')
    o = send(alpha, apid, 'tcp', '127.0.0.1', port, timeout_ms=6000)
    assert o['state'] == 'awaiting-decision' and o['local_peer']['owner']['pid'] == spid, o
    r = pair([o['id']], 'allow'); save('pair-rule-conflict.json', r)
    assert not r.get('error'), r
    p = r['pair']; adm = p['incoming_admission']
    assert adm['outcome'] == 'rule' and adm['configured_action'] == 'block' and adm['configured_rule'] == deny['id'], adm
    assert deny['id'] in adm['sentence'] and 'denied' in adm['sentence'] and deny['id'] in p['sentence'], (adm['sentence'], p['sentence'])
    assert [e['state'] for e in p['events']] == ['allowed'] and event(o['id'])['state'] == 'allowed', p['events']
    assert not delivered('tcp4', before, 2), 'cupsd-sim received although its incoming Deny rule decides first'
    i = incoming_for('127.0.0.1:%d' % port, o['flow']['local'], 2, required=False)
    def denial_record():
        rows = api('decision-log',decision_query=dict(limit=80))['decision_log']['records']
        return next((row for row in rows if row['kind']=='final' and row['flow']['direction']=='incoming'
                     and row['flow']['local']==o['flow']['remote'] and row['flow']['remote']==o['flow']['local']
                     and row['decision']['action']=='block' and row['decision'].get('rule',{}).get('id')==deny['id']),None)
    record=wait(denial_record)
    save('pair-rule-conflict-record.json',record)
    report('pair-rule-conflict', rule=deny['id'], flow=record['flow'], verdict=record['verdict']['state'],
           request=record.get('request_id'), receiver_delta=received('tcp4')-before)
    if i is not None:
        save('pair-rule-conflict-incoming.json', i)
        assert i['state'] == 'blocked' and i['rule'] == deny['id'] and 'local pair' not in i['reason'], (i['state'], i['rule'], i['reason'])
    assert received('tcp4') == before
    ask(alpha, 'close')  # end the denied connection (its SYN retransmissions) before the rule goes away
    ask(alpha, 'settle')
    out_del = api('rule-delete', generation=gen(), id=deny['id'], expected_version=deny['version']); assert not out_del.get('error'), out_del
    assert rules() == rules0
    time.sleep(.5); before = received('tcp4')
    o2 = send(alpha, apid, 'tcp', '127.0.0.1', port, timeout_ms=12000)
    r2 = pair([o2['id']], 'allow'); assert not r2.get('error') and r2['pair']['incoming_admission']['outcome'] == 'pair', r2
    assert delivered('tcp4', before), 'fresh pair Allow did not deliver after the Deny rule was deleted'
    i2 = incoming_for('127.0.0.1:%d' % port, o2['flow']['local']); assert i2['state'] == 'allowed' and i2['local_peer']['correlated_event_id'] == o2['id'], i2
    log('PASS existing incoming Deny rule %s (cupsd-sim, exact localhost scope): decide-pair Allow -> outgoing allowed, incoming_admission outcome rule / configured_action block / configured_rule = rule id, sentence "%s"; incoming %s; cupsd-sim received nothing; rule deleted at version %d -> fresh pair Allow delivered (outcome pair)'
        % (deny['id'], p['sentence'], ('listed %s blocked by the rule' % i['id'][:8]) if i else 'not listed', deny['version']))

    # 6. Two simulated Proton launches: helpers (rundll32.exe, different prefixes)
    #    connect to cupsd-sim on [::1]; the incoming side names each game.
    sim = RUN / 'sim'; rt = sim / 'compat' / SIM_RUNTIME; win = rt / 'files/lib/wine/x86_64-windows'
    win.mkdir(parents=True); (sim / 'bin').mkdir()
    for name, dest in [('umu-run', sim / 'bin/umu-run'), ('pv-adverb', sim / 'bin/pv-adverb'), ('proton', rt / 'proton')]:
        shutil.copy2(ROOT / 'scripts/acceptance/provenance-sim' / name, dest)
    shutil.copy2(NATIVE, win / 'rundll32.exe')
    launches = []

    def launch(label, base, prefix=None):
        # prefix: share another launch's Wine prefix directory (same prefix => same helper rule identity).
        d = sim / 'games' / label; d.mkdir(parents=True); game = d / ('Game%s.exe' % label.upper()); shutil.copy2(NATIVE, game)
        pfx = sim / ('pfx-' + (prefix or label)); pfx.mkdir(exist_ok=True)
        logp = str(sim / label)
        env = dict(os.environ, WINEPREFIX=str(pfx) + '/', PROTONPATH=str(rt), FLOWGATE_SIM_LOG=logp,
                   FLOWGATE_SIM_GAME_PORT=str(base), FLOWGATE_SIM_HELPER_PORT=str(base + 10), FLOWGATE_FIXTURE_TIMEOUT_SECONDS='10',
                   SteamAppId='0', UMU_ID='umu-sim-' + label)
        umu = subprocess.Popen(['python3', str(sim / 'bin/umu-run'), game.name], cwd=d, env=env, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=(RUN / ('sim-%s.log' % label)).open('a'), text=True)
        helper = json.loads(umu.stdout.readline())
        h = dict(label=label, umu=umu, log=logp, helper=helper, game=game); launches.append(h); return h

    A, B = launch('a', 45200), launch('b', 45300)
    port = ports['tcp6']; results = []
    helper_keys = set()
    prefixes = set()
    for h in (A, B):
        before = received('tcp6'); known = {v['id'] for v in events()}
        h['umu'].stdin.write(json.dumps(dict(op='send', protocol='tcp', v6=True, host='::1', port=port, timeout_ms=12000)) + '\n'); h['umu'].stdin.flush()
        json.loads(h['umu'].stdout.readline())
        o = outgoing_from(h['helper']['pid'], known, port)
        check_ask(o,'::1')
        assert received('tcp6') == before, 'earlier decision transferred across launches'
        r = pair([o['id']], 'allow'); assert not r.get('error'), r
        i = incoming_for('[::1]:%d' % port, o['flow']['local']); save('proton-%s-incoming.json' % h['label'], i)
        c = i['local_peer']; prov = c['owner'].get('provenance') or {}
        assert c['state'] == 'verified' and c['owner']['pid'] == h['helper']['pid'] and c['correlated_event_id'] == o['id'], c
        assert c['owner']['application']['name'] == 'rundll32.exe' and c['owner']['application']['kind'] == 'native', c['owner']['application']
        assert prov.get('evidence') == 'verified' and prov['role'] == 'helper' and prov['launch']['game']['name'] == h['game'].name, prov
        assert i['attribution']['owners'][0]['pid'] == spid and delivered('tcp6', before)
        # The fixture is a native binary. A wine-named directory and
        # launcher environment carry no Wine permission authority.
        assert not c['owner']['application'].get('prefix')
        assert prov['launch']['prefix'].rstrip('/').endswith('/pfx-'+h['label'])
        assert prov['launch']['prefix_id']
        prefixes.add(prov['launch']['prefix_id'])
        helper_keys.add(c['owner']['application']['key'])
        results.append((h['label'], c['owner']['pid'], prov['group'], prov['launch']['game']['name'], c['socket']['local']))
    assert results[0][2] != results[1][2] and len(prefixes)==2 and len(helper_keys)==1
    report('pair-native-simulation',helper_keys=sorted(helper_keys),launch_prefixes=sorted(prefixes),
           helper_pids=[r[1] for r in results])
    log('PASS SIMULATION two Proton launches -> cupsd-sim [::1]:%d: %s' % (port, '; '.join(
        'game %s helper rundll32.exe PID %d (group %s) from %s' % (g, pid, grp, src) for _, pid, grp, g, src in results)))

    # C. Simulate C in launch A's prefix. The shared native helper keeps
    #    the same target across launches. A pair decision
    #    for A's connection never answers C's request.
    C = launch('c', 45400, prefix='a')
    port = ports['tcp6']; before = received('tcp6'); pend = {}
    for h in (A, C):
        known = {v['id'] for v in events()}
        h['umu'].stdin.write(json.dumps(dict(op='send', protocol='tcp', v6=True, host='::1', port=port, timeout_ms=15000)) + '\n'); h['umu'].stdin.flush()
        json.loads(h['umu'].stdout.readline())
        pend[h['label']] = outgoing_from(h['helper']['pid'], known, port)
    targets = {}
    for h in (A, C):
        o = event(pend[h['label']]['id']); save('shared-prefix-%s-outgoing.json' % h['label'], o)
        t = o['attribution']['permission_target']; prov = o['attribution'].get('provenance') or {}
        assert o['state'] == 'awaiting-decision' and o['local_peer']['owner']['pid'] == spid, o
        check_ask(o,'::1')
        assert t['kind']=='helper' and 'every process running rundll32.exe' in t['label'],t
        assert 'in any launch or prefix' in t['shared_with_note'] and not t.get('prefix'), t
        assert o['attribution']['application']['kind']=='native' and o['attribution']['application']['key'] in helper_keys
        note = t.get('shared_with_note') or ''
        assert 'not only ' in note and h['game'].name in note.split('not only ', 1)[1], (h['game'].name, note)
        assert prov.get('evidence') == 'verified' and prov['role'] == 'helper' and prov['launch']['game']['name'] == h['game'].name, prov
        assert prov['launch']['prefix'].rstrip('/').endswith('/pfx-a'), prov
        targets[h['label']] = (t, prov)
    ta, tc = targets['a'][0], targets['c'][0]
    assert targets['a'][1]['launch']['prefix_id']==targets['c'][1]['launch']['prefix_id']
    assert ta['remember'] == tc['remember'] and ta['label'] == tc['label'], (ta['remember'], tc['remember'])
    assert targets['a'][1]['launch']['game']['name'] != targets['c'][1]['launch']['game']['name'] and targets['a'][1]['group'] != targets['c'][1]['group']
    oa, oc = pend['a'], pend['c']
    r = pair([oa['id']], 'allow'); save('shared-prefix-pair-a.json', r); assert not r.get('error'), r
    assert [e['id'] for e in r['pair']['events']] == [oa['id']], r['pair']['events']
    ia = incoming_for('[::1]:%d' % port, oa['flow']['local']); assert ia['state'] == 'allowed' and ia['local_peer']['owner']['pid'] == A['helper']['pid'], ia
    assert delivered('tcp6', before); time.sleep(1.0)
    assert event(oc['id'])['state'] == 'awaiting-decision', ('pair decision for game A answered game C', event(oc['id']))
    assert received('tcp6') == before + 1 and no_incoming('[::1]:%d' % port, oc['flow']['local'], .3), 'game C connection delivered before its decision'
    r = pair([oc['id']], 'allow'); assert not r.get('error'), r
    ic = incoming_for('[::1]:%d' % port, oc['flow']['local']); assert ic['state'] == 'allowed' and ic['local_peer']['owner']['pid'] == C['helper']['pid'], ic
    assert delivered('tcp6', before + 1)
    assert rules() == rules0
    log('PASS SIMULATION native helpers, shared launch prefix %s: games %s and %s, helpers rundll32.exe PID %d / %d -> cupsd-sim [::1]:%d; both permission_target kind helper, label "%s"; notes "...not only %s" / "...not only %s"; identical Remember "%s"; decide-pair for A answered only A (C stayed awaiting-decision, nothing delivered for it) until C was decided; rule list unchanged'
        % (targets['a'][1]['launch']['prefix'], A['game'].name, C['game'].name, A['helper']['pid'], C['helper']['pid'], port, ta['label'],
           targets['a'][1]['launch']['game']['name'], targets['c'][1]['launch']['game']['name'], ta['remember']))

    for h in launches:
        open(h['log'] + '-stop', 'w').close()
        if h['umu'].poll() is None:
            h['umu'].stdin.close(); h['umu'].wait(10)
    for rule in asks.values():
        g['delete'](rule)
    assert not rules(), 'pair decisions must not create persistent permissions'
    baseline('tcp','::1',True)
    server.terminate(); server.wait(5)
    (RUN / 'local-pair-result.json').write_text(json.dumps(dict(passed=True, host_actions=False, simulation='Proton launches are native fixtures at Proton-like paths'), indent=2) + '\n')
