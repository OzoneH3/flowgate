"""NetLimiter-style application Allow/Deny acceptance with real private receivers.

Driven through the same primary API the Electron setter uses. Private namespaces
only (scripts/lab.sh); never touches host policy.
"""
import ast,datetime,json,os,socket,sys,time
from pathlib import Path

def check(g):
    api,wait,log,target,infos,children,RUN,ask,remote=g['api'],g['wait'],g['log'],g['target'],g['infos'],g['children'],g['RUN'],g['ask'],g['remote']
    gen=lambda:api()['generation']
    peer_lines=lambda:((RUN/'peer-received.log').read_text().splitlines() if (RUN/'peer-received.log').exists() else [])
    def evidence(kind,**fields):
        g['lab'].report('app-policy-'+kind,**fields)
    def receipts(before,proto,host,port):
        rows=peer_lines()[before:]
        for row in rows:
            kind,endpoint=row.split(' ',1)
            assert kind==proto and ast.literal_eval(endpoint)[:2]==(host,port),rows
        return rows
    def send(name,proto,host,port,v6=False):
        """One outgoing attempt to an explicit fixture destination; returns delivered?"""
        before=len(peer_lines())
        ask(children[name],'send',protocol=proto,v6=v6,host=host,port=port)
        result=ask(children[name],'settle')['last_send']
        until=time.monotonic()+3
        while len(peer_lines())==before and time.monotonic()<until:
            time.sleep(.05)
        rows=receipts(before,proto,host,port)
        evidence('send',name=name,protocol=proto,host=host,port=port,sender=result,receiver=rows)
        assert len(rows)<=1 and (result['status']=='received')==bool(rows),(rows,result)
        return bool(rows)
    def events(name,state=None):
        pid=infos[name]['pid']
        return [v for v in api().get('events',[]) if any(o['pid']==pid for o in v['attribution']['owners']) and (state is None or v['state']==state)]
    def draft(direction,action,app_policy=True,**over):
        d=dict(target_scope='application',direction=direction,protocol='*',action=action,remote_address='*',local_port=0,remote_port=0,disabled=False,expires='0001-01-01T00:00:00Z')
        if app_policy:d['application_policy']=True
        d.update(over);return d
    def save(name,d):
        pv=api('observed-rule-preview',generation=gen(),observed_target=target(name),observed_draft=d);assert not pv.get('error'),pv
        sv=api('observed-rule-save',generation=gen(),preview_token=pv['observed_preview']['token'],observed_draft=d);assert not sv.get('error'),sv
        return pv['observed_preview'],sv['saved_rule']
    caps=api()['capabilities'];assert 'application-policy-v1' in caps and 'decision-remember-fields-v1' in caps,caps
    out={}
    # 1. A remembered single-destination rule (UDP 10.79.0.2:43001) exists first.
    _,scoped=save('alpha',draft('outgoing','allow',app_policy=False,protocol='udp',remote_address='10.79.0.2',remote_port=43001))
    assert send('alpha','udp','10.79.0.2',43001) and not send('alpha','tcp','10.79.0.3',44000),'scoped baseline'
    # 2. Application → Out → Allow: whole-application rule, never the scoped one.
    pv,app=save('alpha',draft('outgoing','allow'))
    f=app['filter'];assert pv['replaces'] is None and app['id']!=scoped['id'] and f['protocol']=='*' and f['remote_address']=='*' and not f.get('remote_port') and not f.get('network_zone'),app
    out['application_rule']=app
    # 3. Different destinations, ports, protocols and families deliver, without prompts.
    for proto,host,port,v6 in [('tcp','10.79.0.2',43000,False),('tcp','10.79.0.3',44000,False),('udp','10.79.0.3',44001,False),('udp','10.79.0.2',44001,False),('tcp','fd79::3',44000,True),('udp','fd79::2',43001,True)]:
        assert send('alpha',proto,host,port,v6),('application Allow did not deliver',proto,host,port)
    left=[(v['flow']['protocol'],v['flow']['remote'],v['state'],v.get('reason','')[:80]) for v in events('alpha','awaiting-decision')]
    assert not left,('prompts remained for an allowed application',left)
    log('PASS application Out Allow: TCP/UDP IPv4/6 to 2 destinations x 2 ports delivered, no prompts; scoped rule untouched')
    # 4. Another executable stays independently controlled; In stays separate.
    assert not send('other','tcp','10.79.0.2',43000),'other executable inherited the application Allow'
    wait(lambda:events('other','awaiting-decision') or events('other','blocked'))
    port=infos['alpha']['ports']['udp4'];before=ask(children['alpha'],'counts')['counts'].get('udp4',0)
    remote('udp',port=port,v6=False);time.sleep(.6)
    assert ask(children['alpha'],'counts')['counts'].get('udp4',0)==before,'Out Allow leaked into In'
    log('PASS other executable prompts/blocked; incoming to alpha not covered by Out Allow')
    # 5. A waiting request settles when the covering application policy is saved.
    prior={v['id'] for v in events('other')}
    before=len(peer_lines())
    ask(children['other'],'send',protocol='tcp',v6=False,host='10.79.0.3',port=43000)
    pending=wait(lambda:next((v for v in events('other','awaiting-decision')
                             if v['id'] not in prior and v['flow']['remote']=='10.79.0.3:43000'),None))
    assert len(peer_lines())==before
    _,other_allow=save('other',draft('outgoing','allow'))
    wait(lambda:len(peer_lines())>before,8)
    assert ask(children['other'],'settle')['last_send']['status']=='received'
    assert len(receipts(before,'tcp','10.79.0.3',43000))==1
    assert not events('other','awaiting-decision'),'obsolete prompt remained after application Allow'
    settled=[v for v in events('other') if v['state']=='allowed']
    assert settled and any(v['id']==pending['id'] and 're-evaluated after policy change' in v.get('reason','') for v in settled),settled
    log('PASS waiting request re-evaluated and delivered after application Allow; no obsolete prompt')
    # 6. Explicit overriding rule: scoped Deny wins at equal weight (NetLimiter: Deny before Allow).
    _,deny=save('alpha',draft('outgoing','block',app_policy=False,protocol='tcp',remote_address='10.79.0.3',remote_port=44000))
    assert not send('alpha','tcp','10.79.0.3',44000) and send('alpha','tcp','10.79.0.2',44000),'override'
    view=api('policy-view',generation=gen())['policy_view']
    a=[x for x in view['applications'] if x['identity']['key']==app['filter']['application']][0]['outgoing']
    assert a['application_rule']['id']==app['id'] and a['scoped_rules']==2 and a['configured']=='mixed',a
    out['policy_view_outgoing']=a
    # Scoped rules stay independently editable: disable the Deny and the destination delivers.
    r=api('rule-save',generation=gen(),id=deny['id'],expected_version=deny['version'],rule=dict(deny,disabled=True));assert not r.get('error'),r
    assert send('alpha','tcp','10.79.0.3',44000),'disabled scoped Deny still applied'
    log('PASS scoped Deny override (equal weight Deny-first), application/scoped separation in policy view, scoped rule edit')
    def logged(endpoint, action, rule, since):
        return next((row for row in api('decision-log',decision_query={'limit':80,'since':since})['decision_log']['records']
            if row['kind']=='final' and row['flow']['remote']==endpoint
            and row['decision']['action']==action and row['decision'].get('rule',{}).get('id')==rule),None)
    # Match an established socket in the fixture's network namespace to
    # a real descriptor in this process and the peer's reversed tuple.
    def endpoint(ip,port):
        return ('['+ip+']' if ':' in ip else ip)+':'+str(port)
    def stream(pid,host,port):
        root=Path('/proc')/str(pid)
        family=socket.AF_INET6 if ':' in host else socket.AF_INET
        path=root/'net'/('tcp6' if family==socket.AF_INET6 else 'tcp')
        def decode(value):
            addr,number=value.split(':')
            raw=b''.join(int(addr[i:i+8],16).to_bytes(4,byteorder=sys.byteorder)
                         for i in range(0,len(addr),8))
            return endpoint(socket.inet_ntop(family,raw),int(number,16))
        held=set()
        for fd in (root/'fd').iterdir():
            try: held.add(os.readlink(fd))
            except FileNotFoundError: pass
        rows=[line.split() for line in path.read_text().splitlines()[1:]]
        matches=[row for row in rows if row[3]=='01' and 'socket:['+row[9]+']' in held
                 and decode(row[2])==endpoint(host,port)]
        assert len(matches)<=1,matches
        if not matches:return None
        row=matches[0]
        return dict(inode=row[9],local=decode(row[1]),remote=decode(row[2]))
    def markers():
        return (RUN/'tcp-markers.jsonl').read_text().splitlines()
    def established(change,disconnect):
        port=43000
        # beta runs the same executable against an Internet-zone peer.
        # other runs a different executable against the exact Local service.
        streams={'alpha':('10.79.0.2',app)}
        if disconnect:
            streams.update(beta=('fd79::2',app),other=('10.79.0.2',other_allow))
            assert other_allow['filter']['application']!=app['filter']['application']
        before=len(peer_lines())
        offset=len(markers())
        since=datetime.datetime.now(datetime.timezone.utc).isoformat()
        started=time.monotonic()
        for name,(host,_) in streams.items():
            ask(children[name],'send',protocol='tcp',host=host,v6=':' in host,port=port,
                repeat=2,interval_ms=3000)
        wait(lambda:len(peer_lines())>=before+len(streams))
        def sockets():
            return {name:stream(infos[name]['pid'],host,port) for name,(host,_) in streams.items()}
        first=sockets()
        assert all(first.values()) and len({s['inode'] for s in first.values()})==len(streams),first
        assert len(peer_lines())==before+len(streams)
        edit_start=time.monotonic()
        blocker=change()
        edit_done=time.monotonic()
        assert blocker['priority']==app['priority'] and blocker['action']=='block'
        current=sockets()
        elapsed=time.monotonic()-started
        evidence('edit',before=first,after=current,rule=blocker['id'],priority=blocker['priority'],
                 elapsed=elapsed,edit_start=edit_start,edit_done=edit_done)
        assert elapsed<3 and len(peer_lines())==before+len(streams),('missed between-write interval',elapsed)
        assert current==(dict(first,alpha=None) if disconnect else first),(first,current,blocker)
        results={name:ask(children[name],'settle')['last_send'] for name in streams}
        expected=2*len(streams)-int(disconnect)
        wait(lambda:len(peer_lines())>=before+expected,5)
        rows=[json.loads(line) for line in markers()[offset:]]
        assert len(rows)==len(peer_lines())-before==expected,rows
        for name,(_,allowed) in streams.items():
            proof=first[name]
            delivered=[m for m in rows if endpoint(*m['local'][:2])==proof['remote']
                       and endpoint(*m['remote'][:2])==proof['local']]
            initial=wait(lambda:logged(proof['remote'],'allow',allowed['id'],since))
            assert initial['flow']['local']==proof['local'],(initial,proof)
            result=results[name]
            evidence('established',name=name,pid=infos[name]['pid'],flow=initial['flow'],
                     initial_allow=allowed['id'],new_block=blocker['id'],receiver=delivered,sender=result)
            assert all(m['payload']=='process-fixture' for m in delivered),delivered
            assert delivered and delivered[0]['t']<=edit_start
            if disconnect and name=='alpha':
                assert len(delivered)==1 and result['status']=='write-failed',(delivered,result)
                assert any(reason in result['error'].lower() for reason in
                           ('connection abort','connection reset','broken pipe')),result
            else:
                assert len(delivered)==2 and delivered[1]['t']>=edit_done and result['status']=='received',(delivered,result)
        return blocker
    # A machine Local Block loses to the application Allow. This stream
    # must survive. Also require the same winning policy on a fresh socket.
    zr=api()['network_zones']['revision']
    def machine_block():
        args=dict(generation=gen(),zone_revision=zr,zone_target=dict(zone='local',scope='machine'),
                  observed_draft=draft('outgoing','block',app_policy=False))
        del args['observed_draft']['target_scope']
        pv=api('zone-rule-preview',**args)
        assert not pv.get('error'),pv
        sv=api('zone-rule-save',preview_token=pv['zone_preview']['token'],**args)
        assert not sv.get('error'),sv
        return sv['saved_rule']
    broad=established(machine_block,False)
    since=datetime.datetime.now(datetime.timezone.utc).isoformat()
    assert send('alpha','tcp','10.79.0.2',43000)
    wait(lambda:logged('10.79.0.2:43000','allow',app['id'],since))
    g['delete'](broad)
    log('PASS losing machine Local Block preserved established TCP and fresh application Allow delivery')
    # This fixture has a unique native owner in the protected direction.
    # Require the verified disconnect here, then check new attempts separately.
    zr=api()['network_zones']['revision']
    local_deny=established(lambda:save('alpha',draft('outgoing','block',network_zone='local',zone_revision=zr))[1],True)
    since=datetime.datetime.now(datetime.timezone.utc).isoformat()
    assert not send('alpha','tcp','10.79.0.2',43000)
    wait(lambda:logged('10.79.0.2:43000','block',local_deny['id'],since))
    assert send('alpha','tcp','fd79::2',43000,True)
    wait(lambda:logged('[fd79::2]:43000','allow',app['id'],since))
    log('PASS winning Local Block disconnected only the matching stream. Same app outside Local and different app on that Local service each delivered twice. Fresh Local denied and non-Local allowed')
    # Toggle and expire the winning Local override on fresh attempts in each direction.
    # Before expiry, use UDP to keep the receiver checks independent of TCP retry timing.
    def edit_override(rule, **changes):
        state=api()
        result=api('rule-save',generation=state['generation'],zone_revision=state['network_zones']['revision'],
                   id=rule['id'],expected_version=rule['version'],rule=dict(rule,**changes))
        assert not result.get('error'),result.get('error')
        return result['saved_rule']
    # Use a new source port on every incoming attempt. A previous conntrack
    # admission or a stale history event cannot satisfy the next assertion.
    source_ports=iter(range(47200,47220))
    for direction in ('outgoing','incoming'):
        if direction=='incoming':
            _,base=save('alpha',draft(direction,'allow'))
            _,override=save('alpha',draft(direction,'block',network_zone='local',zone_revision=zr))
        else:
            base,override=app,local_deny
        def probe(allowed):
            since=datetime.datetime.now(datetime.timezone.utc).isoformat()
            if direction=='outgoing':
                endpoint='10.79.0.3:43001'
                assert send('alpha','udp','10.79.0.3',43001)==allowed
            else:
                port=infos['alpha']['ports']['udp4']
                source=next(source_ports)
                endpoint='10.79.0.2:'+str(source)
                count=lambda:ask(children['alpha'],'counts')['counts'].get('udp4',0)
                before=count()
                remote('udp',port=port,source_address='10.79.0.2',source_port=source,wait_reply=allowed)
                if allowed:
                    assert remote('udp-reply',port=port)['reply']=='fixture'
                    wait(lambda:count()==before+1)
                else:
                    time.sleep(.6)
                received=count()-before
                evidence('incoming',peer=endpoint,port=port,receiver_delta=received)
                assert received==int(allowed),(endpoint,received,allowed)
            action='allow' if allowed else 'block'
            winner=override if override['action']==action else base
            row=wait(lambda:logged(endpoint,action,winner['id'],since))
            assert row['flow']['direction']==direction and row['flow']['protocol']=='udp',row
            assert int(row['decision']['rule']['version'])==winner['version'],row
            evidence('winner',flow=row['flow'],action=action,rule=winner['id'],version=winner['version'])
        probe(False)
        previous=override
        override=edit_override(override,disabled=True)
        for version,revision,expected in [(previous['version'],zr,'version_conflict'),
                                         (override['version'],'stale-'+zr,'zone_conflict')]:
            stale=api('rule-save',generation=gen(),zone_revision=revision,id=override['id'],
                      expected_version=version,rule=dict(override,disabled=False))
            evidence('stale',direction=direction,version=version,expected=expected,actual=stale.get('error_code'))
            assert stale.get('error_code')==expected,stale
            assert next(r for r in api()['rules'] if r['id']==override['id'])==override
        probe(True)
        deadline=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=14)
        override=edit_override(override,disabled=False,expires=deadline.isoformat())
        probe(False)
        time.sleep(max(0,(deadline-datetime.datetime.now(datetime.timezone.utc)).total_seconds())+.15)
        probe(True)
        log('PASS '+direction+' fresh receiver: winning Local Block 0; disabled Block falls back to Allow; re-enabled Block 0; expired Block falls back to Allow')
        base=g['edit'](base,action='block')
        override=edit_override(override,action='allow',expires='0001-01-01T00:00:00Z')
        probe(True)
        override=edit_override(override,disabled=True)
        probe(False)
        deadline=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=5)
        override=edit_override(override,disabled=False,expires=deadline.isoformat())
        probe(True)
        time.sleep(max(0,(deadline-datetime.datetime.now(datetime.timezone.utc)).total_seconds())+.15)
        probe(False)
        g['delete'](override)
        if direction=='incoming':g['delete'](base)
        else:app=g['edit'](base,action='allow')
        log('PASS '+direction+' fresh receiver: winning Local Allow delivers; disabled Allow falls back to Block; re-enabled Allow delivers; expired Allow falls back to Block')
    # 7. Explicit zone restriction: Local-only application Allow (10.79/24 local, fd79::/64 internet).
    g['delete'](app)
    zr=api()['network_zones']['revision']
    _,zapp=save('alpha',draft('outgoing','allow',network_zone='local',zone_revision=zr))
    assert zapp['filter']['network_zone']=='local'
    assert send('alpha','tcp','10.79.0.2',43000) and not send('alpha','tcp','fd79::2',43000,True),'zone restriction'
    log('PASS explicit Local zone application Allow covers local peer only')
    g['delete'](zapp)
    # 8. Application Deny (set, then update in place) with receiver counts.
    pv,app=save('alpha',draft('outgoing','allow'))
    pv,deny_app=save('alpha',draft('outgoing','block'))
    assert pv['replaces']['id']==app['id'] and deny_app['id']==app['id'] and deny_app['version']==app['version']+1,pv
    before=len(peer_lines())
    since=datetime.datetime.now(datetime.timezone.utc).isoformat()
    for proto,host,port,v6 in [('tcp','10.79.0.2',43000,False),('udp','10.79.0.3',44001,False),('tcp','fd79::3',44000,True)]:
        ask(children['alpha'],'send',protocol=proto,v6=v6,host=host,port=port)
    ask(children['alpha'],'settle');time.sleep(.8)
    evidence('multiple-blocked',before=before,after=len(peer_lines()),rule=deny_app['id'])
    # The scoped UDP Allow and application Block have equal weight.
    assert len(peer_lines())==before,'application Deny delivered'
    assert not send('alpha','udp','10.79.0.2',43001),'equal-weight scoped Allow beat application Deny'
    for endpoint in ('10.79.0.2:43000','10.79.0.3:44001','[fd79::3]:44000','10.79.0.2:43001'):
        row=wait(lambda:logged(endpoint,'block',deny_app['id'],since))
        evidence('blocked',peer=endpoint,rule=deny_app['id'],request=row.get('request_id'),verdict=row['verdict']['state'])
    log('PASS application Deny updated in place; 0 deliveries across destinations incl. scoped-Allow destination (Deny first)')
    # 9. Restart persistence.
    rules=sorted(api()['rules'],key=lambda r:r['id'])
    old=gen()
    g['stop']();g['start']()
    assert gen()!=old
    stale=api('rule-delete',generation=old,id=deny_app['id'],expected_version=deny_app['version'])
    assert stale.get('error_code')=='generation_conflict',stale
    after=sorted(api()['rules'],key=lambda r:r['id'])
    assert rules==after,'rules changed across restart'
    evidence('restart',previous=old,current=gen(),rules=len(rules),stale_delete=stale['error_code'])
    since=datetime.datetime.now(datetime.timezone.utc).isoformat()
    assert not send('alpha','tcp','10.79.0.2',43000),'application Deny not persistent'
    wait(lambda:logged('10.79.0.2:43000','block',deny_app['id'],since))
    assert send('other','tcp','10.79.0.2',43000),'independent application Allow lost'
    log('PASS rules/versions/scopes identical after daemon restart; application Deny still enforced')
    (RUN/'app-policy-result.json').write_text(json.dumps(dict(passed=True,**out),indent=2))
