"""Stored Ask (stored-ask-v1) acceptance with real private receivers.

Uses the same primary API as Electron. Private namespaces only (scripts/lab.sh).
"""
import json,time

def check(g):
    api,wait,log,target,infos,children,RUN,ask,remote=g['api'],g['wait'],g['log'],g['target'],g['infos'],g['children'],g['RUN'],g['ask'],g['remote']
    gen=lambda:api()['generation']
    peer=lambda:((RUN/'peer-received.log').read_text().splitlines() if (RUN/'peer-received.log').exists() else [])
    def events(name,state=None):
        pid=infos[name]['pid']
        return [v for v in api().get('events',[]) if any(o['pid']==pid for o in v['attribution'].get('owners') or []) and (state is None or v['state']==state)]
    def start(name,proto,host,port,v6=False):
        """Begin one outgoing attempt (held while pending); return the new pending/decided event."""
        known={v['id'] for v in events(name)}
        ask(children[name],'send',protocol=proto,v6=v6,host=host,port=port)
        endpoint=('[%s]:%d' if v6 else '%s:%d')%(host,port)
        return wait(lambda:next((v for v in events(name) if v['id'] not in known
                                 and v['flow']['direction']=='outgoing' and v['flow']['protocol']==proto
                                 and v['flow']['remote']==endpoint),None),6)
    def hits(host=None,port=None):
        return len([l for l in peer() if host is None or "'%s', %d"%(host,port) in l])
    def delivered_after(before,seconds=4,host=None,port=None):
        end=time.monotonic()+seconds
        while hits(host,port)<=before:
            if time.monotonic()>=end:return False
            time.sleep(.05)
        return True
    def draft(direction,action,**over):
        d=dict(target_scope='application',direction=direction,protocol='*',action=action,remote_address='*',local_port=0,remote_port=0,disabled=False,expires='0001-01-01T00:00:00Z',application_policy=True);d.update(over);return d
    def save(name,d):
        pv=api('observed-rule-preview',generation=gen(),observed_target=target(name),observed_draft=d);assert not pv.get('error'),pv
        sv=api('observed-rule-save',generation=gen(),preview_token=pv['observed_preview']['token'],observed_draft=d);assert not sv.get('error'),sv
        return pv['observed_preview'],sv['saved_rule']
    def decide(ev,action,scope='once'):
        r=api('decide',generation=gen(),id=ev['id'],action=action,scope=scope);assert not r.get('error'),r
        assert r['decision']['id']==ev['id'] and r['decision']['state']=={'allow':'allowed','block':'blocked'}[action],r
        assert not r.get('settled'),r
        return r['decision']
    def remember(ev,action,fields):
        zr=api()['network_zones']['revision'];q=dict(generation=gen(),id=ev['id'],action=action,scope='persistent',network_zone='any',zone_revision=zr,remember=fields)
        p=api('decision-preview',**q);assert not p.get('error'),p;p=p['decision_preview']
        r=api('decide',preview_token=p['token'],**q);assert not r.get('error'),r
        assert r['decision']['id']==ev['id'] and r['decision']['state']=='allowed',r
        return p,r['saved_rule'],r.get('settled') or []
    def records():
        reply=api('decision-log',decision_query={'limit':100})
        assert not reply.get('error'),reply
        return reply['decision_log']['records']
    def udp_once(name,rule=None,v6=False):
        # The sender keeps one connected UDP socket. The independent peer
        # records each payload and both endpoints before returning its echo.
        path=RUN/'udp-markers.jsonl'
        def markers():
            if not path.exists():return []
            return [json.loads(row) for row in path.read_text().splitlines(keepends=True) if row.endswith('\n')]
        child=children[name]
        suffix='-v6' if v6 else ''
        original=('stored-original' if rule else 'ordinary-original')+suffix
        endpoint='[fd79::2]:43001' if v6 else '10.79.0.2:43001'
        pair='[%s]:%d' if v6 else '%s:%d'
        before=markers()
        first=ask(child,'mark',marker=original,v6=v6)
        assert first['marker']==original and first['remote']==endpoint,first
        def attempts():
            return [e for e in events(name) if e['flow']['direction']=='outgoing'
                    and e['flow']['protocol']=='udp' and e['flow']['local']==first['local']
                    and e['flow']['remote']==first['remote']]
        ev=wait(lambda:next((e for e in attempts() if e['state']=='awaiting-decision'),None),6)
        if rule:
            assert ev['rule']==rule['id'] and ev['ask_rule']['id']==rule['id'] and ev['ask_rule']['version']==rule['version'],ev
        else:
            assert ev['rule']=='default-ask' and not ev.get('ask_rule'),ev
        effects=ev['decision_effects']
        assert effects['once_window_seconds']==30 and effects['allow_remember']=='recheck',effects
        assert effects['allow_once']==('discard_future_only' if rule else 'recheck'),effects
        time.sleep(1)
        assert markers()==before,'UDP delivered before approval'
        answer=decide(ev,'allow')
        expected=[]
        if rule:
            time.sleep(.65)
            assert markers()==before,'queued whole-application Ask datagram escaped'
            for label in ('stored-later-1','stored-later-2'):
                label+=suffix
                sent=ask(child,'mark',marker=label,v6=v6)
                assert sent['marker']==label and (sent['local'],sent['remote'])==(first['local'],first['remote']),sent
                expected.append(label)
                wait(lambda:len(markers())>=len(before)+len(expected),4)
        else:
            expected.append(original)
            wait(lambda:len(markers())>len(before),4)
        time.sleep(.65)
        got=markers()[len(before):]
        assert [x['payload'] for x in got]==expected,got
        assert all(pair%tuple(x['remote'][:2])==first['local'] and pair%tuple(x['local'][:2])==first['remote'] for x in got),got
        def logged():
            found=[r for r in records() if r.get('request_id')==ev['id']]
            return found if any(r['kind']=='final' for r in found) else None
        found=wait(logged,5)
        held=[r for r in found if r['kind']=='pending']
        assert all(r['generation']==gen() and r['principal_uid']==0 and
                   r['application']['key']==ev['attribution']['application']['key'] and
                   r['flow']['network_scope']['revision']==ev['flow']['network_scope']['revision'] and
                   r['flow']['remote']==endpoint and r['flow']['local']==first['local'] for r in found),found
        assert len(held)==1 and held[0]['verdict']['state']=='held',found
        assert any(r['kind']=='final' and r['decision']['action']=='allow' and r['decision']['scope']=='once' for r in found),found
        assert not [e for e in attempts() if e['state']=='awaiting-decision']
        assert [r['request_id'] for r in records() if r['kind']=='pending'
                and r['flow']['local']==first['local'] and r['flow']['remote']==first['remote']]==[ev['id']]
        log('PASS UDP Once %s %s to %s, receiver %s, one prompt'%
            (effects['allow_once'],first['local'],first['remote'],expected))
        out[original]=dict(sent=first,received=got,decisions=found)
        return ev,answer,first
    caps=api()['capabilities'];assert 'stored-ask-v1' in caps,caps
    out={}
    assert not api().get('rules')
    udp_once('beta')
    udp_once('beta',v6=True)
    assert not api().get('rules')
    # 1. Application Out Ask is created and persisted as the app's own rule.
    _,askr=save('alpha',draft('outgoing','ask'))
    assert askr['action']=='ask' and any(r['id']==askr['id'] and r['action']=='ask' for r in api()['rules'])
    view=api('policy-view',generation=gen())['policy_view']
    o=[x for x in view['applications'] if x['identity']['key']==askr['filter']['application']][0]['outgoing']
    assert o['application_rule']['action']=='ask',o
    # 2. TCP Once can release its held connection. The explicit whole-
    # application outgoing UDP Ask requires a subsequent send on that socket.
    before=len(peer())
    tcp=start('alpha','tcp','10.79.0.2',43000)
    assert tcp['state']=='awaiting-decision' and tcp['rule']==askr['id'] and tcp['ask_rule']['id']==askr['id'],tcp
    assert not delivered_after(before,1.0),'held TCP Ask delivered before review'
    decide(tcp,'allow')
    assert delivered_after(before) and len(peer())==before+1
    udp,answer,first=udp_once('alpha',askr)
    udp6,_,_=udp_once('alpha',askr,True)
    src=[x for x in records() if x['kind']=='pending' and x['decision']['source']=='rule_ask' and x['decision'].get('rule',{}).get('id')==askr['id']]
    assert {x['request_id'] for x in src}=={tcp['id'],udp['id'],udp6['id']},src
    out['decision_log_pending']=src[0]
    # The 30 second authorization is socket-specific and does not slide.
    other=start('alpha','udp','10.79.0.2',43001)
    assert other['id']!=udp['id'] and other['flow']['local']!=first['local']
    assert other['state']=='awaiting-decision' and other['rule']==askr['id']
    decide(other,'block')
    from datetime import datetime
    def elapsed():
        state=api()
        assert state['generation']==g['generation']
        return datetime.fromisoformat(state['server_time'])>=datetime.fromisoformat(answer['deadline'])
    wait(elapsed,32)
    sent=ask(children['alpha'],'mark',marker='expired')
    assert sent['local']==first['local'] and sent['remote']==first['remote'],sent
    expired=wait(lambda:next((e for e in events('alpha','awaiting-decision')
                             if e['flow']['local']==sent['local'] and e['flow']['remote']==sent['remote']),None))
    assert expired['id']!=udp['id'] and expired['rule']==askr['id']
    decide(expired,'block')
    rows=[json.loads(line) for line in (RUN/'udp-markers.jsonl').read_text().splitlines()]
    assert [x['payload'] for x in rows]==['ordinary-original','ordinary-original-v6',
        'stored-later-1','stored-later-2','stored-later-1-v6','stored-later-2-v6'],rows
    log('PASS stored UDP Once did not cover a new socket or the original socket after its fixed deadline')

    log('PASS application Out Ask persisted, TCP and UDP prompts attributed to the saved rule in events and Decision Log')
    # 3. Deny Once does not deliver; a new independent attempt prompts again; rule unchanged.
    before=hits('10.79.0.3',44000);ev=start('alpha','tcp','10.79.0.3',44000);decide(ev,'block')
    assert not delivered_after(before,2.5,'10.79.0.3',44000),'Deny Once delivered'
    ev2=start('alpha','tcp','10.79.0.3',44000)
    assert ev2['state']=='awaiting-decision' and ev2['rule']==askr['id'],('new attempt did not prompt again',ev2)
    assert [r for r in api()['rules'] if r['id']==askr['id']][0]['action']=='ask'
    log('PASS Deny Once blocks; next independent attempt prompts again; Once never replaced the Ask rule')
    # 4. Incoming independent; other application and out-of-zone attempts are not the Ask rule's.
    port=infos['alpha']['ports']['udp4'];remote('udp',port=port,v6=False)
    inc=wait(lambda:next((v for v in events('alpha') if v['flow']['direction']=='incoming'),None),6)
    assert inc['rule']!=askr['id'] and not inc.get('ask_rule'),inc
    oth=start('other','tcp','10.79.0.2',43000)
    assert oth['rule']!=askr['id'] and not oth.get('ask_rule'),oth
    assert inc['state']==oth['state']=='awaiting-decision'
    decide(inc,'block')
    decide(oth,'block')
    log('PASS incoming and another executable are independent of the application Out Ask rule')
    # 5. Narrow Remember (address+port+protocol) beats the broader Ask for its destination only.
    prior=hits('10.79.0.3',44000)
    p,narrow,settled=remember(ev2,'allow',{'address':True,'port':True,'protocol':True,'process':False})
    assert p['replaces'] is None and narrow['id']!=askr['id']
    assert not settled and delivered_after(prior,4,'10.79.0.3',44000)
    before=hits('10.79.0.3',44000)
    ask(children['alpha'],'send',protocol='tcp',v6=False,host='10.79.0.3',port=44000)
    assert delivered_after(before,4,'10.79.0.3',44000),'narrow remembered Allow did not beat Ask'
    ev3=start('alpha','tcp','10.79.0.2',44000)
    assert ev3['state']=='awaiting-decision' and ev3['rule']==askr['id'],'narrow remember widened'
    log('PASS narrow Remember Allow beats the Ask rule for its destination only (equal weight Allow > Ask)')
    # 6. Persistent application Remember preserves this verified program's
    # Ask. Both the reviewed TCP request and a covered UDP request must arrive.
    tcp_before=hits('10.79.0.2',44000)
    udp_before=hits('10.79.0.3',44001)
    waiting=start('alpha','udp','10.79.0.3',44001)
    assert waiting['state']=='awaiting-decision' and waiting['rule']==askr['id'],waiting
    assert waiting['decision_effects']['allow_remember']=='recheck'
    p,saved,settled=remember(ev3,'allow',{'address':False,'port':False,'protocol':False,'process':False})
    assert p['replaces'] is None and p['rule']['id']==saved['id']!=askr['id'] and saved['action']=='allow',p
    assert p['rule']['filter']==saved['filter']==askr['filter'],p
    assert {x['id']:x['state'] for x in settled}=={waiting['id']:'allowed'} and settled[0]['rule']==saved['id'],settled
    assert askr in api()['rules'] and saved in api()['rules']
    assert delivered_after(tcp_before,6,'10.79.0.2',44000) and delivered_after(udp_before,6,'10.79.0.3',44001)
    assert not [v for v in events('alpha','awaiting-decision') if v['flow']['direction']=='outgoing']
    before=hits('fd79::3',44001)
    later=start('alpha','udp','fd79::3',44001,True)
    assert later['state']=='allowed' and later['rule']==saved['id'] and delivered_after(before,4,'fd79::3',44001),later
    g['delete'](saved)
    assert askr in api()['rules']
    before=hits('10.79.0.2',44000)
    again=start('alpha','tcp','10.79.0.2',44000)
    assert again['state']=='awaiting-decision' and again['rule']==askr['id'],again
    decide(again,'block')
    assert not delivered_after(before,.6,'10.79.0.2',44000)
    log('PASS separate application Remember preserved Ask, settled both receivers, allowed a fresh flow and restored Ask on deletion')
    # 7. A scoped Block wins at equal weight. Disable and delete Ask separately.
    _,block=save('alpha',dict(target_scope='application',direction='outgoing',protocol='tcp',action='block',remote_address='10.79.0.2',local_port=0,remote_port=43000,disabled=False,expires='0001-01-01T00:00:00Z'))
    before=hits('10.79.0.2',43000);ev=start('alpha','tcp','10.79.0.2',43000)
    assert ev['state']=='blocked' and ev['rule']==block['id']!=askr['id'] and not delivered_after(before,1.5,'10.79.0.2',43000),('scoped Deny did not beat Ask',ev['state'],ev['rule'])
    cur=[r for r in api()['rules'] if r['id']==askr['id']][0]
    r=api('rule-save',generation=gen(),id=cur['id'],expected_version=cur['version'],rule=dict(cur,disabled=True));assert not r.get('error'),r
    ev=start('alpha','udp','10.79.0.2',44001)
    assert ev['rule']!=askr['id'] and not ev.get('ask_rule'),'disabled Ask rule still attributed'
    cur=[r for r in api()['rules'] if r['id']==askr['id']][0]
    assert not api('rule-delete',generation=gen(),id=cur['id'],expected_version=cur['version']).get('error')
    zr=api()['network_zones']['revision'];_,zask=save('alpha',draft('outgoing','ask',network_zone='local',zone_revision=zr))
    inz=start('alpha','udp','10.79.0.3',43001);outz=start('alpha','udp','fd79::2',43001,True)
    assert inz['rule']==zask['id'] and outz['rule']!=zask['id'],('zone-scoped Ask scope',inz['rule'],outz['rule'])
    log('PASS scoped Deny beats Ask (equal weight); disabled/deleted Ask stops attributing; Local-zone Ask leaves Internet traffic independent')
    # 8. Read-only denial and restart persistence.
    ro=api('observed-rule-preview',readonly=True,generation=gen(),observed_target=target('alpha'),observed_draft=draft('outgoing','ask'))
    assert ro.get('error_code')=='read_only','read-only endpoint accepted an Ask rule'
    rules=sorted(api()['rules'],key=lambda x:x['id'])
    prior=gen()
    g['stop']();g['start']()
    assert gen()!=prior and sorted(api()['rules'],key=lambda x:x['id'])==rules,'Ask rules changed across restart'
    refused=api('decide',generation=prior,id=inz['id'],action='allow',scope='once')
    assert refused.get('error_code')=='generation_conflict',refused
    ev=start('alpha','udp','10.79.0.3',43001)
    assert ev['rule']==zask['id'] and ev['state']=='awaiting-decision','Ask not enforced after restart'
    log('PASS read-only endpoint refuses Ask creation; Ask rules identical and enforced after daemon restart')
    (RUN/'ask-result.json').write_text(json.dumps(dict(passed=True,**out),indent=2))
