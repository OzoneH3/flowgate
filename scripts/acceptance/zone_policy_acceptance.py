"""Focused real receiver checks. Called only inside the process-rules-isolated lab."""
import json,time

def check(g):
 api,run,log,delete,wait=[g[k]for k in ['api','RUN','log','delete','wait']]
 ready=g['ready_snapshot']
 initial=ready()
 gen=initial['generation']
 model='automatic-peer-v1'
 assert not initial.get('rules'),initial.get('rules')
 def snapshot(state):
  assert state['generation']==gen and not state.get('error'),(gen,state.get('generation'),state.get('error'))
  zones=state['network_zones']
  assert zones['network_state']=='ready' and zones['model']==model,zones
  assert '10.79.0.0/24' in zones['local_prefixes'] and 'fd79::/64' in zones['internet_prefixes'],zones
  return zones
 def request(zone,action,direction,revision):
  draft=dict(direction=direction,protocol='*',action=action,remote_address='*',local_port=0,remote_port=0,disabled=False,expires='0001-01-01T00:00:00Z')
  return dict(generation=gen,zone_revision=revision,zone_target=dict(zone=zone,scope='machine'),observed_draft=draft)
 def preview(q):
  out=api('zone-rule-preview',**q)
  assert not out.get('error'),(q,out.get('error_code'),out.get('error'))
  v=out['zone_preview'];rule=v['rule'];f=rule['filter']
  assert v['network_zones']['revision']==q['zone_revision'] and v['token'],v
  assert not f.get('application') and f['all_programs'] and f['all_uids'],f
  assert rule['schema']==6 and f['zone_model']==model and f['network_zone']==q['zone_target']['zone'],rule
  assert rule['action']==q['observed_draft']['action'] and f['direction']==q['observed_draft']['direction'] and f['protocol']=='*',rule
  return out
 # Obtain a real unsaved review, then change only the private lab's address inventory.
 old=snapshot(initial)
 stale=request('local','allow','incoming',old['revision'])
 first=preview(stale)['zone_preview']
 # The stale preview concerns incoming policy. Keep a distinct outgoing
 # UDP request live across publication and every refusal, on one socket.
 child=g['children']['alpha']
 payload='zone-'+gen[:24]
 sent=g['ask'](child,'mark',marker=payload)
 assert sent['marker']==payload and sent['remote']=='10.79.0.2:43001',sent
 receipts=run/'udp-markers.jsonl'
 def undelivered():
  if receipts.exists():
   assert payload not in receipts.read_text(),('held marker delivered',sent)
 def event(state):
  undelivered()
  found=[e for e in state.get('events',[]) if e['flow']['direction']=='outgoing'
         and e['flow']['protocol']=='udp' and e['flow']['local']==sent['local']
         and e['flow']['remote']==sent['remote']]
  assert len(found)<=1,found
  if not found:return None
  e=found[0]
  assert e['state']=='awaiting-decision' and e['rule']=='default-ask',e
  assert [o['pid'] for o in e['attribution']['owners']]==[child.pid],e
  assert e['flow']['network_scope']['revision']==state['network_zones']['revision'],e
  return e
 held=wait(lambda:event(api()))
 assert held['flow']['network_scope']['revision']==old['revision']
 def held_unchanged(state):
  current=event(state)
  assert current is not None,('held request disappeared',held['id'])
  assert all(current[k]==held[k] for k in ('id','deadline','first_seen')),current
  assert current['flow']['network_scope']['zone']=='local'
 def recorded(kind):
  return next((r for r in g['lab'].history(api,gen)
               if r.get('request_id')==held['id'] and r['kind']==kind),None)
 pending=wait(lambda:recorded('pending'))
 assert pending['verdict']['state']=='held' and pending['flow']['network_scope']['revision']==old['revision'],pending
 held_unchanged(api())
 log('HELD '+json.dumps(dict(request=held['id'],deadline=held['deadline'],sent=sent,revision=old['revision'])))
 marker='192.0.2.1/32'
 assert not any(a['prefix']==marker for a in old['network']['addresses'])
 g['cmd']('ip','addr','add',marker,'dev','fghost')
 def published():
  state=api()
  assert state['generation']==gen
  held_unchanged(state)
  z=state['network_zones']
  return z['network_state']=='ready' and z['revision']!=old['revision'] and any(a['prefix']==marker for a in z['network']['addresses'])
 wait(published)
 current=snapshot(ready())
 revision=current['revision']
 assert revision!=old['revision'] and current['network_revision']!=old['network_revision']
 assert any(a['prefix']==marker for a in current['network']['addresses'])
 log('ZONE '+json.dumps(dict(old=old['revision'],current=revision,generation=gen,address=marker)))
 for op,q,code in [
  ('zone-rule-preview',stale,'zone_conflict'),
  ('zone-rule-save',dict(stale,preview_token=first['token']),'zone_conflict'),
  ('zone-rule-save',dict(stale,preview_token=first['token'],zone_revision=revision),'preview_mismatch')]:
  r=api(op,**q)
  assert r.get('error_code')==code and r.get('error') and not r.get('saved_rule') and not r.get('zone_preview'),(op,code,r.get('error_code'),r.get('error'))
  state=api()
  assert snapshot(state)['revision']==revision and not state.get('rules'),state.get('rules')
  held_unchanged(state)
  log('REFUSED '+op+' '+code+' no rule published, request still pending, marker absent')
 denied=api('decide',generation=gen,id=held['id'],action='block',scope='once')
 assert not denied.get('error') and not denied.get('saved_rule'),denied
 decision=denied['decision']
 assert decision['id']==held['id'] and decision['state']=='blocked',decision
 assert decision['flow']['network_scope']['revision']==revision,decision
 final=wait(lambda:recorded('final'))
 assert final['flow']['network_scope']['revision']==revision and final['verdict']['state']=='deferred',final
 assert all(final['decision'][k]==v for k,v in dict(source='user',scope='once',action='block').items()),final
 time.sleep(.4)
 undelivered()
 assert not api().get('rules')
 closed=g['ask'](child,'mark-close')
 assert closed=={'closed':sent['local']},(sent,closed)
 log('BLOCKED '+json.dumps(dict(request=held['id'],deadline_before_block=held['deadline'],revision=revision,received=0)))

 def zone(zone,action,direction):
  q=request(zone,action,direction,revision)
  p=preview(q);v=p['zone_preview']
  assert v['token']!=first['token'] and v['rule']['id']!=first['rule']['id']
  s=api('zone-rule-save',preview_token=v['token'],**q)
  # Only top-level saved_rule and list.rules carry the read-only projection.
  # All-program rules never follow an executable update or identify a shaping target.
  expected=dict(v['rule'],follows_updates=False)
  assert not s.get('error') and not s.get('replayed'),(s.get('error_code'),s.get('error'))
  assert s['saved_rule']==expected,(expected,s['saved_rule'])
  # Explicit receipt check models ambiguous ACK. No new ID or write is allowed.
  rules=g['lab'].documents(api()['rules'])
  replay=api('zone-rule-save',preview_token=v['token'],**q)
  assert replay.get('replayed') and replay['saved_rule']==s['saved_rule'] and rules==g['lab'].documents(api()['rules']),replay
  assert rules[expected['id']]==expected and first['rule']['id'] not in rules,rules
  (run/('zone-'+zone+'-'+direction+'-preview.json')).write_text(json.dumps(p,indent=2))
  return s['saved_rule']
 def scoped(name,target,zone,action,direction):
  d=dict(target_scope=target,network_zone=zone,zone_revision=revision,direction=direction,protocol='*',action=action,remote_address='*',local_port=0,remote_port=0,disabled=False,expires='0001-01-01T00:00:00Z')
  p=api('observed-rule-preview',generation=gen,observed_target=g['target'](name),observed_draft=d);assert not p.get('error'),p
  s=api('observed-rule-save',generation=gen,observed_draft=d,preview_token=p['observed_preview']['token']);assert not s.get('error'),s
  rule=s['saved_rule'];f=rule['filter']
  assert rule['schema']==6 and f['zone_model']==model and f['network_zone']==zone,rule
  assert f['direction']==direction and f['protocol']=='*' and rule['action']==action and f['application'],rule
  if target=='process':assert f['process']['pid']==g['infos'][name]['pid'],rule
  return rule
 def history():
  reply=api('decision-log',decision_query={'limit':100})
  assert not reply.get('error') and reply['generation']==gen,reply.get('error')
  return reply
 def probe(name,proto,v6,rule):
  # Shared probe requires a new live event, its exact final record and a
  # receiver delta. Pin these to our reviewed scope and the original generation.
  direction=rule['filter']['direction']
  record=g[direction](name,proto,v6,rule['action']=='allow',rule=rule)
  assert record['generation']==gen and record['flow']['family']==('ipv6' if v6 else 'ipv4'),record
  assert record['process_evaluation']['owner_pid']==g['infos'][name]['pid'],record
  scope=record['flow']['network_scope']
  assert scope['state']=='known' and scope['source']==model and scope['basis']=='custom',scope
  assert scope['revision']==revision and scope['zone']==rule['filter']['network_zone'],scope
  return record
 for direction in ('incoming','outgoing'):
  local=zone('local','allow',direction);internet=zone('internet','block',direction)
  for proto in ['udp','tcp']:probe('alpha',proto,False,local);probe('alpha',proto,True,internet)
  log('PASS '+direction+' all-program Local IPv4 Allow/Internet IPv6 Block, TCP+UDP actual receiver counts and fresh zone records')
  app=scoped('alpha','application','internet','allow',direction)
  probe('alpha','udp',True,app);probe('beta','udp',True,app)
  process=scoped('alpha','process','internet','block',direction)
  selected=probe('alpha','udp',True,process);probe('beta','udp',True,app)
  view=api('policy-view',generation=gen)['policy_view']
  zones=view['zones'];actual=view['network_zones']['revision']
  log('ZONE VIEW '+json.dumps(dict(direction=direction,count=len(zones),zones=[z['zone'] for z in zones],expected=revision,actual=actual)))
  assert len(zones)==2 and {z['zone'] for z in zones}=={'local','internet'},zones
  assert actual==revision,(direction,revision,actual)
  for z in zones:
   want=local if z['zone']=='local' else internet
   assert [r['id'] for r in z[direction]['rules']]==[want['id']],z
   assert z[direction]['configured']=='uniform' and z[direction]['action']==want['action'],z
  assert any(p['target']['pid']==g['infos']['alpha']['pid'] and internet['id'] in p['zone_fallback_rule_ids'] for p in view['processes'])
  ev=next(x for x in api()['events'] if x['id']==selected['request_id'] and x['rule']==process['id'])
  explanation=api('policy-explain',generation=gen,event_ids=[ev['id']])['policy_explanations']['contexts'][0]
  assert explanation['selected_rule']==process['id'];assert [x['id']for x in explanation['matching_rules']]==[process['id'],app['id'],internet['id']]
  q=dict(process,disabled=True)
  edited=api('rule-save',generation=gen,zone_revision=revision,id=process['id'],expected_version=process['version'],rule=q);assert not edited.get('error'),edited
  process=edited['saved_rule'];assert process['disabled'] and process['version']==q['version']+1
  probe('alpha','udp',True,app)
  stale_delete=api('rule-delete',generation=gen,id=process['id'],expected_version=process['version']-1)
  assert stale_delete.get('error_code')=='version_conflict' and process in api()['rules'],stale_delete
  delete(process);delete(app);probe('alpha','udp',True,internet)
  log('PASS '+direction+' application override + exact process override, sibling fallback, disable/staleDelete/delete + authoritative ordered explanation')
  delete(local);delete(internet)
  assert not api().get('rules')
 # The later outgoing UDP Allow must have exercised this same peer log.
 assert receipts.is_file() and any(json.loads(line)['local']==['10.79.0.2',43001] for line in receipts.read_text().splitlines())
 undelivered()
 logs=history();(run/'zone-decision-log.json').write_text(json.dumps(logs,indent=2))
 assert any(r.get('flow',{}).get('network_scope',{}).get('zone')=='internet' for r in logs['decision_log']['records'])
 log('PASS Decision Log zone scope/target snapshots, stale revision refusal and fresh review, final rules0')

def check_unknown(g):
 import time
 api,run,log,cmd,wait=[g[k]for k in ['api','RUN','log','cmd','wait']]
 cmd('nsenter','--net=/proc/'+str(g['peer'].pid)+'/ns/net','ip','addr','add','10.80.0.2/32','dev','fgpeer')
 cmd('ip','route','add','10.80.0.2/32','dev','fghost')
 gen=api()['generation'];revision=api()['network_zones']['revision'];d=dict(direction='incoming',protocol='*',action='allow',remote_address='*',local_port=0,remote_port=0,disabled=False,expires='0001-01-01T00:00:00Z');target=dict(zone='local',scope='machine')
 p=api('zone-rule-preview',generation=gen,zone_revision=revision,zone_target=target,observed_draft=d);assert not p.get('error'),p
 v=p['zone_preview'];s=api('zone-rule-save',generation=gen,zone_revision=revision,zone_target=target,observed_draft=d,preview_token=v['token']);assert not s.get('error'),s
 before=g['received']('alpha','udp4');g['remote']('udp',port=g['infos']['alpha']['ports']['udp4'],source_address='10.80.0.2')
 def pending():
  return next((x for x in api().get('events',[])if x['flow']['remote'].startswith('10.80.0.2:')and x['state']=='awaiting-decision'),None)
 event=wait(pending);assert event['flow']['network_scope']['state']=='unavailable';assert not event['flow']['network_scope'].get('zone');assert event['rule']=='default-ask';assert g['received']('alpha','udp4')==before
 r=api('decide',generation=gen,id=event['id'],action='block',scope='once');assert not r.get('error'),r;time.sleep(.5);assert g['received']('alpha','udp4')==before
 (run/'unknown-peer.json').write_text(json.dumps(event,indent=2));g['delete'](s['saved_rule']);assert api().get('rules',[])==[]
 log('PASS routed private peer outside configured Local does not inherit LocalAllow; explicit unknown/Ask then Deny, receiver count unchanged; rules0')
