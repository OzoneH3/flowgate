"""Disposable TCP retry/Remember regression, imported only by the private lab.
Actual socket identities/API/receiver results. Never the host endpoint.
"""
import json,os

def check(g):
 api,ask,children,wait,RUN,log=[g[k] for k in ('api','ask','children','wait','RUN','log')]
 generation=g['generation'];native=g['NATIVE'];initial=api()
 assert not initial.get('rules'),initial
 fields=dict(address=False,port=False,protocol=False,process=False)
 def request(op,**kw):return api(op,generation=generation,**kw)
 def peer_count():
  p=RUN/'peer-received.log';return len(p.read_text().splitlines())if p.exists()else 0
 def pending(name):
  pid=g['infos'][name]['pid']
  return next((e for e in api().get('events',[]) if e['state']=='awaiting-decision'and any(p['pid']==pid for p in e['attribution'].get('owners',[]))),None)
 def send(name,ms):ask(children[name],'send',protocol='tcp',timeout_ms=ms)
 def preview(e):return request('decision-preview',id=e['id'],action='allow',scope='persistent',network_zone='any',zone_revision=api()['network_zones']['revision'],remember=fields)
 def save_json(name,v):(RUN/name).write_text(json.dumps(v,indent=2)+'\n')
 before=peer_count();send('alpha',1500);old=wait(lambda:pending('alpha'));save_json('original-pending.json',old)
 scope=old['flow']['network_scope']
 assert old['flow']['remote']=='10.79.0.2:43000' and old['flow']['direction']=='outgoing',old['flow']
 assert scope['source']=='automatic-peer-v1' and scope['basis']=='automatic',scope
 assert scope['state']=='known' and scope['zone']=='local' and scope['legacy_state']=='unavailable',scope
 assert scope['revision']==api()['network_zones']['revision'] and old['rule']=='default-ask',old
 # A zone label cannot approve the packet. Even Any requires the current revision.
 invalid='0'*64
 assert invalid!=scope['revision']
 stale=request('decision-preview',id=old['id'],action='allow',scope='persistent',network_zone='any',zone_revision=invalid,remember=fields)
 assert stale.get('error_code')=='zone_conflict' and not stale.get('decision_preview'),stale
 assert pending('alpha')['id']==old['id'] and not api().get('rules') and peer_count()==before
 log('PASS automatically classified private peer Local, legacy scope unavailable, stale network revision refused without permission or delivery')
 # Join the actual connect job: Activity can lag behind creation, so an
 # initially absent sample is not evidence of closure. No timing sleep.
 ask(children['alpha'],'settle')
 # The native program stays alive, but its timed connect closes this exact socket.
 wait(lambda:not any(r['socket']['local']==old['flow']['local']and r['socket']['remote']==old['flow']['remote'] for r in api()['activity']['rows']),seconds=8)
 refused=preview(old);save_json('closed-preview.json',refused)
 assert refused.get('error_code')=='connection_ended',refused
 ended=next(e for e in api()['events']if e['id']==old['id']);save_json('ended.json',ended)
 assert ended['state']=='expired'and ended['revalidation']['processes'][0]['state']=='same',ended
 assert any(c['field']=='socket_inode_cookie'for c in ended['revalidation']['changes']),ended
 assert peer_count()==before and not api().get('rules')
 assert request('decide',id=old['id'],action='allow',scope='once').get('error'), 'dead request approved'
 # New independently validated application identity: existing observed preview,
 # explicit all-instance application scope. No dead Decide token is re-used.
 draft=dict(target_scope='application',application_policy=True,direction='outgoing',protocol='*',action='allow',remote_address='*',local_port=0,remote_port=0,disabled=False,expires='0001-01-01T00:00:00Z')
 pv=request('observed-rule-preview',observed_target=g['target']('alpha'),observed_draft=draft);assert not pv.get('error'),pv
 saved=request('observed-rule-save',preview_token=pv['observed_preview']['token'],observed_draft=draft);assert not saved.get('error'),saved
 rule=saved['saved_rule'];save_json('future-application-save.json',saved)
 assert not rule['filter'].get('process')and not rule['filter'].get('network_zone')
 assert peer_count()==before, 'future rule released dead connection data'
 send('alpha',10000);wait(lambda:peer_count()==before+1)
 assert not pending('alpha'),'future retry not admitted'
 assert ask(children['alpha'],'settle')['last_send']['status']=='received'
 assert peer_count()==before+1
 # Different executable, same destination/service never inherits the rule.
 send('other',1500);other=wait(lambda:pending('other'))
 assert other['attribution']['application']['key']!=old['attribution']['application']['key']
 denied=request('decide',id=other['id'],action='block',scope='once');assert not denied.get('error'),denied
 assert denied['decision']['state']=='blocked'
 assert ask(children['other'],'settle')['last_send']['status']!='received'
 assert peer_count()==before+1
 g['delete'](rule)
 log('PASS real TCP socket closure / unchanged native process; dead preview finalized, no dead packet delivery; fresh all-network rule saved with automatic Local classification; later retry delivered, different executable did not inherit')
 # Genuine exec during review: PID/start persists but the executable changes.
 send('beta',10000);beta=wait(lambda:pending('beta'));save_json('before-exec.json',beta)
 # Observe the actual exec before sampling Activity, which may have no socket sample yet.
 proc='/proc/%d/exe'%children['beta'].pid
 previous=os.stat(proc)
 children['beta'].stdin.write('{"op":"exec"}\n');children['beta'].stdin.flush()
 wait(lambda:not os.path.samestat(previous,os.stat(proc)))
 wait(lambda:not any(r['socket']['local']==beta['flow']['local']and r['socket']['remote']==beta['flow']['remote']for r in api()['activity']['rows']))
 exec_result=preview(beta);save_json('exec-preview.json',exec_result)
 assert exec_result.get('error'),exec_result
 beta_end=next(e for e in api()['events']if e['id']==beta['id']);save_json('exec-ended.json',beta_end)
 checks=beta_end['revalidation']['processes'];assert checks[0]['state']=='changed',checks
 assert any(c['field'].endswith('.executable_revision')for c in checks[0]['changes']),checks
 assert peer_count()==before+1 and not api().get('rules')
 log('PASS real exec preserves PID/start but records executable revision change; no rule saved and no delivery')
 # A still-live connection can Remember application-only Any network normally.
 send('alpha',10000);fresh=wait(lambda:pending('alpha'));p=preview(fresh);assert not p.get('error'),p
 reviewed=p['decision_preview']
 q=dict(id=fresh['id'],action='allow',scope='persistent',network_zone='any',zone_revision=reviewed['zone_revision'],preview_token=reviewed['token'],remember=fields)
 changed=request('decide',**dict(q,remember=dict(fields,address=True)))
 assert changed.get('error_code')=='preview_mismatch' and not changed.get('saved_rule'),changed
 assert pending('alpha')['id']==fresh['id'] and not api().get('rules') and peer_count()==before+1
 ack=request('decide',**q)
 assert not ack.get('error'),ack;save_json('valid-remember-ack.json',ack)
 assert not ack['saved_rule']['filter'].get('process') and not ack['saved_rule']['filter'].get('network_zone')
 assert ack['decision']['id']==fresh['id'] and ack['decision']['state']=='allowed',ack
 wait(lambda:peer_count()==before+2)
 replay=request('decide',**q)
 assert replay.get('replayed') and replay['saved_rule']==ack['saved_rule'],replay
 assert ask(children['alpha'],'settle')['last_send']['status']=='received'
 assert peer_count()==before+2 and api()['rules']==[ack['saved_rule']]
 g['delete'](ack['saved_rule']);assert not api().get('rules')
 log('PASS real valid application-only Remember/Any zone Preview/Commit, changed scope rejected, exact replay and single receiver delivery; exact conditional cleanup rules0')
 (RUN/'result.json').write_text(json.dumps({'passed':True,'generation':generation,'native':native,'before':before,'after':peer_count(),'rules':0,'host_actions':False},indent=2)+'\n')
 # Preserve unavailable-scope coverage using a special-purpose destination
 # routed only inside the private peer. RFC1918 is no longer such a case.
 import select,subprocess
 cmd=g['cmd'];host='192.0.2.2';prefix=host+'/32'
 peer=['nsenter','--net=/proc/'+str(g['peer'].pid)+'/ns/net']
 previous=api()['network_zones']['revision']
 cmd(*peer,'ip','addr','add',prefix,'dev','fgpeer')
 cmd('ip','route','add',prefix,'via','10.79.0.2','dev','fghost')
 wait(lambda:api()['network_zones']['revision']!=previous)
 snapshot=g['ready_snapshot']()
 assert snapshot['generation']==generation
 revision=snapshot['network_zones']['revision']
 listener=subprocess.Popen([*peer,'python3','-B',str(g['ROOT']/'scripts/acceptance/automatic-zone-peer.py'),str(RUN)],stdout=subprocess.PIPE,text=True)
 try:
  assert select.select([listener.stdout],[],[],5)[0] and listener.stdout.readline().strip()=='READY'
  path=RUN/'automatic-received.log'
  ask(children['alpha'],'send',protocol='tcp',host=host,port=45050,timeout_ms=10000)
  unknown=wait(lambda:pending('alpha'))
  u=unknown['flow']['network_scope']
  assert u['state']=='unavailable' and not u.get('zone') and u['revision']==revision,u
  assert unknown['flow']['remote']==host+':45050' and unknown['rule']=='default-ask'
  review=dict(id=unknown['id'],action='allow',scope='persistent',zone_revision=revision,remember=fields)
  for zone in ('local','internet'):
   invalid=request('decision-preview',network_zone=zone,**review)
   assert invalid.get('error_code')=='zone_mismatch' and not invalid.get('decision_preview'),invalid
   assert pending('alpha')['id']==unknown['id'] and not api().get('rules') and not path.exists()
  review['network_zone']='any'
  draft=request('decision-preview',**review)['decision_preview']
  assert not path.exists() and not api().get('rules')
  saved=request('decide',preview_token=draft['token'],**review)
  assert saved['decision']['id']==unknown['id'] and saved['decision']['state']=='allowed',saved
  assert not saved['saved_rule']['filter'].get('network_zone')
  assert ask(children['alpha'],'settle')['last_send']['status']=='received'
  assert path.read_text().splitlines()==["tcp ('192.0.2.2', 45050)"]
  g['delete'](saved['saved_rule'])
  assert not api().get('rules')
  log('PASS unavailable TEST-NET peer refused Local and Internet, reviewed Any delivered once, rules0')
 finally:
  listener.terminate();listener.wait(5)
