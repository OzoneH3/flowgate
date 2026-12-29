"""Private KVM only. Run one bounded exposure with a receiver in the far netns."""
import hashlib
import json
import subprocess as sp
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from guest import check_guest, api, wait, emit, require

ROLES = ('game', 'voice', 'auth', 'short', 'mux', 'web', 'turn', 'pull')
SETS = {'gaming':['game','auth'], 'voice':['voice'], 'web':['short','mux','web'],
        'turnover':['turn','short'], 'idle':[], 'download':['pull']}
SETS['social'] = SETS['web'] + SETS['voice']
SETS['party'] = SETS['gaming'] + SETS['social']
SETS['mixed'] = SETS['party'] + SETS['download']


def digest(r):
    return hashlib.sha256(json.dumps(r.get('rules') or [],sort_keys=True).encode()).hexdigest()


def seed():
    g = api()['generation']
    for name in ROLES:
        if any(r.get('executable')==str(Path.cwd()/name) and r['action']=='allow' for r in api().get('rules',[])): continue
        with sp.Popen(['./'+name,'hold'], stdin=sp.PIPE, stdout=sp.PIPE) as p:
            try:
                require(p.stdout.readline()==b'ready\n', 'seed')
                def target():
                    z=api()['activity']
                    return next((dict(row_id=r['id'],process_id=u) for r in z.get('rows',[])
                                for u in r.get('owners') or [] if len(r['owners'])==1 and
                                z['processes'][u]['pid']==p.pid and r['ownership_category']=='visible-holder'),None)
                draft=dict(direction='outgoing',protocol='*',action='allow',remote_address='*',local_port=0,
                           remote_port=0,disabled=False,expires='0001-01-01T00:00:00Z',target_scope='application',application_policy=True)
                kw=dict(generation=g,observed_draft=draft)
                pv=api('observed-rule-preview',observed_target=wait(target),**kw)
                rule=api('observed-rule-save',preview_token=pv['observed_preview']['token'],**kw)['saved_rule']
                require(rule['executable']==str(Path.cwd()/name) and rule['filter']['uid']==1000,rule)
                emit('fixture-rule', name=name, rule=rule)
            finally:
                p.stdin.close()
                p.wait(timeout=3)
    v=api(omit_activity=True)
    require(len(v['rules'])==len(ROLES),'fixture policy')
    emit('policy',digest=digest(v))


def run(phase, rate, seconds):
    check_guest()
    require(phase in SETS and rate in (64,144,240) and 1<=seconds<=300,'workload')
    v=api(omit_activity=True)
    require(v['enforcement']['state']=='active' and v['enforcement']['profile']=='both' and
            len(v.get('rules',[]))==len(ROLES),'both with fixture rules')
    if phase=='idle':
        time.sleep(seconds)
        emit('network',phase=phase,seconds=seconds,rate=0,clients={},peer={})
        return
    with ExitStack() as context:
        def spawn(*args):
            p=context.enter_context(sp.Popen(args,stdin=sp.PIPE,stdout=sp.PIPE,text=True))
            context.callback(p.kill)
            return p
        peer=spawn('sudo','-n','ip','netns','exec','far','runuser','-u','lab','--','./peer')
        require(peer.stdout.readline().strip()=='ready','peer')
        t=time.time()
        jobs={role:spawn('./'+role,str(rate),str(seconds)) for role in SETS[phase]}
        clients={}
        for role, p in jobs.items():
            body=p.communicate(timeout=seconds+9)[0]
            require(p.returncode==0,role)
            clients[role]=json.loads(body)
        time.sleep(.15)
        request=json.dumps({k:v['counts']['Sent'] for k,v in clients.items()})
        observed=json.loads(peer.communicate(request+'\n',timeout=4)[0])
        require(peer.returncode==0,'peer exit')
        after=api(omit_activity=True)
        emit('network',phase=phase,start=t,seconds=seconds,rate=rate,clients=clients,peer=observed,
             policy=digest(after),pending=sum(e['state']=='awaiting-decision' for e in after.get('events',[])))
        require(digest(v)==digest(after) and v['generation']==after['generation'],'policy/generation drift')


if __name__=='__main__':
    check_guest()
    if sys.argv[1]=='seed':
        seed()
    else:
        run(sys.argv[1],int(sys.argv[2]),int(sys.argv[3]))
