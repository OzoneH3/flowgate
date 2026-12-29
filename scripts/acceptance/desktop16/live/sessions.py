"""Fresh UDP sockets and verified process lifetime, isolated synthetic guest only."""
from contextlib import contextmanager, ExitStack
import json
import subprocess as sp
import sys
import time

from guest import check_guest, api, emit, require, wait
from workload import digest


@contextmanager
def child(*argv):
    check_guest()
    with sp.Popen(argv,stdin=sp.PIPE,stdout=sp.PIPE,text=True) as proc:
        try:
            require(proc.stdout.readline().strip()=='ready','actor readiness')
            yield proc
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=2)
            except sp.TimeoutExpired:
                proc.kill()
                raise


def exchange(proc,body):
    proc.stdin.write(json.dumps(body)+'\n')
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


def state():
    v=api(omit_activity=True)
    require(v['enforcement']['state']=='active' and v['enforcement']['profile']=='both','protection')
    return v


def pending(base):
    return {int(e['flow']['local'].split(':')[-1]):e for e in state().get('events',[])
            if e['state']=='awaiting-decision' and e['flow']['remote'].split(':')[-1] in (str(base),str(base+1))}


def sessions():
    return state().get('process_sessions') or []


def seq():
    return int(next(q for q in state()['queue_health']['sessions'] if q['queue']==101)['gauges']['kernel']['sequence'])


def confirm(event,action,address,port):
    req=dict(generation=state()['generation'],id=event['id'],action=action,
             session_match={'address':address,'port':port})
    start=time.monotonic()
    p=api('process-session-preview',**req)['process_session_preview']
    reply=api('process-session-confirm',**req,preview_token=p['token'])
    require(reply['process_session']==p['permission'],'preview drift')
    emit('confirm',elapsed_ms=1000*(time.monotonic()-start),matching=p['matching'],
         settled=[e['state'] for e in reply.get('settled',[])])
    return reply['process_session']


def once(e,action):
    api('decide',generation=state()['generation'],id=e['id'],scope='once',action=action)


def revoke(v):
    r=api('process-session-revoke',generation=state()['generation'],id=v['id'])
    require(r['revoked_session_id']==v['id'],'revoke ack')


def inventory():
    return {v['id'] for v in sessions()}


class Trial:
    def __init__(self, base, peer):
        self.base=base
        self.peer=peer
        self.serial=0
        self.expected={}
        self.observed={}
        self.permitted=0
        self.denied=0

    def send(self,player,src,n=1,rate=0,replace=False,rotate=False,a=2,extra=0):
        first=self.serial+1
        self.serial+=n
        ack=exchange(player,dict(Source=src,Destination=self.base+extra,First=first,Count=n,
                                 Rate=rate,Replace=replace,Rotate=rotate,Address=a))
        require(ack['sent']==n and ack['first']==first,'missing send')
        ids=set(range(first,first+n))
        for i in range(n):
            self.expected[first+i]=(src+(i if replace else 0),2+i%2 if rotate else a,
                                    self.base+extra+(i//2%2 if rotate else 0))
        return ids

    def receive(self):
        for r in exchange(self.peer,{}) or []:
            i=r['ID']
            require(i not in self.observed and self.expected.get(i)==(r['Source'],r['Address'],r['Destination']),
                    'duplicate or misdirected packet')
            self.observed[i]=r
        return set(self.observed)

    def verify(self,ids,allowed,stage,drain=.28):
        time.sleep(drain)
        actual=self.receive()
        wanted=self.permitted+len(ids)*int(allowed)
        durations=sorted((self.observed[i]['Received']-self.observed[i]['Sent'])/1000 for i in ids & actual)
        pct={str(p):durations[(len(durations)*p+99)//100-1] for p in (50,95,99)} if durations else {}
        emit('delivery',stage=stage,base=self.base,allow=allowed,sent=len(ids),received=len(ids & actual),
             distinct_sources=len({self.expected[i][0] for i in ids}),quantiles_us=pct,
             received_total=len(actual),unexpected_total=len(actual)-wanted)
        require(len(actual)==wanted and ids & actual==(ids if allowed else set()),'receiver mismatch '+stage)
        self.permitted=wanted
        self.denied+=len(ids)*int(not allowed)

    def witness(self,ids,request,stage):
        """Join a verified synthetic receipt to the exact pending ID."""
        packet,=ids
        received=self.observed[packet]
        src,address,dest=self.expected[packet]
        require((received['ID'],received['Source'],received['Address'],received['Destination'])
                == (packet,src,address,dest),'incorrect delivery witness')
        emit('receipt',stage=stage,request_id=request['id'],label=packet,
             source=src,address=address,destination=dest)
    def control(self,player,src,stage,a=2,extra=0):
        ids=self.send(player,src,a=a,extra=extra)
        event=wait(lambda:pending(self.base).get(src))
        require(not self.receive()&ids,'before control decision')
        once(event,'allow')
        self.verify(ids,True,stage,.2)


def choice(base,actor,src,t,action,mode,via,n):
    ids=t.send(actor,src,n,replace=True)
    def ready():
        p=pending(base)
        return p if set(p)==set(range(src,src+n)) else None
    reviewed=wait(ready)
    require(not ids & t.receive(),'held members arrived')
    emit('review',base=base,n=n,scope=mode,action=action,via=via,
         eligibility=sorted({e.get('process_session','absent') for e in reviewed.values()}))
    if via=='once':
        for e in reviewed.values():
            once(e,action)
        v=None
    else:
        address,port=mode.split('-')
        if via=='ipc':
            v=confirm(reviewed[src],action,address,port)
        else:
            require(via=='gui','unknown control')
            v=wait(lambda:next((s for s in sessions() if s['pid']==actor.pid),None),20)
        require(v['pid']==actor.pid and v['uid']==1000 and v['start'] and v['lifetime']=='process' and
                v['action']==action and v['direction']=='outgoing' and v['protocol']=='udp' and
                v['remote_address']==('10.79.0.2' if address=='current' else '*') and
                v['service_port']==(base if port=='current' else 0) and v['local_address']=='10.79.0.1' and
                v['network_zone'] and v['network_revision'] and v['interface_index'] and
                v['executable']=='/home/lab/bench/player','wrong session scope')
    wait(lambda:not pending(base))
    t.verify(ids,action=='allow','initial')
    return v


def scenario(base,action,mode,via,plan,offset=0):
    before=state()
    require(action in ('allow','block') and not pending(base),'initial state')
    saved=digest(before)
    original=inventory()
    can=action=='allow'
    src=17000+offset
    emit('scenario',base=base,action=action,mode=mode,via=via,plan=plan,source=before['build']['source'],
         binary=before['build']['executable_sha256'],policy=saved,accelerated=before['socket_authorization']['interface_coverage'])
    with child('sudo','-n','ip','netns','exec','far','runuser','-u','lab','--','./player','peer',str(base)) as peer:
        t=Trial(base,peer)
        # Keep a launcher process alive and reuse the exact same executable in a sibling.
        with child('./auth','hold') as launcher, child('./player') as sibling:
            with child('./player') as actor:
                v=choice(base,actor,src,t,action,mode,via,8)
                if v:
                    require(inventory()==original|{v['id']},'inventory after creation')
                    q0=seq()
                    if plan=='full':
                        for j,hz in enumerate((64,144,240)):
                            ids=t.send(actor,src+10+j,hz*2,hz)
                            t.verify(ids,can,'stream'+str(hz))
                        ids=t.send(actor,src+100,500,144,True,mode=='any-any')
                        t.verify(ids,can,'500-replacements',.65)
                    elif plan=='retry':
                        t0=time.monotonic()
                        ids=set()
                        for i,ms in enumerate((50,250,1000,5000,15000,30000)):
                            time.sleep(max(0,t0+ms/1000-time.monotonic()))
                            at=(time.monotonic()-t0)*1000
                            ids|=t.send(actor,src)
                            ids|=t.send(actor,src+100+i)
                            emit('retry',base=base,target_ms=ms,actual_ms=at,pending=len(pending(base)))
                            require(not pending(base),'matching retry prompted')
                        t.verify(ids,can,'retry')
                    else:
                        ids=t.send(actor,src+100,12,64,True,mode=='any-any')
                        t.verify(ids,can,'turnover')
                    require(not pending(base) and v['id'] in inventory(),'lost session')
                    if plan in ('full','revoke','end','crash'):
                        for i,(a,extra) in enumerate(((3,0),(2,1))):
                            k=src+20+i
                            covered=(a==2 or mode.startswith('any')) and (not extra or mode.endswith('any'))
                            if covered:
                                t.verify(t.send(actor,k,a=a,extra=extra),can,'alternate')
                            else:
                                t.control(actor,k,'excluded-destination',a=a,extra=extra)
                    t.control(sibling,src+30,'sibling')
                    require(not pending(base) and v['id'] in inventory(),'drift')
                    emit('exercise',base=base,sequence_delta=seq()-q0,permissions=len(inventory()))
                    if plan in ('revoke','end'):
                        if plan=='revoke':
                            revoke(v)
                        else:
                            emit('end-requested',base=base)
                        wait(lambda:inventory()==original,15)
                        t.control(actor,src+41,'after-revocation')
                        t.control(actor,src,'same-tuple-after-revocation')
                    if plan=='crash':
                        actor.kill()
                else:
                    t.control(actor,src+40,'fresh-once')
            exited=time.monotonic()
            wait(lambda:inventory()==original,8)
            emit('retired',base=base,latency_ms=1000*(time.monotonic()-exited),launcher_alive=launcher.poll() is None)
            with child('./player') as second:
                t.control(second,src+42,'relaunch')
            time.sleep(.45)
            require(len(t.receive())==t.permitted and not pending(base),'late receipt or pending')
    after=state()
    require(original==inventory() and digest(after)==saved and after['generation']==before['generation']
            and before.get('process_leases')==after.get('process_leases'),'persistent or orphan state')
    emit('verified',base=base,created=int(v is not None),permitted=t.permitted,blocked=t.denied,
         peer=len(t.observed),remaining=len(original),policy=saved)


if __name__=='__main__':
    check_guest()
    base=int(sys.argv[1])
    require(45000<=base<49000,'port')
    scenario(base,*sys.argv[2:6],offset=int(sys.argv[6]) if len(sys.argv)>6 else 0)
