"""Bounded exposure driver. One JSON line per checkpoint on guest time."""
from contextlib import contextmanager, ExitStack
import subprocess as sp
import sys
import time

from guest import check_guest, emit, require, wait
from sessions import Trial, child, choice, inventory, scenario, state
from workload import digest, run

# Number of measured five-minute blocks. Setup, synchronization and drain are extra.
PLAN = (('initial-idle',6),('gaming',9),('social',6),('party',3),('mixed',6),
        ('turnover',6),('decisions',6),('cleanup',3),('recovered-idle',3))
MODE = ('visible','minimized','tray')


@contextmanager
def pair(base, count):
    """Hold simultaneous independently verified sessions through a work phase."""
    old=inventory()
    actors=[]
    with ExitStack() as stack:
        for i in range(count):
            port=base+i*2
            peer=stack.enter_context(child('sudo','-n','ip','netns','exec','far','runuser',
                                           '-u','lab','--','./player','peer',str(port)))
            trial=Trial(port,peer)
            proc=stack.enter_context(child('./player'))
            action='allow' if i%2==0 else 'block'
            # Avoid false prompt-limit failures while setting up > 2 permissions.
            if i:
                time.sleep(1.05)
            session=choice(port,proc,18000+i*3000,trial,action,'current-current','ipc',8)
            actors.append((trial,proc,session))
        wanted=old|{s['id'] for _,_,s in actors}
        require(inventory()==wanted,'incomplete concurrent inventory')
        serial=0
        def exercise():
            nonlocal serial
            serial+=1
            for i,(trial,proc,s) in enumerate(actors):
                ids=trial.send(proc,18010+i*3000+serial*24,16,64,True)
                trial.verify(ids,s['action']=='allow','resident',.12)
            require(inventory()==wanted,'resident drift')
        exercise()
        yield exercise
        exercise()
        for trial,proc,s in actors:
            trial.control(proc,trial.base-20000,'resident-exclusion',extra=1)
        time.sleep(.25)
        for t,_,_ in actors:
            require(len(t.receive())==t.permitted,'late resident delivery')
    exited=time.monotonic()
    wait(lambda:inventory()==old)
    emit('resident-exit',created=count,retired=count,latency_ms=1000*(time.monotonic()-exited))


def bench(phase,seconds,rate,exercise):
    if phase in ('initial-idle','recovered-idle','cleanup'):
        run('idle',rate,seconds)
        return
    with sp.Popen(['python3','-Bu','workload.py',phase,str(rate),str(seconds)]) as p:
        try:
            end=time.monotonic()+seconds
            while time.monotonic()+5<end:
                try:
                    p.wait(timeout=min(55,max(1,end-time.monotonic()-2)))
                    break
                except sp.TimeoutExpired:
                    exercise()
            require(p.wait(timeout=20)==0,'network child')
        finally:
            if p.poll() is None:
                p.kill()


def campaign(short):
    check_guest()
    first=state()
    saved=digest(first)
    require(not inventory() and first.get('process_session_capability')=='process-session-v1','missing capability')
    emit('begin',short=short,guest=first['build'],generation=first['generation'],saved=saved)
    start=time.monotonic()
    ordinal=completed=0
    for phase,blocks in PLAN:
        t=time.time()
        emit('phase',phase=phase)
        resident={'gaming':1,'party':2,'mixed':2,'turnover':2}.get(phase,0)
        with pair(47000+ordinal*8,resident) as check:
            with ExitStack() as support:
                if phase=='cleanup':
                    holders=[support.enter_context(child('./'+name,'hold')) for name in ('voice','web','auth')]
                for part in range(1 if short else blocks):
                    mode=MODE[(ordinal if not short else part)%3]
                    hz=(64,144,240)[part%3]
                    begin=time.monotonic()
                    emit('window',phase=phase,ordinal=ordinal,mode=mode,rate=hz)
                    if phase=='decisions':
                        for j in range(2 if short else 20):
                            b=48000+completed*2
                            action=('allow','block')[completed%2]
                            scope=('current-current','any-any')[(completed//2)%2]
                            scenario(b,action,scope,'ipc','crash' if completed%5==4 else 'cycle',
                                     offset=(completed%100)*140)
                            completed+=1
                            emit('cycle',completed=completed,base=b,action=action,mode=scope)
                            until=begin+(j+1)*(5 if short else 15)
                            time.sleep(max(0,until-time.monotonic()))
                    else:
                        if phase=='cleanup':
                            holders[part].stdin.close()
                            holders[part].wait(timeout=2)
                        bench(phase,5 if short else 300,hz,check)
                    current=state()
                    require(current['generation']==first['generation'] and digest(current)==saved,'durable state drift')
                    require(not any(e['state']=='awaiting-decision' for e in current.get('events',[])),'unresolved prompt')
                    emit('checkpoint',ordinal=ordinal,phase=phase,elapsed=time.monotonic()-start,
                         seconds=time.monotonic()-begin,sessions=len(inventory()),cycles=completed)
                    ordinal+=1
        emit('timeline',phase=phase,start=t,end=time.time())
    require(completed==(2 if short else 120) and not inventory(),'incomplete lifecycle count')
    emit('finished',elapsed=time.monotonic()-start,completed=completed,windows=ordinal,policy=digest(state()))


if __name__=='__main__':
    require(len(sys.argv)==2 and sys.argv[1] in ('pilot','four-hours'),'duration')
    campaign(sys.argv[1]=='pilot')
