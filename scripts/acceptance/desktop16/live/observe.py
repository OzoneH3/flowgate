"""Small bounded status sampler, synthetic guests only."""
import os
import subprocess as sp
import sys
import time
from pathlib import Path
from guest import check_guest, api, emit, require
from workload import digest


def sample(pid):
    r=api('connection-check-status')
    generation=r['generation']
    health=r['queue_health']
    view=api(omit_activity=True)
    require(view['generation']==generation,'generation')
    rules=digest(view)
    require(r['enforcement']['state']=='active' and r['enforcement']['profile']=='both' and
            r['protection']['state']=='active', 'Both protection')
    queues={str(x['queue']):{k:x[k] for k in ('generation','counters','gauges','saturated','shared_admission_limits') if k in x}
            for x in health['sessions'] if not x.get('stopped_at')}
    require(set(queues)=={'101','102'},'queue layout')
    runtime=api('upload-status',generation=generation)['upload_shaping']['daemon_runtime']
    proc=Path('/proc')/str(pid)
    stat=proc.joinpath('stat').read_text().split(') ')[1].split()
    tick=os.sysconf('SC_CLK_TCK')
    cpu=(int(stat[11])+int(stat[12]))/tick
    rss=int(stat[21])*os.sysconf('SC_PAGE_SIZE')
    files=len(sp.check_output(['sudo','-n','ls','-1',str(proc/'fd')]).splitlines())
    service=dict(x.split() for x in Path('/sys/fs/cgroup/system.slice/flowgate.service/cpu.stat').read_text().splitlines())
    sessions=view.get('process_sessions') or []
    pending=sum(e['state']=='awaiting-decision' for e in view.get('events',[]))
    return dict(gen=generation,pid=pid,start=stat[19],source=r['build']['source'],sha=r['build']['executable_sha256'],
                protection='both',queues=queues,health=health['state'],holders=r['holder_enumeration'],
                accelerated={k:v for k,v in r.get('socket_authorization',{}).items() if type(v) in (str,int,bool)},
                policy=rules,permissions=len(sessions),pending=pending,service_cpu=int(service['usage_usec'])/1e6,
                cpu=cpu,rss=rss,fd=files,allocated=runtime['/gc/heap/allocs:bytes'],live=runtime['/gc/heap/live:bytes'],
                gc=runtime['/gc/cycles/total:gc-cycles'],goroutines=runtime['/sched/goroutines:goroutines'],
                vcpu=Path('/proc/stat').read_text().splitlines()[0].split()[1:9])


def observe(seconds,stop):
    check_guest()
    require(1<=seconds<=17500 and stop.isalnum(),'duration')
    pid=int(sp.check_output(['systemctl','show','-p','MainPID','--value','flowgate.service']))
    begin=time.monotonic()
    t=begin
    first=None
    while True:
        t0=time.monotonic()
        v=sample(pid)
        identity=(v['gen'],v['start'],v['policy'],v['source'],v['sha'],[q['generation'] for _,q in sorted(v['queues'].items())])
        if first is None:
            first=identity
        emit('observation',cost_ms=1000*(time.monotonic()-t0),elapsed=time.monotonic()-begin,**v)
        require(first==identity,'daemon, queues or policy changed')
        if Path(stop).exists() or time.monotonic()>=begin+seconds:
            return
        t+=5
        time.sleep(max(0,t-time.monotonic()))


if __name__=='__main__':
    observe(int(sys.argv[1]),sys.argv[2])
