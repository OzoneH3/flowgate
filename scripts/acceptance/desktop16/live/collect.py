"""Orchestrate the disposable KVM adapter and virtual display, never the host daemon."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def guest(command, **kw):
    return sp.Popen(['./guest','cd bench; '+command], text=True, **kw)


def sync():
    samples=[]
    for _ in range(3):
        start=time.time()
        with guest('python3 -B -c "from guest import *; check_guest(); print(time.time())"',stdout=sp.PIPE) as p:
            remote=float(p.communicate(timeout=10)[0])
            end=time.time()
            check(p.returncode==0,'clock probe')
        samples.append(dict(host=start,offset=(start+end)/2-remote,uncertainty=(end-start)/2))
    return min(samples,key=lambda s:s['uncertainty'])


def collect(directory,ui,mode):
    check(mode in ('pilot','four-hours'),'duration')
    check(Path(os.environ['D']).resolve()==Path.cwd() and Path('bridge/control').is_socket(),'lab only')
    check(directory.isalnum() and ui.isalnum(),'paths')
    display=Path(ui)
    check((display/'ready').is_file() and not (display/'target').exists(),'unattended GUI not ready')
    out=Path(directory)
    out.mkdir(mode=0o700)
    def write(name,s):
        with (out/name).open('a') as f:
            f.write(s+'\n')
            if name in ('checkpoints','sync'):
                f.flush()
                os.fsync(f.fileno())
    write('sync',json.dumps(sync()))
    with (out/'status').open('x') as history, (out/'diagnostics').open('x') as err:
        stop='end'+directory
        sampler=guest('python3 -Bu observe.py 17000 '+stop,stdout=history,stderr=err)
        driver=None
        try:
            driver=guest('python3 -Bu sustain.py '+mode,stdout=sp.PIPE,stderr=err)
            finished=False
            for line in driver.stdout:
                write('campaign',line.strip())
                v=json.loads(line)
                event=v['event']
                check(sampler.poll() is None,'sampler stopped early')
                check(not (display/'fault').exists() and time.time()-(display/'events.jsonl').stat().st_mtime<35,
                      'renderer crash, error or missing heartbeat')
                if event=='window':
                    check(v['mode'] in ('visible','tray','minimized'),'visibility')
                    (display/'mode.tmp').write_text(v['mode'])
                    (display/'mode.tmp').replace(display/'mode')
                if event=='timeline':
                    write('sync',json.dumps(sync()))
                    write('timeline',line.strip())
                if event=='network':
                    write('windows',line.strip())
                if event in ('begin','checkpoint','cycle','finished'):
                    write('checkpoints',line.strip())
                if event=='finished':
                    finished=True
            check(driver.wait(timeout=10)==0 and finished,'incomplete run')
        finally:
            if driver and driver.poll() is None:
                driver.terminate()
            with guest('touch '+stop) as p:
                p.wait(timeout=15)
            check(sampler.wait(timeout=18)==0,'sampler error')
    write('sync',json.dumps(sync()))
    (out/'complete').write_text('collection finished, replay required\n')


if __name__=='__main__':
    collect(*sys.argv[1:])
