"""Measure retry policy in the guest independently of UI click pacing."""
from challenge import HOST, api, check_guest, emit, require, snapshot, sp, socket, time, sys, json, wait


def run(port,group=False):
    check_guest()
    start = api(omit_activity=True)
    require(start['enforcement']['state'] == 'active' and start['enforcement']['profile'] == 'both', 'not active')
    gen = start['generation']
    def pending():
        v = api(omit_activity=True)
        require(gen == v['generation'], 'daemon')
        return {int(e['flow']['local'].split(':')[-1]): e for e in v.get('events', [])
                if e['state']=='awaiting-decision' and e['flow']['remote']==f'{HOST}:{port}'}
    def send(s):
        src = s.getsockname()[1]
        data = str(src).encode()
        require(s.send(data)==len(data), 'local send')
        return src
    def connect():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((HOST,port))
        return s
    def decide(e, action='block'):
        api('decide',generation=gen,id=e['id'],action=action,scope='once')
    with sp.Popen(['sudo','-n','ip','netns','exec','far','runuser','-u','lab','--',
                   'python3','-Bu','challenge.py','peer',str(port)],
                  stdin=sp.PIPE, stdout=sp.PIPE, text=True) as proc, connect() as s:
        try:
            require(proc.stdout.readline().strip()=='ready','peer')
            def check(expected):
                proc.stdin.write('count\n')
                proc.stdin.flush()
                require(json.loads(proc.stdout.readline())==expected,'unexpected delivery')
            old=send(s)
            retained=[]
            if group:
                retained=[connect() for _ in range(7)]
                sources=[old]+[send(x) for x in retained]
                v=wait(lambda:snapshot(pending,sources))
                token=v[old]['block_group']
                require(all(x['block_group']==token and x['block_group_count']==8 for x in v.values()),'group')
                ids=sorted(x['id'] for x in v.values())
                reply=api('block-group-once',generation=gen,block_group=token,event_ids=ids)['block_group_result']
                require(reply['blocked']==8 and len(reply['members'])==8 and not reply['skipped'],'partial block')
            else:
                first=wait(lambda:snapshot(pending,[old]))[old]
                decide(first)
            t=time.monotonic()
            emit('initial',group=group,port=port,source=start['build']['source'])
            # Offsets from the initial decision, not a series of relative sleeps.
            sockets=[]
            for ms in (50,250,1000,5000,15000,30000):
                new=connect()
                sockets.append(new)
                time.sleep(max(0,t+ms/1000-time.monotonic()))
                at=1000*(time.monotonic()-t)
                send(s)
                fresh=send(new)
                wait(lambda:fresh in pending())
                time.sleep(.075)
                row=pending()
                for e in row.values():
                    decide(e)
                check([])
                emit('pair',target_ms=ms,actual_ms=at,fresh=fresh in row,same=old in row,
                     decisions=len(row),outstanding=len(pending()))
            with connect() as control:
                src=send(control)
                decide(wait(lambda:snapshot(pending,[src]))[src],'allow')
                time.sleep(1.3)
                check([[src,port]])
            end=api(omit_activity=True)
            require(not pending() and start.get('rules')==end.get('rules') and
                    start.get('process_leases')==end.get('process_leases'),'state')
            emit('verified',blocked_receipts=0,positive_control=1)
        finally:
            proc.stdin.close()
            proc.wait(timeout=3)


if __name__=='__main__':
    port=int(sys.argv[1])
    require(45000<=port<49000,'port')
    run(port,sys.argv[2:]==['group'])
