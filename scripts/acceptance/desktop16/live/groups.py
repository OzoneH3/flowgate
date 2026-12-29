"""Measure grouped IPC within the independent retained-packet bound."""
import time
from collections import Counter
from sessions import child, Trial, state, pending, inventory, once
from guest import wait, require, api, emit, check_guest
from workload import digest


def batch(n,base):
    start=state()
    saved=digest(start)
    require(not inventory() and 2<=n<=64,'busy')
    with child('sudo','-n','ip','netns','exec','far','runuser','-u','lab','--','./player','peer',str(base)) as peer:
        with child('./player') as actor:
            t=Trial(base,peer)
            # Keep all holders attached. No more than 16 new requests per second.
            for i in range(n):
                t.send(actor,30000+i)
                time.sleep(.068)
            def full():
                p=pending(base)
                return p if len(p)==n else None
            group=wait(full,4)
            require(not t.receive(),'held packet arrived')
            ids=sorted(x['id'] for x in group.values())
            offer=group[30000]['block_group']
            require(all(x['block_group']==offer and x['block_group_count']==n for x in group.values()),'membership')
            begin=time.monotonic()
            reply=api('block-group-once',block_group=offer,event_ids=ids,generation=start['generation'])['block_group_result']
            ms=1000*(time.monotonic()-begin)
            outcomes=Counter(x['status'] for x in reply['members'])
            require([x['id'] for x in reply['members']]==ids,'member accounting')
            remaining=pending(base)
            emit('batch',count=n,ms=ms,remaining=len(remaining),statuses=outcomes,client_timeout=ms>=3500)
            for x in remaining.values():
                once(x,'block')
            t.verify(set(range(1,n+1)),False,'group')
            time.sleep(1.05)
            t.control(actor,30200,'fresh')
            time.sleep(.8)
            require(len(t.receive())==1 and not pending(base) and not inventory() and
                    saved==digest(state()),'late receipt or drift')
            emit('checked',count=n,explicit_cleanup=len(remaining),expected=outcomes['blocked']==n and not remaining)


if __name__=='__main__':
    check_guest()
    view = state()
    emit("begin", source=view["build"]["source"], sha=view["build"]["executable_sha256"],
         generation=view["generation"])
    for i,n in enumerate((2,8,9,16,32,64)):
        batch(n,45600+4*i)
    require(state()["generation"] == view["generation"], "generation drift")
