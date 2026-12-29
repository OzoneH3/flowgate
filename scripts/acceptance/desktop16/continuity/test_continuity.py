"""Small offline negative controls. These synthetic rows are never included in evidence."""
import unittest

from audit import Audit
from lifecycle import PLAN, block, check_exchanges, cycle, offered, submission
from observation import Clock, cards, resources, service_identity


def delivery(stage, allow, n, total):
    return dict(base=48000, event="delivery", stage=stage, allow=allow, sent=n,
                received=n if allow else 0, distinct_sources=n, received_total=total,
                unexpected_total=0, t=1.0)


def construct(index):
    action = "block" if index % 2 else "allow"
    scope = "any-any" if index % 4 >= 2 else "current-current"
    port = 48000 + index * 2
    crash = index % 5 == 4
    ok = action=="allow"
    rows = [
        dict(event="scenario",action=action,mode=scope,plan="crash" if crash else "cycle",
             source="rev",binary="sha",policy="rules",via="ipc"),
        dict(event="review",n=8,via="ipc",action=action,scope=scope,eligibility=["process"]),
        dict(event="confirm",matching=8,settled=[("allowed" if ok else "blocked")]*8,elapsed_ms=1),
        delivery("initial",ok,8,8*ok), delivery("turnover",ok,12,20*ok),
    ]
    n = 20*ok
    if crash:
        for i in range(2):
            expected = scope=="current-current" or ok
            n += expected
            rows.append(delivery("alternate" if scope=="any-any" else "excluded-destination",
                                 expected,1,n))
    rows.extend([
        delivery("sibling",True,1,n+1),
        dict(event="exercise",permissions=1,sequence_delta=13),
        dict(event="retired",launcher_alive=True,latency_ms=111),
        delivery("relaunch",True,1,n+2),
        dict(event="verified",policy="rules",permitted=n+2,peer=n+2,blocked=20+2*crash-n,
             remaining=0,created=1),
        dict(event="cycle",action=action,mode=scope,completed=index+1),
    ])
    for i, row in enumerate(rows):
        row.update(base=port,t=i/10)
    return rows


class Continuity(unittest.TestCase):
    def setUp(self):
        self.audit=Audit("rev","sha",False)
        self.audit.policy="rules"
        self.audit.generation="generation"

    def test_schedule(self):
        self.assertEqual(sum(blocks for phase,blocks in PLAN)*300,4*3600)
        self.assertEqual(dict(PLAN)["decisions"]*20,120)

    def test_cycle_variants(self):
        for i in range(20):
            cycle(self.audit,construct(i),i)
        self.assertEqual(self.audit.errors,[])
        self.assertEqual(len(self.audit.cycles),20)

    def test_relaunch_missing(self):
        rows=construct(1)
        del rows[-3]
        cycle(self.audit,rows,1)
        self.assertEqual(self.audit.verdict,"FAIL")

    def test_stale_after_crash(self):
        rows=construct(9)
        rows[-2]["remaining"]=1
        cycle(self.audit,rows,9)
        self.assertEqual(self.audit.verdict,"FAIL")
        self.assertFalse(self.audit.cycles[0]["verified"])

    def test_wrong_settlement(self):
        rows=construct(1)
        rows[2]["settled"][0]="allowed"
        submission(self.audit,rows[1:3],48002,"block","current-current")
        self.assertEqual(self.audit.verdict,"FAIL")

    def test_blocked_packet_in_place_of_permitted(self):
        checks=[delivery("initial",False,8,1),delivery("sibling",True,1,1)]
        checks[0]["received"]=1
        checks[1]["received"]=0
        check_exchanges(self.audit,checks,[("initial",False,8),("sibling",True,1)])
        self.assertEqual(self.audit.verdict,"FAIL")

    def test_short_window(self):
        block(self.audit,[dict(event="window",phase="initial-idle",ordinal=0,rate=64,
                               mode="visible",t=0),
                          dict(event="network",phase="idle",rate=0,t=25,seconds=25,clients={}),
                          dict(event="checkpoint",phase="initial-idle",ordinal=0,sessions=0,
                               cycles=0,t=25,seconds=25)],0,"initial-idle",0)
        self.assertEqual(self.audit.verdict,"FAIL")

    def test_short_offered_load(self):
        offered(self.audit,dict(seconds=300,clients={"game":{"counts":
                dict(Unique=1,Sent=1,Errors=0)}},
                peer={"receiver":{"game":{"counts":{"Unique":1}}}}),64,0)
        self.assertEqual(self.audit.verdict,"FAIL")

    def test_generation_change(self):
        q=dict(generation="Q",counters=dict(receive_failures=0,verdict_failures=0,
                                         deadline_rejections=0),saturated=False,
               gauges=dict(kernel=dict(queue_drops=0,user_drops=0)))
        row=dict(policy="rules",source="rev",sha="sha",gen="generation",pid=1,start=1,
                 protection="both",t=0,elapsed=0,queues={"101":q,"102":q},permissions=0,
                 pending=0,health="ready")
        service_identity(self.audit,[row,dict(row,t=5,elapsed=5,gen="new")])
        self.assertEqual(self.audit.verdict,"FAIL")

    def test_late_card_discounting_clock_offset(self):
        clock=Clock([dict(host=10,offset=1,uncertainty=.05),
                     dict(host=30,offset=1.1,uncertainty=.05)])
        self.audit.controls=[(10,48000,"initial")]
        cards(self.audit,[dict(event="card",text="Port 48000",t=11),
                          dict(event="card",text="Port 48000",t=22)],clock)
        self.assertEqual([x["late_or_unmatched"] for x in self.audit.cards],[False,True])

    def test_resource_threshold(self):
        row=dict(fd=1,rss=0,live=0,pending=0,permissions=0,goroutines=1)
        resources(self.audit,{("initial-idle","visible"):[row]*24,
                              ("recovered-idle","visible"):[dict(row,fd=11)]*24})
        self.assertTrue(any(x["review"] and x["metric"]=="fd" for x in self.audit.cooldown))


if __name__=="__main__":
    unittest.main()
