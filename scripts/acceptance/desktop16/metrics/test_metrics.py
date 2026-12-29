"""Small regression fixtures. Synthetic numbers never enter measured reports."""
import csv
import json
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from analyze import metrics, save, selection
from network import compare
from series import KERNEL, PRIMARY, QUEUE_COUNTERS, guest_interval, ui_interval, visibility


def guest(t):
    queue = dict(counters=dict.fromkeys(QUEUE_COUNTERS, "0"), generation="q", saturated=False,
                 gauges=dict(**dict.fromkeys(PRIMARY, "0"), attribution_packets=0,
                             kernel=dict(**dict.fromkeys(KERNEL, 0), packets=0)))
    return dict(t=t, elapsed=t, event="observation", gen="test", sha="build", source="rev",
                pid=1, start="1", protection="both", policy="r", permissions=0, pending=0,
                cost_ms=10, rss=1048576, live=1048576, fd=7, goroutines=40, cpu=t*.25,
                service_cpu=t*.30, allocated=t*1000000, gc=t, queues={"101":queue, "102":queue.copy()},
                holders=dict(iterator_tables=t*100, fallback_tables=1, proc_tables=1),
                accelerated=dict(fast_packets=t, published=0, checks=1), vcpu=[t*2,0,0,t*8,0,0,0,0])


def ui(t):
    return dict(t=t, event="sample", state="tray", windows=[dict(main=True,min=False,visible=False)],
                processes=[dict(type="Browser",pid=3,cpu=t/2,rss=4),dict(type="Tab",pid=7,cpu=t/4,rss=5)],
                retained=0, rows=8, heap=1234, roundtrip=1)


class Recount(unittest.TestCase):
    def setUp(self):
        self.issues = []

    def flag(self, issue, description):
        self.issues.append(issue)

    def test_no_deltas_across_generation_time_or_policy(self):
        for key in ("gen", "sha", "policy", "t", "start", "elapsed"):
            a,b=guest(10),guest(15)
            b[key]=9
            self.assertIsNone(guest_interval(a,b,self.flag),key)
        a,b=guest(10),guest(15)
        b["queues"]["101"]["generation"]="changed"
        self.assertIsNone(guest_interval(a,b,self.flag))

    def test_missing_read_keeps_full_rate_denominator(self):
        a,b=guest(10),guest(20)
        b["queues"]["101"]["shared_admission_limits"]={"global_packet_refusals":"15"}
        result, queues=guest_interval(a,b,self.flag)
        self.assertIn("missing API window",self.issues)
        self.assertEqual(result["alloc_mb_s"],1)
        self.assertEqual(result["daemon_pct"],25)
        self.assertEqual(result["service_pct"],30)
        self.assertEqual(queues[0]["global_packet_refusals"],15)
        self.assertNotIn("global_packet_refusals",queues[1])

    def test_reset_or_partial_data_is_unknown(self):
        a,b=guest(10),guest(15)
        a["queues"]["101"]["counters"]["verdict_failures"]="1"
        b.pop("gc")
        result,_=guest_interval(a,b,self.flag)
        self.assertIsNone(result["verdict_failures"])
        self.assertIsNone(result["gc_s"])
        self.assertIn("counter decreased",self.issues)

    def test_no_cross_boundary_apportionment(self):
        windows=[dict(window=1,start=1,end=6),dict(window=2,start=6,end=9)]
        self.assertEqual(selection(windows,4,7),0)
        self.assertEqual(selection(windows,6,9),2)

    def test_observed_mode_and_renderer_change(self):
        a,b=ui(10),ui(15)
        b["windows"][0]["min"]=True
        self.assertEqual(visibility(b),"minimized")
        b["processes"][1]["pid"]=11
        result=ui_interval(a,b,self.flag)
        self.assertFalse(result["same_state"])
        self.assertEqual(result["main_pct"],50)
        self.assertIsNone(result["renderer_pct"])

    def test_missing_receiver_remains_unknown(self):
        counts=dict(Sent=2,Unique=1,Connections=1,Errors=0)
        row=dict(clients={"voice":{"counts":counts}},peer={},phase="social")
        record,=compare(row,self.flag)
        self.assertIsNone(record["received"])
        self.assertEqual(record["missing_completions"],1)
        self.assertIn("missing receiver counters",self.issues)

    def test_campaign_with_decisions_and_idle(self):
        with TemporaryDirectory() as d:
            base=Path(d)
            def stream(name, records):
                path=base/name
                path.write_text("".join(json.dumps(r)+"\n" for r in records))
                return path
            ticks=range(5,66,5)
            log=[]
            for i,phase in enumerate(("initial-idle","decisions","recovered-idle")):
                t=5+i*20
                log.append(dict(t=t,event="window",phase=phase,mode="tray",ordinal=i))
                if i!=1:
                    log.append(dict(t=t+20,event="network",phase="idle",seconds=20,rate=0))
                log.append(dict(t=t+20,event="checkpoint",phase=phase,ordinal=i))
            tables=defaultdict(list)
            metrics("smoke",stream("s",map(guest,ticks)),stream("w",log),
                    stream("e",map(ui,ticks)),None,0,tables)
            save(base,tables)
            self.assertEqual(tables["CHECKS"],[])
            self.assertEqual(tables["PHASES"][1]["recorded_guest_s"],20)
            self.assertEqual(tables["COOLDOWN"][0]["observed"],"hidden")
            with (base/"PHASES.csv").open() as f:
                self.assertEqual(len(list(csv.DictReader(f))),3)
            self.assertIn("Desktop workload lab",(base/"index.html").read_text())


if __name__=="__main__":
    unittest.main()
