import unittest

from tcp_journal import expected_goal
from udp_overlap import compare, timeline


def fixture(stop):
    web = []
    for i in range(3072):
        t = expected_goal(i, -1)
        web.append(dict(Seq=i, Goal=t, Start=t, Connect=t+stop, End=t+stop,
                        Err="timeout", Bytes=0, Local=""))
    senders = {"web": dict(StartUs=300, Sent=web)}
    for stream in ("game", "voice"):
        rates = [64]*5 + [144]*5 + [240]*10 if stream == "game" else [50]*20
        sent = []
        for second, hz in enumerate(rates):
            for i in range(hz):
                t = second * 1_000_000 + i * 1_000_000 // hz
                sent.append(dict(Seq=len(sent), Goal=t, Start=t+3000, Local="sender"))
        senders[stream] = dict(StartUs=300, Sent=sent, Replies=[])
    senders["voice"]["Replies"] = [
        dict(Token="trial/voice/0", End=24000), dict(Token="trial/voice/0", End=8000)]
    late = [dict(Token="trial/voice/0", Source="sender", Port=43102)]
    return dict(tag="trial", d=20, t=300, rates={"web": -1},
                hits=[], late=late, senders=senders)


class OverlapTest(unittest.TestCase):
    def test_deadlines_and_execution_masks(self):
        rows = list(compare(fixture(20000), fixture(40000)))
        a, b = [r for r in rows if r["stream"] == "voice" and r["mask"] == "common"]
        self.assertEqual((a["offered"], b["offered"]), (6, 6))
        self.assertEqual((a["active"], b["active"]), (3, 6))
        self.assertEqual((a["replied"], a["received"]), (1, 1))
        self.assertEqual(a["rtt_p99_us"], 5000)
        self.assertEqual((a["by_5ms"], a["by_10ms"]), (0, 1))
        self.assertTrue(all(r["rtt_p99_us"] is None for r in rows if r["stream"] == "game"))

    def test_missing_peer(self):
        doc = fixture(1)
        doc["late"].clear()
        with self.assertRaisesRegex(ValueError, "corresponding"):
            timeline(doc, "voice")

    def test_wrong_tuple(self):
        doc = fixture(1)
        doc["late"][0]["Port"] += 1
        with self.assertRaisesRegex(ValueError, "tuple"):
            timeline(doc, "voice")

    def test_different_schedule(self):
        doc = fixture(1)
        doc["senders"]["game"]["Sent"][1]["Goal"] += 1
        with self.assertRaisesRegex(ValueError, "schedule"):
            list(compare(fixture(1), doc))


if __name__ == "__main__":
    unittest.main()
