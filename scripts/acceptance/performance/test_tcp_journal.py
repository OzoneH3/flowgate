import unittest

from tcp_journal import attempts, expected_goal, summarize


def fixture():
    # The four arrivals include queueing before dispatch, a dial failure,
    # an unstarted arrival and a successful dial with a read failure.
    rows = [
        dict(Seq=0, Goal=0, Start=20_000, Connect=25_000, End=28_000,
             Bytes=8, Err="", Local="10.79.0.1:50001"),
        dict(Seq=1, Goal=250_000, Start=250_000, Connect=260_000, End=260_000,
             Bytes=0, Err="connection refused", Local=""),
        dict(Seq=2, Goal=500_000, Start=0, Connect=0, End=0, Never=True,
             Bytes=0, Err="generator capacity", Local="", Timeout=False),
        dict(Seq=3, Goal=750_000, Start=751_000, Connect=751_500, End=4_751_500,
             Bytes=0, Err="read timeout", Local="10.79.0.1:50002", Timeout=True),
    ]
    hit = dict(Token="t/web/0", Source=rows[0]["Local"], Port=43201, Us=27_000)
    return dict(tag="t", t=1000, d=1, rates={"web": 4}, hits=[], late=[hit],
                senders={"web": dict(StartUs=1000, Sent=rows)})


class JournalTest(unittest.TestCase):
    def test_deadlines_include_dispatch_and_never_omit_failed_work(self):
        rows = list(attempts(fixture()))
        self.assertIsNone(rows[1]["established_us"])
        self.assertIsNone(rows[2]["start_us"])
        self.assertEqual(rows[0]["peer_us"], 26_000)
        result = summarize(rows)
        self.assertEqual(result["scheduled"], 4)
        self.assertEqual(result["never_started"], 1)
        self.assertEqual(result["dial_failed"], 1)
        self.assertEqual(result["timeout_unknown"], 1)
        self.assertEqual(result["timeout_flagged"], 1)
        self.assertEqual(result["established"], 2)
        self.assertEqual(result["peer"], 1)
        self.assertEqual(result["echoed"], 1)
        self.assertEqual(result["successful_dial_us"][50], 500)
        self.assertEqual(result["successful_dial_us"][99], 5000)
        self.assertEqual(result["scheduled_to_established_within_ms"][10], 1)
        self.assertEqual(result["scheduled_to_established_within_ms"][25], 2)
        self.assertIsNone(summarize(rows[1:3])["successful_dial_us"][99])

    def test_mismatched_tuple_marker_and_duplicate_are_rejected(self):
        for field, value in [("Source", "10.79.0.1:50002"), ("Port", 43202),
                             ("Token", "t/web/3"), ("Token", "old/web/0")]:
            journal = fixture()
            journal["late"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                list(attempts(journal))
        journal = fixture()
        journal["hits"] = journal["late"]
        with self.assertRaises(ValueError):
            list(attempts(journal))

    def test_missing_peer_stays_unconfirmed(self):
        journal = fixture()
        journal["late"] = []
        self.assertEqual(summarize(attempts(journal))["echo_without_peer"], 1)

    def test_missing_attempt_and_inconsistent_clock_are_rejected(self):
        journal = fixture()
        journal["senders"]["web"]["Sent"].pop()
        with self.assertRaises(ValueError):
            list(attempts(journal))
        journal = fixture()
        journal["senders"]["web"]["Sent"][1]["Connect"] = 0
        with self.assertRaises(ValueError):
            list(attempts(journal))

    def test_burst_schedule(self):
        for index, seconds in [(0, 0), (511, 0), (512, 5), (1023, 5),
                               (1024, 10), (3071, 10)]:
            self.assertEqual(expected_goal(index, -1), seconds * 1_000_000)


if __name__ == "__main__":
    unittest.main()
