"""Offline negative controls for the guest receipt and lifetime tests."""
import unittest
from unittest.mock import patch

from sessions import Trial
from sustain import PLAN


class Receipts(unittest.TestCase):
    def setUp(self):
        self.trial = Trial(45100, None)

    def verify(self, source, allowed, arrivals, initial=0):
        trial = self.trial
        trial.expected.update({i + 1: (p, 2, trial.base) for i, p in enumerate(source)})
        trial.permitted = initial
        messages = [dict(ID=i, Source=p, Destination=trial.base, Address=2,
                         Sent=1000, Received=2000) for i, p in arrivals]
        with patch("sessions.exchange", return_value=messages), patch("sessions.emit"):
            trial.verify(set(range(initial+1, len(source)+1)), allowed, "self-test", 0)

    def test_individual_service_witness(self):
        trial = self.trial
        trial.expected[9] = (22001, 3, 45101)
        trial.observed[9] = dict(ID=9, Source=22001, Address=3, Destination=45101)
        with patch("sessions.emit") as emit:
            trial.witness({9}, {"id": "second"}, "service")
            emit.assert_called_once_with("receipt", stage="service", request_id="second",
                                         label=9, source=22001, address=3, destination=45101)
            trial.observed[9]["Destination"] = 45100
            with self.assertRaises(RuntimeError):
                trial.witness({9}, {"id": "second"}, "service")
            self.assertEqual(emit.call_count, 1)

    def test_out_of_order_but_unique(self):
        self.verify([17000, 17001], True, [(2, 17001), (1, 17000)])

    def test_lost_and_duplicate(self):
        for rows in ([], [(1, 17000)] * 2, [(2, 17000)], [(1, 17001)]):
            with self.subTest(rows=rows), self.assertRaises(RuntimeError):
                self.trial = Trial(45100, None)
                self.verify([17000], True, rows)

    def test_late_blocked_cannot_replace_missing_allow(self):
        self.verify([17000], False, [])
        self.trial.expected[2] = (17001, 2, 45100)
        with patch("sessions.exchange", return_value=[
            dict(ID=1, Source=17000, Destination=45100, Address=2, Sent=1000, Received=2000)
        ]), patch("sessions.emit"), self.assertRaises(RuntimeError):
            self.trial.verify({2}, True, "late", 0)

    def test_initial_and_after_exit(self):
        self.verify([17000], True, [(1, 17000)])
        self.verify([17000, 17001], False, [], initial=1)
        self.assertEqual((self.trial.permitted, self.trial.denied), (1, 1))

    def test_measured_duration(self):
        self.assertGreaterEqual(sum(n for _, n in PLAN) * 300, 14400)
        self.assertGreaterEqual(dict(PLAN)["decisions"] * 20, 100)


if __name__ == "__main__":
    unittest.main()
