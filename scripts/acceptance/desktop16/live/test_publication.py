"""Offline controls for the isolated guest's policy expiry oracle."""
import unittest
from unittest.mock import Mock, patch

import publication as oracle


def audit(source="user", port=24130, loss=0, allowed=True):
    record = {"kind": "final", "decision": {"source": source},
              "flow": {"local": f"local:{port}", "remote": "remote:45821"}}
    other = {"kind": "final", "decision": {"source": "process_session"},
             "flow": {"local": "local:24080", "remote": "remote:45820"}}
    return {"decision_log": {"records": [record, other] if allowed else [record], "health": {
        "state": "ok", "dropped": loss, "write_failures": 0, "lost_in_failures": 0}}}


class Expiry(unittest.TestCase):
    def exercise(self, *logs, arrived=False, asked=True):
        trial = Mock(base=45820, denied=16, permitted=11)
        trial.send.return_value = {11}
        trial.receive.return_value = {11} if arrived else set()
        with (patch.object(oracle, "time") as clock,
              patch.object(oracle, "inventory", return_value=set()),
              patch.object(oracle, "state", return_value={"generation": 1}),
              patch.object(oracle, "pending", return_value={24130: "id"} if asked else {}),
              patch.object(oracle, "once") as once,
              patch.object(oracle, "api", side_effect=logs),
              patch.object(oracle, "emit")):
            clock.monotonic.return_value = 10
            clock.time.return_value = 15
            try:
                oracle.after_expiry(trial, object(), 14, 1)
            finally:
                if asked and not arrived:
                    once.assert_called_once_with("id", "allow")
                    trial.witness.assert_called_once_with({11}, "id", "after-expiry-fresh-allow")
                else:
                    once.assert_not_called()

    def test_wait_for_record(self):
        self.exercise(audit(port=24111), audit())

    def test_wrong_credit_does_not_retry_until_green(self):
        with self.assertRaises(RuntimeError):
            self.exercise(audit("process_session"), audit())

    def test_missing_other_service_record(self):
        with self.assertRaises(RuntimeError):
            self.exercise(audit(allowed=False))

    def test_receipt_before_decision(self):
        with self.assertRaises(RuntimeError):
            self.exercise(audit(), arrived=True)

    def test_no_prompt(self):
        with self.assertRaises(RuntimeError):
            self.exercise(audit(), asked=False)

    def test_audit_loss(self):
        with self.assertRaises(RuntimeError):
            self.exercise(audit(loss=1))


if __name__ == "__main__":
    unittest.main()
