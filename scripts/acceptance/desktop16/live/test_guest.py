"""Offline harness controls. No socket or daemon needed."""
import unittest
from unittest.mock import patch
import guest
from challenge import snapshot
from workload import digest


class Checks(unittest.TestCase):
    def test_guest_guard(self):
        with patch('guest.os.uname') as name, patch('guest.socket.socket') as dial:
            name.return_value.nodename = 'somewhere-else'
            with self.assertRaises(RuntimeError):
                guest.api('list')
            dial.assert_not_called()

    def test_exact_coverage(self):
        view = {41: {}, 47: {}}
        self.assertIsNone(snapshot(lambda: view, [41]))
        self.assertIsNone(snapshot(lambda: view, [41, 47, 51]))
        self.assertEqual(snapshot(lambda: view, [47, 41]), view)

    def test_rule_digest(self):
        self.assertEqual(digest({}), digest({'rules': []}))
        self.assertNotEqual(digest({'rules': [{'action': 'allow'}]}),
                            digest({'rules': [{'action': 'block'}]}))


if __name__ == '__main__':
    unittest.main()
