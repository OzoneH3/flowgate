import unittest
from unittest.mock import Mock

from test_controller import m1


class ClassEditTests(unittest.TestCase):
    def setUp(self):
        c = self.c = object.__new__(m1.Controller)
        c.retarget = True
        c.pin = 'private'
        c.bindings = {str(i): {'app': 'a', 'zone': 'local'} for i in range(129)}
        c.class_ids = lambda app, zone: ('5', '7')
        c.refresh_during_apply = Mock()
        c.kernel_worker = Mock()
        c.publish_binding = Mock(side_effect=AssertionError('edit cannot renew'))

    def test_edit_observes_retirement_and_repairs_transient_target(self):
        c = self.c
        live = {k: ('5', '7') for k in c.bindings}

        def refresh():
            if c.refresh_during_apply.call_count == 2:
                del c.bindings['65']
                del live['65']
                live['66'] = ('5', '0')

        def exchange(batch):
            for op, pin, cookie, upload, download in batch:
                self.assertEqual((op, pin), ('retarget', c.pin))
                self.assertIn(cookie, live)
                live[cookie] = upload, download
            return [''] * len(batch)

        c.refresh_during_apply.side_effect = refresh
        c.kernel_worker.exchange.side_effect = exchange
        c.update_class_ids()
        self.assertEqual([len(a.args[0]) for a in c.kernel_worker.exchange.call_args_list], [64, 63, 1])
        self.assertEqual(live, {k: ('5', '7') for k in c.bindings})

    def test_short_group_is_fatal(self):
        self.c.kernel_worker.exchange.return_value = [''] * 63
        with self.assertRaisesRegex(RuntimeError, 'incomplete class change'):
            self.c.update_class_ids()
        self.c.kernel_worker.exchange.assert_called_once()
