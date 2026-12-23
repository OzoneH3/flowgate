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

    def test_zone_conversion_withdraws_only_changed_direction_before_delete(self):
        c = self.c
        c.bindings = {'wine': {'app': 'a', 'wine_until_ns': 123},
                      'native': {'app': 'a'}, 'other': {'app': 'b'}}
        c.apps = {'a': {'minor': 7}}
        c.policy_apps = {'a': {}}
        c.class_state = {'dl': {7: {}}, 'ul': {5: {}}}
        c.next_minor = 8
        c.zone_direction = lambda e, d: d == 'dl'
        c.direction_device = lambda d: ('device', str)
        events = []
        c.k = lambda *args: events.append(args)
        c.mutate = lambda *args: events.append(args)
        c.prepare_zone_directions()
        self.assertEqual(events[:2], [('retarget', 'wine', '5', '0'),
                                      ('retarget', 'native', '5', '0')])
        self.assertEqual(events[2][:2], ('qdisc', 'del'))
        self.assertEqual(len(events), 3)
        self.assertEqual(c.bindings['wine']['wine_until_ns'], 123)
