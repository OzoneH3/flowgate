"""Negative controls for the isolated process-rule receiver checks."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'acceptance'))
import process_lab as lab


def state():
    return dict(mode='host-enforcement', generation='g', read_only=False,
                permissions=dict(role='administrator', can_decide=True, can_manage_rules=True),
                enforcement=dict(state='active'), network_zones=dict(
                    network_state='ready', revision='r', network=dict(addresses=[dict(flags=128)])))


class ProcessLab(unittest.TestCase):
    def test_controller_not_just_socket(self):
        s = state()
        self.assertTrue(lab.writable(s))
        for changes in (dict(read_only=True), dict(generation=''),
                        dict(enforcement=dict(state='starting')), dict(permissions={})):
            self.assertFalse(lab.writable(dict(s, **changes)))
        s['network_zones']['network']['addresses'][0]['flags'] |= 64
        self.assertFalse(lab.writable(s))

    def test_enable_requires_current_exclusive_listener(self):
        pin = dict(pid=123, start_ticks='4', uid=0, boot_id='boot', session='g',
                   executable='/example', revision='v', netns='n', pidns='p', mountns='m')
        rule = dict(id='a', filter=dict(process=pin, application='app'), version=2)
        proc = dict(pin, executable_revision='v', application=dict(key='app'))
        sock = dict(protocol='tcp', state=10, inode=77, cookie='abc', netns='n')
        row = dict(id='row', socket=sock, owners=['123:4'], ownership_category='visible-holder')
        s = dict(state(), rules=[rule], activity=dict(processes={'123:4': proc}, rows=[row]))
        self.assertEqual(lab.edit_witness(s, 'g', rule)['row'], 'row')
        for change in (dict(owners=['123:4', '456:8']), dict(ownership_category='ambiguous'),
                       dict(socket=dict(sock, state=1)), dict(socket=dict(sock, netns='other'))):
            s['activity']['rows'] = [dict(row, **change)]
            self.assertIsNone(lab.edit_witness(s, 'g', rule))
        with self.assertRaises(AssertionError):
            lab.edit_witness(s, 'new', rule)
        with self.assertRaises(AssertionError):
            lab.edit_witness(s, 'g', dict(rule, version=1))
        proc['uid'] = 1
        with self.assertRaises(AssertionError):
            lab.edit_witness(s, 'g', rule)

    def test_persistence_requires_every_document_once(self):
        rules = [dict(id='b', version=1), dict(id='a', version=1)]
        self.assertEqual(lab.documents(rules), lab.documents(rules[::-1]))
        self.assertNotEqual(lab.documents(rules), lab.documents([rules[0], dict(id='a', version=2)]))
        with self.assertRaisesRegex(AssertionError, 'duplicate rule'):
            lab.documents([rules[0], rules[0]])

    def exercise(self, *, stale=False, prior='new', revision='r', receipts=0, expire_on_settle=False):
        flow = dict(direction='incoming', protocol='udp', local='10.79.0.1:45001',
                    remote='10.79.0.2:50000')
        event = dict(id='new', state='blocked', flow=flow, rule='rule',
                     attribution=dict(owners=[dict(pid=123)]))
        rule = dict(id='rule', version=2)
        final = dict(kind='final', request_id=prior, generation='g', sequence='1',
                     flow=dict(flow, family='ipv4', network_scope=dict(revision='r')),
                     decision=dict(source='rule', rule=dict(id='rule', version='2'), action='block'),
                     verdict=dict(state='drop_submitted'))
        settled = False
        def settle():
            nonlocal settled
            settled = True

        calls = 0

        def api(op='list', **_):
            nonlocal calls
            if op == 'decision-log':
                return dict(generation='g', decision_log=dict(records=[final]))
            calls += 1
            reply = state()
            if calls > 1:
                reply['network_zones']['revision'] = revision
            reply['events'] = [event] if stale or calls > 1 else []
            if expire_on_settle and settled:
                reply['events'] = []
            return reply

        def poll(fn):
            value = fn()
            if value is None:
                raise TimeoutError('no matching evidence')
            return value

        counts = iter([0] + [receipts] * 5)
        with patch.object(lab.time, 'sleep'), patch.object(lab, 'report'):
            return lab.probe(api, poll, lambda: next(counts), lambda: 50000, 'incoming',
                             'udp', False, 123, 45001, False, rule, settle=settle)

    def test_first_event_is_pinned_before_socket_settles(self):
        self.assertEqual(self.exercise(expire_on_settle=True)['request_id'], 'new')

    def test_live_and_history_are_separate(self):
        self.assertEqual(self.exercise()['request_id'], 'new')
        with self.assertRaises(TimeoutError):
            self.exercise(stale=True)
        with self.assertRaises(TimeoutError):
            self.exercise(prior='other')
        with self.assertRaisesRegex(AssertionError, 'unexpected revision'):
            self.exercise(revision='changed')

    def test_drop_record_does_not_override_delivery(self):
        with self.assertRaisesRegex(AssertionError, 'unexpected delivery'):
            self.exercise(receipts=1)


if __name__ == '__main__':
    unittest.main()
