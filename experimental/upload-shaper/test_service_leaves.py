"""Model checks for the optional stable flat and scoped scheduler."""
import copy
import json
import unittest
from unittest.mock import Mock, patch

import test_controller

tc = test_controller.m1


class ServiceLeafTests(unittest.TestCase):
    def controller(self):
        c = test_controller.TrafficPriorityTests().fake()
        c.stable_leaves = c.service_inspection = c.retarget = True
        c.sparse_upload = True
        c.verify = Mock()
        c.pin = 'private'
        c.refresh_during_apply = Mock()
        c.kernel_worker = Mock()
        c.kernel_worker.exchange.side_effect = self.exchange(c)
        c.call = self.queues(c)
        c.publish_binding = Mock(side_effect=AssertionError('policy edit cannot renew'))
        return c

    def exchange(self, c):
        def acknowledge(rows):
            self.assertLessEqual(len(rows), 64)
            for op, pin, cookie, ul, dl in rows:
                self.assertEqual((op, pin), ('retarget', c.pin))
                self.assertIn(cookie, c.bindings)
                for d, value in (('ul', ul), ('dl', dl)):
                    if value != '0':
                        self.assertIn(int(value), c.class_state[d])
                        self.assertFalse(c.interior(int(value), d))
                c.ops.append(('retarget', cookie, ul, dl))
            return [''] * len(rows)
        return acknowledge

    def queues(self, c, depths=None):
        def show(*args):
            self.assertEqual(args[:-1], ('tc', '-s', '-j', 'qdisc', 'show', 'dev'))
            d = 'ul' if args[-1] == c.dev else 'dl'
            queued = next(depths) if depths else 0
            c.ops.append(('drain', d, queued))
            handle = c.direction_device(d)[1]
            return json.dumps([{'kind': 'fq_codel', 'parent': handle(m), 'qlen': queued}
                               for m in c.class_state[d] if not c.interior(m, d)])
        return show

    def rows(self, c, d):
        root = c.direction_device(d)[1]
        rows = [dict(handle=root(n), root=True) for n in (tc.BUDGET_MINOR, tc.BYPASS_MINOR)]
        rows += [dict(handle=root(tc.DEFAULT_MINOR), parent=root(tc.BUDGET_MINOR))]
        rows += [dict(handle=root(n), parent=root(c.class_parent(n)))
                 for n in c.class_state[d] if n != tc.DEFAULT_MINOR]
        for row in rows:
            row['class'] = 'htb'
        return rows, [{'kind': 'htb', 'root': True, 'handle': root()}]

    def admit(self, c, count, zones=False):
        entry = {'rate': 24_000_000, 'download_rate': 24_000_000}
        if zones:
            entry['zones'] = {'local': dict(entry)}
        apps = {f'0:{i}': entry for i in range(count)}
        config = dict(apps=apps, upload_budget=200_000_000, download_budget=200_000_000)
        c.set_policy(config)
        for app in apps:
            c.set_cap(app, entry['rate'], entry['download_rate'])
        return config

    def test_capacity_both_directions_and_admission_bound(self):
        for count, zoned in ((15, False), (16, False), (3, True), (4, True)):
            c = self.controller()
            policy = self.admit(c, count, zoned)
            for config in ({'apps': policy['apps']}, policy):
                c.set_policy(config)
                for d in ('ul', 'dl'):
                    rows, root = self.rows(c, d)
                    expected = count * (4 if zoned else 2) + (4 if 'upload_budget' in config else 3)
                    self.assertEqual(len(rows), expected)
                    self.assertEqual(len(c.filter_parents(rows, root)), expected + 1)
                    if expected > 20:
                        with self.assertRaises(RuntimeError):
                            tc.parents_for(rows, root)
                    for app, a in c.apps.items():
                        children = [c.class_state[d][m] for m in a['zone_minors'].values()]
                        parent = c.class_state[d][a['minor']]
                        self.assertLessEqual(sum(child[0] for child in children), parent[0])
                        self.assertLessEqual(max(child[1] for child in children), parent[1])
                        if not zoned:
                            self.assertEqual(children, [parent])
            if count in (4, 16):
                c.ops.clear()
                previous = copy.deepcopy(c.class_state)
                with self.assertRaises(ValueError):
                    c.set_policy(dict(policy, apps={**policy['apps'], '0:extra': policy['apps']['0:0']}))
                self.assertEqual(c.class_state, previous)
                self.assertFalse(c.ops)

    def test_extended_inspection_only_accepts_bounded_shape(self):
        c = self.controller()
        self.admit(c, 16)
        rows, root = self.rows(c, 'dl')
        h = c.dl_handle
        self.assertIn(h(32), c.filter_parents(rows, root))
        for bad in (rows + [dict(rows[-1], handle=h(33))], rows[:-1] + [rows[-2]],
                    rows[1:], rows[:2] + rows[3:],
                    rows[:-1] + [dict(rows[-1], parent=h(2))],
                    rows[:-1] + [dict(rows[-1], handle='aaa:24')],
                    rows[:-1] + [dict(rows[-1], parent=h(tc.BUDGET_MINOR))],
                    rows[:-1] + [dict(rows[-1], handle=h(0xfff3))],
                    rows[:-1] + [dict(rows[-1], **{'class': 'hfsc'})]):
            with self.assertRaises(RuntimeError):
                c.filter_parents(bad, root)
        with self.assertRaises(RuntimeError):
            c.filter_parents(rows, [dict(root[0], kind='hfsc')])

    def test_no_selector_withdrawal_when_converting(self):
        c = self.controller()
        policy = self.admit(c, 1)
        app = '0:0'
        a = c.apps[app]
        base = a['zone_minors']['']
        parent = a['minor']
        c.bindings = {str(i): dict(app=app, zone=('', 'local', 'internet')[i % 3],
                                   wine=i == 1, wine_until_ns=12345) for i in range(129)}
        previous = copy.deepcopy(c.bindings)
        def maintenance():
            # A real maintenance tick in any journalled step would publish
            # class_ids, independent of the edit's explicit retarget calls.
            for scope in ('', 'local', 'internet'):
                for direction, selector in zip(('ul', 'dl'), c.class_ids(app, scope)):
                    self.assertIn(int(selector), c.class_state[direction])
                    self.assertNotEqual(int(selector), parent)
        c.refresh_during_apply = maintenance
        c.mutate = lambda *args: (maintenance(), c.ops.append(('tc',) + args))
        scoped = copy.deepcopy(policy)
        scoped['apps'][app]['zones'] = {'local': {'download_rate': 8_000_000}}
        for _ in range(2):
            c.ops.clear()
            c.set_policy(scoped)
            local = a['zone_minors']['local']
            self.assertEqual(c.class_ids(app, 'local'), (str(base), str(local)))
            self.assertEqual(c.class_ids(app), (str(base), str(base)))
            self.assertEqual(c.class_state['dl'][local][1], 8_000_000)
            self.assertFalse(any(o[:3] == ('tc', 'class', 'del') for o in c.ops))
            self.assertFalse(any(o[:3] == ('tc', 'class', 'add') and
                                 o[o.index('classid') + 1] == c.dl_handle(parent) for o in c.ops))
            self.assertFalse(any(o[0] == 'retarget' and '0' in o[2:] for o in c.ops))
            c.ops.clear()
            c.call = self.queues(c, iter([1, 0]))
            c.set_policy(policy)
            self.assertEqual(c.class_ids(app, 'local'), (str(base), str(base)))
            self.assertEqual(c.class_state['dl'][parent], c.class_state['dl'][base])
            deleted = [o[o.index('classid') + 1] for o in c.ops if o[:3] == ('tc', 'class', 'del')]
            self.assertCountEqual(deleted, [c.dl_handle(a['zone_minors'][z]) for z in ('local', 'internet')])
            self.assertEqual(c.ops[129:131], [('drain', 'dl', 1), ('drain', 'dl', 0)])
            self.assertTrue(all(o[0] == 'retarget' and o[2:] == (str(base), str(base)) for o in c.ops[:129]))
            self.assertEqual(c.bindings, previous)
            self.assertEqual(c.next_minor, 5)
            self.assertEqual(c.service_drain_timeouts, 0)

    def test_flat_uses_no_child_floor_split(self):
        c = self.controller()
        apps = {f'0:{n}': {'rate': 12_000_000, 'priority': 'high'} for n in range(3)}
        apps['0:low'] = {'rate': 1_000_000, 'priority': 'low'}
        c.set_policy({'upload_budget': 16_000_000, 'apps': apps})
        c.set_cap('0:low', 1_000_000, 0, 'low')
        self.assertEqual(c.class_state['ul'][1], c.class_state['ul'][2])
        self.assertLess(c.class_state['ul'][2][0], 3 * tc.MIN_FLOOR)
        c.ops.clear()
        with self.assertRaisesRegex(ValueError, 'allocation_below_minimum'):
            c.set_policy(dict(upload_budget=16_000_000,
                apps={**apps, '0:low': dict(apps['0:low'], zones={'local': {'priority': 'low'}})}))
        self.assertFalse(c.ops)
        self.assertEqual(c.class_ids('0:low'), ('2', '0'))

    def test_remove_direction_and_failed_retarget(self):
        c = self.controller()
        policy = self.admit(c, 1, True)
        c.bindings = {'bound': dict(app='0:0', zone='local')}
        c.ops.clear()
        del policy['apps']['0:0']['rate']
        del policy['apps']['0:0']['zones']['local']['rate']
        c.set_policy(policy)
        selected = c.class_ids('0:0', 'local')
        self.assertEqual(selected, ('0', '3'))
        self.assertEqual(c.ops[0], ('retarget', 'bound', *selected))
        c.kernel_worker.exchange.side_effect = lambda _: []
        c.ops.clear()
        del policy['apps']['0:0']['zones']
        with self.assertRaisesRegex(RuntimeError, 'incomplete class change'):
            c.set_policy(policy)
        self.assertFalse(c.ops)

    def test_bad_drain_counter_never_triggers_class_removal(self):
        c = self.controller()
        policy = self.admit(c, 1, True)
        c.call = lambda *args: '[]'
        c.ops.clear()
        del policy['apps']['0:0']['zones']
        with self.assertRaisesRegex(RuntimeError, 'missing service queue counters'):
            c.set_policy(policy)
        self.assertFalse(c.ops)

    def test_drain_timeout_visible(self):
        c = self.controller()
        policy = self.admit(c, 1, True)
        c.call = self.queues(c, iter([1, 1]))
        del policy['apps']['0:0']['zones']
        with patch.object(tc.time, 'monotonic', side_effect=[0, .251, .26, .511]):
            c.set_policy(policy)
        self.assertEqual(c.service_drain_timeouts, 2)

    def test_preflight_reserves_real_generation_count(self):
        c = self.controller()
        c.next_minor = tc.MAX_APP_MINOR
        with self.assertRaisesRegex(ValueError, 'class_generation'):
            c.set_policy({'apps': {'0:a': {'rate': 10_000_000}}})
        self.assertFalse(c.ops)
        with self.assertRaisesRegex(ValueError, 'class_generation'):
            c.set_cap('0:a', 10_000_000)
        self.assertFalse(c.apps)

    def test_stricter_parent_during_selector_move_both_directions(self):
        c = self.controller()
        per_sec = 8 * 1024 * 1024
        low = 4 * per_sec
        high = 8 * per_sec
        flat = {'rate': low, 'download_rate': low}
        scoped = {'rate': high, 'download_rate': high, 'zones': {'local': flat}}
        c.set_policy({'apps': {'0:0': flat}})
        c.set_cap('0:0', low, low)
        c.bindings = {'bound': dict(app='0:0', zone='local')}
        before = self.exchange(c)
        changes = []

        def exchange(rows):
            for d, key in zip(('ul', 'dl'), rows[0][3:]):
                state = c.class_state[d]
                changes.append((d, int(key), state[1][1]))
                self.assertEqual(state[int(key)][1], low)
                children = [v for k, v in state.items() if k != 1]
                self.assertTrue(all(v[1] <= state[1][1] for v in children))
                self.assertLessEqual(sum(v[0] for v in children), state[1][0])
            return before(rows)

        c.kernel_worker.exchange.side_effect = exchange
        c.set_policy({'apps': {'0:0': scoped}})
        self.assertEqual(changes, [('ul', 3, low), ('dl', 3, low)])
        for d in ('ul', 'dl'):
            self.assertEqual(c.class_state[d][1][1], high)
            self.assertEqual(c.apps['0:0'][d], c.class_state[d][1])
            self.assertEqual(c.class_state[d][3][1], low)
        changes.clear()
        c.set_policy({'apps': {'0:0': flat}})
        self.assertEqual(changes, [('ul', 2, low), ('dl', 2, low)] * 2)
        for d in ('ul', 'dl'):
            self.assertEqual(c.class_state[d], {1: (low, low, 0), 2: (low, low, 0)})

    def test_staged_ceiling_allows_minimum_flat_without_extra_floor(self):
        entry = {'priority': 'high', 'zones': {'local': {'priority': 'low'}}}
        leaf = {'minor': 1, 'zone_minors': {'': 2, 'local': 3, 'internet': 4}}
        for rate in (1_500_000, 10_000_000, 100_000_000_000):
            c = {1: (rate, rate, 0)}
            children = tc.zone_tuples(entry, c[1], 'download_rate', True)
            c.update({n: children[z] for z, n in leaf['zone_minors'].items()})
            self.assertTrue(tc.limit_service_tree(c, leaf, tc.MIN_RATE))
            self.assertEqual(c[1], (tc.MIN_RATE, tc.MIN_RATE, 0))
            self.assertLessEqual(sum(c[n][0] for n in (2, 3, 4)), tc.MIN_RATE)
            for n in (2, 3, 4):
                self.assertLessEqual(tc.MIN_FLOOR, c[n][0])
                self.assertLessEqual(c[n][0], c[n][1])
                self.assertLessEqual(c[n][1], c[1][1])

    def test_expanded_nic_and_ifb_filter_observation(self):
        c = self.controller()
        self.admit(c, 16)
        c.ifb_link = lambda: {'ifindex': 42}
        answers = {c.dev: self.rows(c, 'ul'), c.ifb: self.rows(c, 'dl')}
        entered = []
        foreign = set()

        def query(commands):
            result = []
            for command in commands:
                dev = command[3]
                if command[0] == 'class':
                    result.append(answers[dev][0])
                elif command[0] == 'qdisc':
                    result.append(answers[dev][1])
                else:
                    if command[-2] == 'parent':
                        entered.append((dev, command[-1]))
                    result.append([{'kind': 'matchall'}] if (dev, command[-1]) in foreign else [])
            return result
        c.query_tc = query
        recorded = c.topology()
        self.assertEqual(len(set(entered)), 74)
        for dev, handle in ((c.dev, c.handle), (c.ifb, c.dl_handle)):
            for parent in (handle(), handle(tc.SPARSE_MINOR), handle(31), handle(32)):
                entered.clear()
                foreign.add((dev, parent))
                observed = c.topology(recorded)
                self.assertEqual(len(set(entered)), 74)
                self.assertNotEqual(observed, recorded)
                node = observed if dev == c.dev else observed['ifb']
                self.assertEqual(node['class_filters'], [
                    {'parent': parent, 'filters': [{'kind': 'matchall'}]}])
                foreign.clear()

    def test_swap_at_full_capacity_inspects_intermediate_trees(self):
        c = self.controller()
        flat = {'rate': 24_000_000, 'download_rate': 24_000_000}
        scoped = dict(flat, zones={'local': dict(flat)})
        initial = {'0:0': scoped, **{f'0:{i}': flat for i in range(1,13)}}
        c.set_policy({'upload_budget': 200_000_000, 'download_budget': 200_000_000, 'apps': initial})
        for app in initial:
            c.set_cap(app, **{'bits': flat['rate'], 'download_bits': flat['download_rate']})
        def inspect(*args):
            for d in ('ul', 'dl'):
                rows, root = self.rows(c, d)
                self.assertLessEqual(len(rows), 36)
                self.assertEqual(len(c.filter_parents(rows, root)), len(rows)+1)
        c.mutate = inspect
        c.bindings = {app: dict(app=app, zone='internet') for app in initial}
        next_policy = dict(initial)
        next_policy['0:0'], next_policy['0:1'] = flat, scoped
        for items in (next_policy, initial, next_policy):
            c.set_policy({'upload_budget': 200_000_000, 'download_budget': 200_000_000, 'apps': items})
            inspect()
            for app in initial:
                for d, key in zip(('ul', 'dl'), c.class_ids(app, 'internet')):
                    self.assertIn(int(key), c.class_state[d])
                    self.assertFalse(c.interior(int(key), d))

    def test_veth_includes_class_filters_without_empty_journal_change(self):
        c = self.controller()
        c.link = {'linkinfo': {'info_kind': 'veth'}}
        self.admit(c, 16)
        rows, roots = self.rows(c, 'ul')
        c.ifb_link = lambda: None
        foreign = set()
        seen = []

        def query(commands):
            result = []
            for item in commands:
                if item[0] == 'class':
                    result.append(rows)
                elif item[0] == 'qdisc':
                    result.append(roots)
                else:
                    if item[-2] == 'parent':
                        seen.append(item[-1])
                    result.append([{'kind': 'matchall'}] if item[-1] in foreign else [])
            return result
        c.query_tc = query
        recorded = c.topology()
        self.assertNotIn('class_filters', recorded)
        self.assertEqual(len(set(seen)), 37)
        for parent in (c.handle(), c.handle(tc.SPARSE_MINOR), c.handle(32)):
            foreign.add(parent)
            observed = c.topology(recorded)
            self.assertEqual(observed['class_filters'], [
                {'parent': parent, 'filters': [{'kind': 'matchall'}]}])
            foreign.clear()

    def before_edit(self):
        c = self.controller()
        self.admit(c, 16)
        c.expected = {}
        for d in ('ul', 'dl'):
            classes, root = self.rows(c, d)
            record = c.expected if d == 'ul' else c.expected.setdefault('ifb', {})
            record.update(classes=classes, qdiscs=root, ingress=[], egress=[],
                          root_filters=[], class_filters=[])
        return c

    def test_class_change_cannot_adopt_other_changes(self):
        c = self.before_edit()
        for d, dev, h in [('ul', c.dev, c.handle), ('dl', c.ifb, c.dl_handle)]:
            command = ('class','change','dev',dev,'parent',h(31),'classid',h(32),'htb')
            actual = copy.deepcopy(c.expected)
            tree = actual if d == 'ul' else actual['ifb']
            row = next(r for r in tree['classes'] if r['handle']==h(32))
            row['rate'] = 1_000_000
            self.assertTrue(c.service_delta(actual, command))
            for node in (actual, actual['ifb']):
                for key in ('classes', 'qdiscs', 'root_filters', 'ingress', 'egress', 'class_filters'):
                    node[key].append({'handle': h(33), 'class': 'htb', 'kind': 'matchall'})
                    self.assertFalse(c.service_delta(actual, command), key)
                    node[key].pop()
            row['parent'] = h(30)
            self.assertFalse(c.service_delta(actual, command))
            row['parent'] = h(31)
            tree['classes'][0]['rate'] = 16_000_000
            self.assertFalse(c.service_delta(actual, command))

    def test_class_creation_and_collapse_allow_only_parent_kind_change(self):
        c = self.before_edit()
        old_parent = next(r for r in c.expected['classes'] if r['handle']==c.handle(31))
        old_parent['level'] = 6
        actual = copy.deepcopy(c.expected)
        actual['classes'] = [r for r in actual['classes'] if r['handle']!=c.handle(32)]
        new_parent = next(r for r in actual['classes'] if r['handle']==c.handle(31))
        new_parent.update(level=0, prio=1)
        delete = ('class', 'del', 'dev', c.dev, 'classid', c.handle(32))
        self.assertTrue(c.service_delta(actual, delete))
        new_parent.update(ceil=42_000_000)
        self.assertFalse(c.service_delta(actual, delete))
        del new_parent['ceil']
        c.expected, actual = actual, c.expected
        create = ('class', 'add', 'dev', c.dev, 'parent', c.handle(31), 'classid', c.handle(32), 'htb')
        self.assertTrue(c.service_delta(actual, create))
        actual['classes'].append({'handle': c.handle(33), 'class': 'htb', 'parent': c.handle(31)})
        self.assertFalse(c.service_delta(actual, create))

    def test_qdisc_edit_cannot_adopt_class_or_queue_changes(self):
        c = self.before_edit()
        after = copy.deepcopy(c.expected)
        row = next(r for r in after['ifb']['classes'] if r['handle']==c.dl_handle(32))
        row['leaf'] = '0x20'
        leaf = {'parent': c.dl_handle(32), 'handle': '20:', 'kind': 'fq_codel'}
        after['ifb']['qdiscs'].append(leaf)
        def command(op):
            return ('qdisc', op, 'dev', c.ifb, 'parent', c.dl_handle(32), 'handle', '20:')
        self.assertTrue(c.service_delta(after, command('add')))
        leaf['kind'] = 'netem'
        self.assertFalse(c.service_delta(after, command('add')))
        leaf['kind'] = 'fq_codel'
        row['rate'] = 12_345
        self.assertFalse(c.service_delta(after, command('add')))
        del row['rate']
        clean = c.expected
        c.expected = copy.deepcopy(after)
        self.assertTrue(c.service_delta(clean, command('del')))
        leaf['options'] = {'limit': 128}
        self.assertTrue(c.service_delta(after, command('change')))
        after['ifb']['qdiscs'].append(dict(leaf, handle='22:', parent=c.dl_handle(30)))
        self.assertFalse(c.service_delta(after, command('change')))

    def test_unrelated_observation_aborts_before_adoption_or_save(self):
        c = self.before_edit()
        recorded = copy.deepcopy(c.expected)
        actual = copy.deepcopy(c.expected)
        actual['ifb']['class_filters'].append({'parent': c.dl_handle(32), 'filters': [{'kind': 'matchall'}]})
        c.topology = lambda: actual
        c.call = Mock()
        c.save = Mock()
        with self.assertRaisesRegex(RuntimeError,'refusing adoption'):
            tc.Controller.mutate(c, 'class', 'change', 'dev', c.dev,
                'parent', c.handle(31), 'classid', c.handle(32), 'htb')
        c.call.assert_called_once()
        c.save.assert_not_called()
        self.assertEqual(c.expected, recorded)

    def test_consumed_minor_cannot_reuse_either_root_qdisc_handle(self):
        c = self.controller()
        c.major, c.dl_major = 0x123, 0x125
        c.next_minor = 0x122
        c.set_cap('0:a', 24_000_000, 24_000_000)
        self.assertEqual(c.class_ids('0:a'), (str(0x124), str(0x124)))
        c.set_policy({'apps': {'0:a': {'rate': 24_000_000, 'download_rate': 24_000_000,
                                      'zones': {'local': {'rate': 8_000_000, 'download_rate': 8_000_000}}}}})
        self.assertEqual(c.class_ids('0:a', 'local'), (str(0x126), str(0x126)))
        self.assertEqual(c.class_ids('0:a', 'internet'), (str(0x127), str(0x127)))
        self.assertEqual(c.next_minor, 0x128)
        for op in c.ops:
            if op[:3] == ('tc', 'qdisc', 'add'):
                self.assertNotIn(op[op.index('handle') + 1], (c.handle(), c.dl_handle()))
        c.next_minor = tc.MAX_APP_MINOR - 1
        c.ops.clear()
        with self.assertRaisesRegex(ValueError, 'class_generation'):
            c.set_policy({'apps': {'0:b': {'zones': {'internet': {'rate': 12_000_000}}}}})
        self.assertFalse(c.ops)

    def test_journal_drives_cleanup_even_after_opt_out(self):
        import os
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            c = self.before_edit()
            c.token = '0' * 32
            c.pin = Path('/sys/fs/bpf/fg-m1-' + c.token)
            c.state = Path(tmp)
            c.manifest = c.state / 'owner.json'
            c.index, c.ns = 2, os.readlink('/proc/self/ns/net')
            c.ids, c.original = None, {}
            c.save()
            record = tc.owner_record(c.manifest.read_bytes())
            self.assertEqual(record['service_layout'], 1)
            target = object.__new__(tc.Controller)
            target.ns, target.index, target.dev = c.ns, c.index, c.dev
            target.link, target.state, target.partial = c.link, c.state, []
            target.ifb_link = lambda: {'ifindex': c.ifb_index}
            target.get_link = lambda: target.link
            target.read_owner = lambda: record
            target.cleanup_objects = Mock()
            foreign = set()

            def query(commands):
                result = []
                for item in commands:
                    tree = c.expected if item[3] == c.dev else c.expected['ifb']
                    if item[0] in ('class', 'qdisc'):
                        result.append(tree['classes' if item[0] == 'class' else 'qdiscs'])
                    else:
                        result.append([{'kind': 'matchall'}] if item[-1] in foreign else [])
                return result
            target.query_tc = query
            target.reconcile()
            target.cleanup_objects.assert_called_once()
            self.assertTrue(target.service_inspection)
            self.assertFalse(target.stable_leaves)

            target.cleanup_objects.reset_mock()
            foreign.add(c.dl_handle(32))
            with self.assertRaisesRegex(RuntimeError, 'objects changed'):
                target.reconcile()
            target.cleanup_objects.assert_not_called()
            foreign.clear()
            del record['service_layout']
            with self.assertRaisesRegex(RuntimeError, 'inspection bound'):
                target.reconcile()
            self.assertFalse(target.service_inspection)
            target.cleanup_objects.assert_not_called()
            for value in (0, 2, True, None, '1', 1.0, {}):
                record['service_layout'] = value
                for recover in (target.reconcile, target.retire_missing_adapter):
                    with self.assertRaisesRegex(ValueError, 'scheduler inspection layout'):
                        recover()
                target.cleanup_objects.assert_not_called()

    def test_timed_out_leaf_is_sampled_again_before_delete(self):
        c = self.before_edit()
        parent = c.dl_handle(32)
        leaf = {'kind': 'fq_codel', 'handle': '20:', 'parent': parent}
        command = ('qdisc','del','dev',c.ifb,'parent',parent,'handle','20:')
        after = copy.deepcopy(c.expected)
        c.expected['ifb']['qdiscs'].append(leaf)
        c.topology = lambda: after
        c.save = Mock()
        c.service_busy = {(c.ifb, parent): 7}
        events = []
        c.verify.side_effect = lambda: events.append('verify')
        def invoke(*args):
            if args[1] == '-s':
                events.append('sample')
                return json.dumps([dict(leaf, qlen=3, backlog=8020)])
            events.append('delete')
        c.call = invoke
        tc.Controller.mutate(c, *command)
        self.assertEqual(events, ['verify','sample','delete'])
        self.assertEqual(c.service_busy, {})
        row = dict(c.service_drain_samples[-1])
        self.assertGreater(row.pop('t_ns'), 0)
        self.assertEqual(row, dict(sequence=1, timeout=7, device=c.ifb, classid=parent,
                                   qlen=3, backlog_bytes=8020))
        for i in range(50):
            c.service_busy = {(c.ifb, parent): i+8}
            c.sample_service_delete(command)
        self.assertEqual(len(c.service_drain_samples), 32)
        self.assertEqual(c.service_drain_samples[-1]['sequence'], 51)

    def test_refuse_missing_or_changed_final_queue_before_delete(self):
        c = self.before_edit()
        parent = c.dl_handle(32)
        leaf = {'kind':'fq_codel','handle':'20:','parent':parent,'qlen':0,'backlog':0}
        c.save = Mock()
        for row in (dict(leaf, handle='22:'), dict(leaf, kind='netem'),
                    dict(leaf, backlog=-1), dict(leaf, qlen='0'), dict(leaf, qlen=True)):
            c.service_busy = {(c.ifb,parent): 7}
            c.call = Mock(return_value=json.dumps([row]))
            with self.assertRaisesRegex(RuntimeError, 'final service queue counters'):
                tc.Controller.mutate(c, 'qdisc','del','dev',c.ifb,'parent',parent,'handle','20:')
            c.call.assert_called_once_with('tc','-s','-j','qdisc','show','dev',c.ifb)
            c.save.assert_not_called()

class FlatScopeTests(unittest.TestCase):
    def test_flat_refresh_cannot_grant_a_lease(self):
        c = ServiceLeafTests().controller()
        c.apps = {'a': {'zone_dirs': []}}
        c.k = Mock()
        c.exists = Mock(side_effect=[True, False])
        c.bindings = {key: dict(app='a', zone='local', descriptor={'cookie': key})
                      for key in ('retained', 'retired')}
        c.rezone_bindings({'bindings': {'retained': 'internet', 'retired': ''}})
        self.assertEqual(list(c.bindings), ['retained'])
        self.assertEqual(c.bindings['retained']['zone'], 'internet')
        c.k.assert_called_once_with('del', 'retired')
        c.publish_binding.assert_not_called()
