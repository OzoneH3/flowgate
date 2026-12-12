const { test } = require('node:test');
const assert = require('node:assert/strict');
const { parseReply } = require('../dist/test/protocol.cjs');
const { hierarchy, activityTree, activityRowCounts, isKernelLifecycle, allRows, flatten, overview, sum } = require('../dist/test/model.cjs');
const { selectionInventory } = require('../dist/test/activity-policy.cjs');
const { POLICY_CAPABILITY, authoritativePolicy } = require('../dist/test/policy.cjs');

const row = (id, extra = {}, socket = {}) => ({
  id, owners: [], ownership: 'No userspace socket inode', ownership_category: 'no-userspace-inode',
  state: 'Time wait', direction: 'Unknown', evidence: 'Kernel inode zero',
  socket: { protocol: 'tcp', state: 6, inode: 0, local: '127.0.0.1:41000', remote: '127.0.0.1:42000', uid: 1000, cookie: id, netns: 'fixture', ...socket },
  traffic: { available: false, state: 'unavailable', partial: true, definition: 'tcp-transport-payload' }, ...extra,
});
const process = (key, uid = 1000) => ({ id: key, pid: uid + key.length, uid, executable: '/synthetic/' + key,
  application: { key, revision: 'revision', name: key, kind: 'native', executable: '/synthetic/' + key } });
const reply = (rows) => ({ version: 1, generation: 'fixture', read_only: true, server_time: '2026-10-23T19:00:00Z',
  activity: { complete: true, rows, processes: {} } });

test('opening reports stay separate by user, program, prefix and Windows process', () => {
  const raw = reply([]);
  const broker = process('broker');
  broker.application = { kind: 'wine-unresolved', key: '', name: 'Wine broker', executable: '', revision: '' };
  raw.activity.processes = {broker};
  const make = (name, prefix, id, creation = '134415000000000033') => row(id, {
    owners: ['broker'], ownership_category: 'holder-metadata-unavailable', state: 'Established',
    wine_opening: { name, executable: '/opt/' + name, revision: 'v1', prefix, pid: 40, uid: 1000,
      creation_time: creation, observed_at: raw.server_time, corroborated: false },
  }, {state: 1, inode: 20});
  raw.activity.rows = [
    make('alpha.exe', '/a', 's1'), make('alpha.exe', '/a', 's2'),
    make('alpha.exe', '/prefix-b', 's3'), make('beta.exe', '/prefix-b', 's4'),
    make('alpha.exe', '/a', 's5', '134415000000000034'),
  ];
  const parsed = parseReply(raw).activity;
  const tree = activityTree(parsed, []);
  const groups = tree.filter(r => r.kind === 'wine-opening');
  assert.equal(groups.length, 4);
  assert.equal(groups.find(r => r.rows.length === 2).wineOpening.creation_time, '134415000000000033');
  assert.equal(hierarchy(parsed,'/prefix-b').filter(r => r.kind === 'wine-opening').length, 2);
  assert.equal(tree.some(r => r.kind === 'unidentified'), false);
  for (const r of allRows(groups)) {
    assert.ok(r.wineOpening);
    assert.equal(r.process, undefined);
    assert.equal(r.runtimeApplication, undefined);
    assert.equal(r.displayApplication, undefined);
    for (const capabilities of [[], [POLICY_CAPABILITY, 'process-instance-rules-v1']]) {
      const state = {observation:{connected:true,activity:parsed},
        control:{connected:true,rules:[],serverNow:Date.now(),capabilities}};
      const inventory = selectionInventory(r,state);
      assert.equal(inventory.app, undefined);
      assert.equal(inventory.processPolicy, undefined);
      assert.equal(inventory.candidate, undefined);
      assert.equal(inventory.fallback.available, false);
    }
    if (r.socket) assert.equal(require('../dist/test/protocol.cjs').runtimeWitness(r.socket, parsed.processes), undefined);
  }
  for (const patch of [{pid:0}, {uid:1001}, {prefix:''}, {creation_time:133}, {observed_at:''}]) {
    const r = make('alpha.exe', '/a', 's');
    Object.assign(r.wine_opening, patch);
    raw.activity.rows = [r];
    assert.equal(parseReply(raw).activity.rows[0].wine_opening, undefined);
  }
});

test('one visible shared native file never becomes a permission for two accounts', () => {
  const raw = reply([row('shared', {owners:['a','b'], ownership_category:'shared', state:'Established',
    shared_executable:'/opt/worker'}, {state:1, inode:11})]);
  const a = process('a'), b = process('b', 1001);
  raw.activity.processes = {a,b};
  for (const p of [a,b]) {
    p.start_ticks = '1';
    p.executable = p.application.executable = '/opt/worker';
  }
  const parsed = parseReply(raw).activity;
  const groups = activityTree(parsed, []).filter(r => r.kind === 'shared-program');
  assert.equal(groups.length, 1);
  assert.equal(groups[0].label, 'worker');
  assert.match(groups[0].identityNote, /2 accounts/);
  assert.equal(groups[0].children.length, 1);
  assert.deepEqual(groups[0].children[0].socket.owners, ['a','b']);
  const state = {observation:{connected:true,activity:parsed},
    control:{connected:true,rules:[],serverNow:Date.now(),capabilities:[POLICY_CAPABILITY,'process-instance-rules-v1']}};
  for (const r of allRows(groups)) {
    assert.equal(r.sharedExecutable, '/opt/worker');
    assert.equal(r.process, undefined);
    assert.equal(r.runtimeApplication, undefined);
    assert.equal(r.displayApplication, undefined);
    const inventory = selectionInventory(r,state);
    assert.equal(inventory.app, undefined);
    assert.equal(inventory.processPolicy, undefined);
    assert.equal(inventory.candidate, undefined);
    assert.equal(inventory.fallback.available, false);
  }
  for (const holder of [undefined, {...b,uid:1000}, {...b,executable:'/opt/other'},
    {...b,application:{...b.application,revision:'changed'}}, {...b,application:{...b.application,kind:'wine-unresolved'}}]) {
    raw.activity.processes = holder ? {a,b:holder} : {a};
    assert.equal(parseReply(raw).activity.rows[0].shared_executable, undefined);
  }
});

test('a rechecked descriptor identifies a holder without becoming an application or a process target', () => {
  const h = {executable:'/opt/client', revision:'one', uid:1000, pid:33, start_ticks:'42'};
  const raw = reply([row('s', {ownership_category:'holder-metadata-unavailable', checked_holder:h,
    state:'Established'}, {state:1, inode:33, cookie:'1234567890abcdef'})]);
  raw.activity.complete = false;
  const activity = parseReply(raw).activity;
  const roots = hierarchy(activity, 'client');
  assert.equal(roots.length, 1);
  assert.equal(roots[0].kind, 'checked-holder');
  assert.equal(roots[0].label,'client');
  assert.match(roots[0].identityNote,/partial/);
  assert.equal(roots[0].children.length, 1);
  for (const r of allRows(roots)) {
    assert.deepEqual(r.checkedHolder, h);
    for (const capabilities of [[],[POLICY_CAPABILITY,'process-instance-rules-v1']]) {
      const state = {observation:{connected:true,activity},
        control:{connected:true,rules:[],serverNow:Date.now(),capabilities}};
      const inventory = selectionInventory(r,state);
      assert.equal(inventory.app, undefined);
      assert.equal(inventory.candidate, undefined);
      assert.equal(inventory.processPolicy, undefined);
      assert.equal(inventory.fallback.available, false);
    }
  }
  const original = raw.activity.rows[0];
  for (const patch of [{owners:['another']}, {display_application:process('a').application},
    {ownership_category:'shared'}, {socket:{...original.socket,cookie:'0000000000000000'}},
    ...[{uid:1}, {revision:''}, {start_ticks:42}, {pid:0}, {executable:'relative'}].map(p=>({checked_holder:{...h,...p}}))]) {
    raw.activity.rows = [{...original,...patch}];
    assert.equal(parseReply(raw).activity.rows[0].checked_holder, undefined);
  }
});

test('inode evidence preserves zero but never invents it for missing or malformed metadata', () => {
  for (const inode of [0, 1, 0xffffffff]) {
    const parsed = parseReply(reply([row('one', {}, { inode })])).activity.rows[0];
    assert.equal(parsed.socket.inode, inode);
    assert.equal(isKernelLifecycle(parsed), inode === 0);
  }
  for (const inode of [undefined, null, '0', -1, .1, 0x100000000, NaN, Infinity, {}, false]) {
    const parsed = parseReply(reply([row('one', {}, { inode })])).activity.rows[0];
    assert.equal(parsed.socket.inode, undefined);
    assert.equal(isKernelLifecycle(parsed), false);
    assert.equal(hierarchy({ rows: [parsed], processes: {} })[0].kind, 'unidentified');
  }
});

test('only unowned TCP teardown states with consistent evidence count as lifecycle', () => {
  for (const state of [4, 5, 6, 9, 11]) {
    assert(isKernelLifecycle(row('closing', {}, {state})));
    assert.equal(isKernelLifecycle(row('half-open', {}, {state, inode:19})), false);
    assert.equal(isKernelLifecycle(row('no-inode-field', {}, {state, inode:undefined})), false);
    assert.equal(isKernelLifecycle(row('held', {owners:['worker']}, {state})), false);
  }
  for (const state of [1, 2, 3, 7, 8, 10, 12]) assert.equal(isKernelLifecycle(row('state', {}, { state })), false);
  for (const [extra, socket] of [
    [{}, { protocol: 'udp' }], [{}, { inode: 1 }], [{}, { inode: undefined }],
    [{ owners: ['gone'] }, {}], [{ owners: ['a', 'b'], ownership_category: 'shared' }, {}],
    [{ ownership_category: undefined }, {}], [{ ownership_category: 'holder-changed' }, {}],
    [{ runtime_application: {} }, {}], [{ display_application: {} }, {}],
    [{ wine_opening: {} }, {}], [{ shared_executable: '/worker' }, {}],
  ]) assert.equal(isKernelLifecycle(row('negative', extra, socket)), false);
});

test('moving an ownerless connection into teardown preserves the row and its measurements exactly once', () => {
  const rows = [4, 5, 6, 9, 11, 8, 3].map(state => row('s'+state, {}, {state}));
  const roots = hierarchy({rows:[...rows, ...rows], processes:{}});
  assert.deepEqual(activityRowCounts(roots), {displayed:7, lifecycle:5, unresolved:2});
  assert.deepEqual(roots.find(r => r.kind === 'unidentified').rows.map(s => s.id), ['s8','s3']);
  const closing = roots.find(r => r.kind === 'kernel-lifecycle');
  for (const r of closing.children) {
    assert.equal(r.socket, rows.find(s => s.id === r.id));
    assert.equal(r.process, undefined);
  }
});

test('mixed live, lifecycle, shared and unknown-direction rows retain identities and counts', () => {
  const a = process('alpha'), b = process('beta');
  const owned = row('owned-unknown-direction', { owners: ['alpha'], ownership_category: 'visible-holder', state: 'Established',
    initiation: { state: 'unknown', source: 'inet-diag', reason: 'Initiation not observed' } }, { state: 1, inode: 11 });
  const timewait = row('ended');
  const live = row('live', { ownership_category: 'unknown', state: 'Established' }, { state: 1, inode: 22 });
  const shared = row('shared', { owners: ['alpha', 'beta'], ownership_category: 'shared' }, { state: 1, inode: 33 });
  const same = row('same-app-shared', { owners: ['alpha', 'alpha2'], ownership_category: 'shared', display_application: a.application }, { state: 1, inode: 44 });
  const activity = { rows: [timewait, live, shared, same, owned, timewait], processes: { alpha: a, beta: b, alpha2: { ...a, id: 'alpha2' } } };
  const roots = activityTree(activity, []);
  const lifecycle = roots.find(r => r.kind === 'kernel-lifecycle');
  assert.equal(lifecycle.label, 'Kernel TCP lifecycle (1)');
  assert.deepEqual(lifecycle.children.map(r => r.id), ['ended']);
  assert.deepEqual(roots.find(r => r.kind === 'unidentified').rows.map(r => r.id), ['live', 'shared']);
  assert.equal(allRows(roots).find(r => r.id === owned.id).parent.includes('alpha'), true);
  assert.equal(allRows(roots).find(r => r.id === same.id).parent.includes('alpha'), true);
  assert.deepEqual(activityRowCounts(roots), { displayed: 5, lifecycle: 1, unresolved: 2 });
  const leaves = allRows(roots).filter(r => r.kind === 'socket');
  assert.equal(new Set(leaves.map(r => r.id)).size, 5);
  for (const r of leaves) assert.strictEqual(r.socket, activity.rows.find(s => s.id === r.id));
});

test('lifecycle filtering, refresh and sorting do not hide unresolved sockets or transfer identity', () => {
  const ended = row('stable'), live = row('live', { state: 'Established', ownership_category: 'unknown' }, { state: 1, inode: 22 });
  const activity = { rows: [ended, live], processes: {} };
  assert.deepEqual(activityRowCounts(hierarchy(activity, '', 'active')), { displayed: 1, lifecycle: 0, unresolved: 1 });
  assert.equal(hierarchy(activity, '', 'listening').length, 0);
  assert.deepEqual(activityRowCounts(hierarchy(activity, 'time wait')), { displayed: 1, lifecycle: 1, unresolved: 0 });
  for (const desc of [false, true]) {
    const roots = [overview(activity), ...hierarchy(activity), { id: 'inactive', kind: 'inactive-group', rows: [], children: [], label: 'Not running' }];
    assert.deepEqual(flatten(roots, new Set(), 'uploaded', desc).map(v => v.row.kind), ['overview', 'unidentified', 'kernel-lifecycle', 'inactive-group']);
  }
  assert.equal(hierarchy({ ...activity, rows: [live] }).some(r => r.kind === 'kernel-lifecycle'), false);
  const replacement = { ...ended, socket: { ...ended.socket, inode: 55, state: 1 }, ownership_category: 'unknown' };
  const again = hierarchy({ ...activity, rows: [replacement] });
  assert.equal(again[0].kind, 'unidentified');
  assert.equal(again[0].children[0].id, 'stable');
  assert.equal(again[0].children[0].process, undefined);
});

test('new grouping does not invent or reassign measurements or mix sources', () => {
  const tcp = row('tcp'), udp = row('udp', { ownership_category: 'unknown', traffic: { available: true, definition: 'udp-api-reported', uploaded: 19 } }, { protocol: 'udp', state: 7, inode: 44 });
  const roots = hierarchy({ rows: [tcp, udp], processes: {} });
  const leaves = allRows(roots).filter(r => r.kind === 'socket').map(r => r.socket);
  assert.deepEqual(sum(leaves, 'uploaded', 'tcp'), sum([tcp], 'uploaded', 'tcp'));
  assert.deepEqual(sum(leaves, 'uploaded', 'udp'), sum([udp], 'uploaded', 'udp'));
  assert.equal(sum(roots.find(r => r.kind === 'kernel-lifecycle').rows, 'uploaded').value, undefined);
});

test('lifecycle group and children cannot become policy candidates even for an administrator', () => {
  const now = '2026-10-23T19:00:00Z', p = process('alpha');
  const live = row('live', { owners: [p.id], ownership_category: 'visible-holder' }, { state: 1, inode: 42 });
  const activity = { rows: [row('ended'), live], processes: { [p.id]: p }, sequence: 1, collected: now };
  const direction = { rules: [] };
  const application = { ref: 'app', identity: { key: p.application.key, revision: p.application.revision, uid: p.uid },
    process_ids: [p.id], incoming: direction, outgoing: direction };
  for (const capabilities of [[], [POLICY_CAPABILITY, 'process-instance-rules-v1', 'network-zone-policy-v1']]) {
    const state = { observation: { activity, connected: true, generation: 'fixture' }, control: { capabilities, connected: true, generation: 'fixture',
      rules: [], events: [], server_time: '2026-10-23T19:00:00Z', permissions: { role: 'administrator', can_manage_rules: true },
      serverNow: Date.parse(now),
      policy: { complete: true, snapshot: { generation: 'fixture', meaning: 'Current policy' },
        activity_available: true, activity_sequence: '1', activity_collected: now,
        applications: [application], processes: [], zones: [],
        rows: [{ row_id: live.id, status: 'observed_native', application_ref: application.ref }] } } };
    const roots = activityTree(activity, []);
    const liveLeaf = allRows(roots).find(r => r.id === live.id);
    assert.equal(authoritativePolicy(liveLeaf, state).application, application);
    assert.equal(selectionInventory(liveLeaf, state).candidate, live);
    for (const r of allRows([roots.find(r => r.kind === 'kernel-lifecycle')])) {
      assert.equal(r.process, undefined); assert.equal(r.runtimeApplication, undefined); assert.equal(r.policyRows, undefined);
      const inv = selectionInventory(r, state);
      assert.equal(inv.authoritative, capabilities.includes(POLICY_CAPABILITY));
      assert.equal(authoritativePolicy(r, state).reason, 'No supported single-process application identity.');
      assert.equal(inv.candidate, undefined); assert.equal(inv.app, undefined); assert.equal(inv.processPolicy, undefined); assert.equal(inv.zone, undefined);
    }
  }
});
