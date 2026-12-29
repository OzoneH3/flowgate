const { test } = require('node:test');
const assert = require('node:assert/strict');
const { ActivityDisplay, ActivitySelection } = require('../dist/test/activity-display.cjs');
const { allRows, activityTree, flatten } = require('../dist/test/model.cjs');

const tree = (ids, app = 'a') => {
  const sockets = ids.map(id => ({ id, parent: app, rows: [{ id }], kind: 'socket', label: id, children: [] }));
  const rows = sockets.flatMap(s => s.rows);
  const children = ids.length ? [{ id: app, parent: 'overview', kind: 'application', label: app, rows, children: sockets }] : [];
  return [{ id: 'overview', kind: 'overview', rows, children }];
};
function view(display, roots, now, scope = 'one', complete = false) {
  display.observe(roots, { complete, rows: roots[0].rows }, scope, now);
  return display.project(roots, now);
}

test('absent connections and applications have labels only for 10s from first miss, never live counts', () => {
  const display = new ActivityDisplay();
  view(display, tree(['s1', 's2']), 0);
  const live = tree(['s1']);
  const partial = view(display, live, 1000);
  assert.deepEqual([...partial.retained], ['s2']);
  assert.deepEqual(allRows(partial.roots).at(-1), {
    id: 's2', label: 's2', parent: 'a', kind: 'socket', rows: [], children: []
  });
  assert.equal(live[0].children[0].children.length, 1);
  assert.equal(partial.roots[0].rows.length, 1);
  assert.equal(view(display, tree([]), 2000, 'one', true).next, 11000);
  assert.equal(display.project(tree([]), 10999).retained.size, 3);
  assert.deepEqual([...display.project(tree([]), 11000).retained].sort(), ['a','s1']);
  assert.equal(display.project(tree([]), 12000).next, Infinity);
});

test('last socket stays under its original observation group with no stale count or evidence', () => {
  for (const kind of ['unidentified', 'kernel-lifecycle', 'checked-holder', 'shared-program', 'wine-opening']) {
    const display = new ActivityDisplay(), source = tree(['s']);
    const group = source[0].children[0];
    group.kind = kind;
    if (kind === 'kernel-lifecycle' || kind === 'unidentified') {
      group.label = kind === 'unidentified' ? 'Unidentified' : 'Kernel TCP lifecycle (1)';
      group.parent = undefined;
      source.push(source[0].children.pop());
    }
    view(display, source, 0);
    const empty = tree([]);
    const labels = allRows(view(display, empty, 1).roots);
    assert.deepEqual(labels.map(r => r.id), ['overview', 'a', 's']);
    assert.doesNotMatch(labels[1].label, /\(1\)/);
    assert.deepEqual(labels[2].rows, []);
    assert.equal(allRows(display.project(empty, 10001).roots).length, 1);
  }
});

test('return, reattribution, different view, interrupted reads and authority change retire old labels', () => {
  const display = new ActivityDisplay();
  view(display, tree(['s']), 0);
  view(display, tree([]), 1);
  const replacement = view(display, tree(['s'], 'b'), 2);
  assert.deepEqual(allRows(replacement.roots).filter(r => r.id === 's').map(r => r.parent), ['b']);
  assert.equal(view(display, tree([]), 3, 'two').retained.size, 0);
  view(display, tree(['s']), 4);
  display.observe([], undefined, 'one', 5);
  assert.equal(view(display, tree([]), 6).retained.size, 0);
});

test('bounded display history under rapid turnover and no duplicate IDs', () => {
  const display = new ActivityDisplay();
  for (let i=0; i<10; i++) {
    const current = tree(Array.from({ length: 400 }, (_, j) => String(i * 300 + j)));
    const projected = view(display, current, i*200);
    const ids = allRows(projected.roots).map(r => r.id);
    assert.equal(new Set(ids).size, ids.length);
    assert.equal(projected.retained.size, Math.min(2048, i*300));
    assert.equal(projected.roots[0].rows.length, 400);
  }
});

test('inspecting holds sibling rank across changing counts and appends arrivals until explicit sort', () => {
  const apps = counts => counts.map((n, i) => tree(Array(n).fill('s'), String(i))[0].children[0]);
  const order = new Map([['1',0],['0',1]]);
  const rows = apps([9, 1, 10, 11]);
  const ids = previous => flatten(rows, new Set(), 'count', true, undefined, previous).map(v => v.row.id);
  assert.deepEqual(ids(order), ['1','0','3','2']);
  assert.deepEqual(ids(), ['3','2','0','1']);
});

test('a selected label and its parent survive the cap but expire on the original deadline', () => {
  const d = new ActivityDisplay();
  const many = tree(Array.from({ length: 2048 }, (_, j) => 's' + j));
  view(d, many, 0);
  const empty = tree([]);
  for (const t of [5, 8000, 10004]) {
    d.observe(empty, { complete: false, rows: [] }, 'one', t, 's0');
    const projection = d.project(empty, t);
    assert.equal(projection.retained.size, 2048);
    assert.equal(projection.next, 10005);
    assert.deepEqual(allRows(projection.roots).slice(0, 3).map(r => r.id), ['overview', 'a', 's0']);
  }
  assert.equal(d.project(empty, 10005).retained.size, 0);
});

function inventory(ids, { start = '10', key = 'alpha', revision = 'r', prefix = '/fixture/one', uid = 42, filter = 'all' } = {}) {
  const proc = { id: 'p', pid: 88, start_ticks: start, uid, executable: '/fixture/host',
    application: { kind: 'wine', name: key, key, revision, prefix, executable: '/fixture/' + key } };
  const rows = ids.map(id => ({ id, owners: ['p'], socket: { protocol: 'tcp', state: 1, local: '[::1]:1', remote: '[::1]:2' }, traffic: {} }));
  const a = { rows, processes: { p: proc }, complete: false };
  const roots = activityTree(a, [], '', filter);
  const index = new Map(allRows(roots).map(row => [row.id, row]));
  return { a, roots, index };
}
const app = 'app:alpha|r|uid:42', processId = 'process:alpha|r|uid:42:p';
function track(id = 's') {
  const selection = new ActivitySelection();
  const initial = inventory(['s']);
  assert.equal(selection.resolve(id, initial.index, initial.a, 0), id);
  return (next, now, changedFilter) => selection.resolve(id, next.index, next.a, now, changedFilter);
}
test('partial repeats and an interruption do not restart selection expiry or select a sibling', () => {
  const resolve = track();
  const missing = inventory(['other']);
  assert.equal(resolve(missing, 100), 's');
  assert.equal(resolve({ index: new Map() }, 500), 's');
  assert.equal(resolve(missing, 10099), 's');
  assert.equal(resolve(missing, 10100), processId);
  const returned = track();
  assert.equal(returned(missing, 100), 's');
  assert.equal(returned(inventory(['s']), 600), 's');
  assert.equal(returned(missing, 800), 's');
  assert.equal(returned(missing, 10100), 's');
  assert.equal(returned(missing, 10800), processId);
});
test('fallback uses an observed application only when account, revision and prefix still match', () => {
  for (const [next, expected] of [
    [inventory([]), app], // Process table still proves presence, even with no sockets
    [inventory(['other'], { start: '11' }), app], // neither a recycled PID nor the other socket
    [inventory(['other'], { prefix: '/fixture/two' }), 'overview'],
    [inventory(['other'], { revision: 'r2' }), 'overview'],
    [inventory(['other'], { key: 'beta', prefix: '/fixture/two' }), 'overview'],
    [inventory(['other'], { uid: 43 }), 'overview'],
    [inventory(['other'], { filter: 'listening' }), 'overview'],
  ]) {
    const resolve = track();
    assert.equal(resolve(next, 10), 's');
    assert.equal(resolve(next, 10010), expected);
  }
  const idle = inventory([]);
  const resolveProcess = track(processId);
  assert.equal(resolveProcess(idle, 10), processId);
  assert.equal(resolveProcess(idle, 10010), app);
  assert.equal(track()(inventory(['s'], { filter: 'listening' }), 10, true), 'overview');
});

test('a folded revision is a display parent only, even when still live at expiry', () => {
  const first = inventory(['s']);
  const other = inventory(['other'], { revision: 'r2', start: '11' });
  const app2 = other.roots[0], parent = first.index.get(processId);
  parent.parent = app2.id;
  first.index.set(app2.id, app2);
  const selection = new ActivitySelection();
  assert.equal(selection.resolve('s', first.index, first.a, 0), 's');
  assert.equal(selection.resolve('s', other.index, other.a, 10), 's');
  assert.equal(selection.resolve('s', other.index, other.a, 10010), 'overview');
});

test('a Windows socket directly under an attributed application falls back only to that prefix', () => {
  function runtime(ids, prefix) {
    const { a } = inventory(ids, { prefix });
    for (const socket of a.rows) socket.runtime_application = { application: a.processes.p.application, uid: 42 };
    a.processes = {};
    return { a, index: new Map(allRows(activityTree(a, [])).map(row => [row.id, row])) };
  }
  for (const [prefix, expected] of [['/fixture/one', app], ['/fixture/two', 'overview']]) {
    const first = runtime(['s'], '/fixture/one'), next = runtime(['new'], prefix);
    const selection = new ActivitySelection();
    assert.equal(first.index.get('s').parent, app);
    assert.equal(selection.resolve('s', first.index, first.a, 0), 's');
    assert.equal(selection.resolve('s', next.index, next.a, 100), 's');
    assert.equal(selection.resolve('s', next.index, next.a, 10100), expected);
  }
});
test('a process without a proven start has no retained selection or parent binding', () => {
  const first = inventory(['s']);
  const unproven = first.index.get(processId);
  unproven.process.start_ticks = '';
  assert.equal(track(processId)(first, 1), 'overview', 'losing identity invalidates a verified selection');
  const selection = new ActivitySelection();
  assert.equal(selection.resolve(processId, first.index, first.a, 2), processId);
  const missing = inventory([]);
  missing.index.delete(processId);
  assert.equal(selection.resolve(processId, missing.index, missing.a, 3), 'overview');
  assert.equal(selection.deadline, Infinity);
});

test('a recycled PID or socket never inherits selection or a previous process’s missing children', () => {
  const display = new ActivityDisplay();
  const first = inventory(['s']), changed = inventory(['other'], { start: '11' });
  display.observe(first.roots, first.a, 'one', 0);
  display.observe(changed.roots, changed.a, 'one', 10);
  assert.equal(display.project(changed.roots, 10).retained.size, 0);
  assert.equal(track(processId)(changed, 10), 'overview');
  assert.equal(track()(inventory(['s'], { start: '11' }), 10), 'overview');
  assert.equal(track()(inventory(['s'], { prefix: '/fixture/two' }), 10), 'overview');
});
