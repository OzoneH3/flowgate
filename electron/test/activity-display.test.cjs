const { test } = require('node:test');
const assert = require('node:assert/strict');
const { ActivityDisplay } = require('../dist/test/activity-display.cjs');
const { allRows, flatten } = require('../dist/test/model.cjs');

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

test('absent connections and applications have labels only for 3s from first miss, never live counts', () => {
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
  assert.equal(view(display, tree([]), 2000, 'one', true).next, 4000);
  assert.equal(display.project(tree([]), 3999).retained.size, 3);
  assert.deepEqual([...display.project(tree([]), 4000).retained].sort(), ['a','s1']);
  assert.equal(display.project(tree([]), 5000).next, Infinity);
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
