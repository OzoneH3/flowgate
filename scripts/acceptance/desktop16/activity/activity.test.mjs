import test from 'node:test';
import assert from 'node:assert/strict';
import { inventory, fixture, identifiers } from './fixture.mjs';
import { visualReply } from './presentation.mjs';
import { changes } from './metrics.mjs';

const sample = (tick, kind = 'rank', n = 100) =>
  inventory(n, tick, kind, '2026-04-10T00:00:00.000Z', tick + 1);
const byId = (data, id) => data.rows.find((r) => r.id === id);
test('synthetic snapshots preserve a connected game while other sockets retire', () => {
  for (const size of [25, 100, 250, 500, 1000]) {
    const a = sample(0, 'rank', size),
      b = sample(1, 'rank', size);
    assert.equal(b.rows.length, size);
    assert.equal(new Set(b.rows.map((r) => r.id)).size, size);
    assert(b.rows.every((r) => r.owners.every((o) => b.processes[o])));
    assert(b.rows.some((r) => r.owners.length === 0));
    assert(b.rows.some((r) => r.owners.length > 1));
    assert.notDeepEqual(
      a.rows.map((r) => r.id),
      b.rows.map((r) => r.id),
    );
    assert.equal(a.processes['p6-0'].pid, b.processes['p6-1'].pid);
    assert.notEqual(a.processes['p6-0'].start_ticks, b.processes['p6-1'].start_ticks);
    const server = byId(a, identifiers.server);
    assert.deepEqual(server.owners, ['p0']);
    assert.equal(server.direction, 'outgoing');
    assert.equal(server.socket.protocol, 'udp');
    assert.deepEqual(server.socket, byId(b, identifiers.server).socket);
    assert.notEqual(server.traffic.download_bps, byId(b, identifiers.server).traffic.download_bps);
    assert.equal(a.processes.p0.application.kind, 'wine');
    assert.equal(a.processes.p0.application.key, a.processes.p2.application.key);
  }
});
test('partial, retired and rebound are distinct inputs', () => {
  const orig = byId(sample(0), identifiers.focus);
  const rebound = byId(sample(3, 'rebound'), orig.id);
  assert.deepEqual(orig.socket, rebound.socket);
  assert.notDeepEqual(rebound.owners, orig.owners);
  for (const kind of ['omit-game', 'omit-socket', 'retire']) {
    const next = sample(1, kind);
    assert.equal(next.complete, kind === 'retire');
    assert.equal(byId(next, orig.id), undefined);
    assert.equal(Boolean(next.processes.p0), kind !== 'omit-game');
  }
});
test('visual fixture offers exactly eight compatible members, no writes', () => {
  const state = { pending: 128, started: Date.now() };
  const q = { operation: 'list' },
    r = visualReply(fixture(q, false, state), q, state);
  assert.equal(r.events.length, 128);
  assert.equal(r.events.filter((e) => e.block_group).length, 8);
  assert.equal(new Set(r.events.slice(0, 8).map((e) => e.flow.remote)).size, 1);
  assert.equal(new Set(r.events.slice(0, 8).map((e) => e.flow.local)).size, 8);
  const write = { operation: 'decide' };
  assert(visualReply(fixture(write, false, state), write, state).error);
});
test('presentation detector distinguishes displacement from focus and selection loss', () => {
  const before = {
    selected: 'game',
    focusControl: 'tree',
    title: 'Game',
    scroll: 310,
    game: { y: 320, inView: true },
  };
  const after = { ...before, scroll: 300, game: { y: 350, inView: true } };
  assert.equal(changes(before, after).anchorShift, 30);
  assert.equal(changes(before, after).scrollDelta, -10);
  assert.equal(changes(before, after).lostFocus, false);
  assert.equal(changes(before, after).selectionReset, false);
  const missing = changes(before, {
    ...after,
    title: '',
    selected: null,
    focusControl: 'input',
    game: { y: null, inView: false },
  });
  assert(missing.lostFocus && missing.anchorLost && missing.selectionReset && missing.inspectorChanged);
  assert.equal(missing.anchorShift, null);
});
import { grants, sessionReply } from './sessions.mjs';
test('only an exact active session and generation may change the model inventory', () => {
  const state = { grants: grants(), revocations: [] };
  const q = { operation: 'process-session-revoke', generation: 'synthetic-desktop', id: state.grants[0].id };
  const call = (query, ro = false) => sessionReply(fixture(query, ro, state), query, state);
  assert(call({ ...q, generation: 'other' }).error);
  assert(call({ ...q, id: 'not-active' }).error);
  assert(call(q, true).error);
  assert.equal(state.grants.length, 3);
  assert.equal(call(q).revoked_session_id, q.id);
  assert(call(q).error);
  assert.equal(call({ operation: 'list' }).process_sessions.length, 2);
});
