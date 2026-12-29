const { test } = require('node:test');
const assert = require('node:assert/strict');
const { blockGroup, reviewedBlockGroup, GROUP_BLOCK_CAPABILITY } = require('../dist/test/block-group.cjs');
const { promptState } = require('../dist/test/prompt-state.cjs');
const { advanceClock } = require('../dist/test/state-clock.cjs');

const now = Date.parse('2026-01-02T03:04:05Z');
const token = 'a'.repeat(128);
const id = n => n.toString(16).padStart(32, '0');
const ref = { generation: 'session', id: id(1) };
const wine = (key, prefix) => ({
  key, prefix, revision: 'r1', name: 'Relay', kind: 'wine',
  executable: '/drive_c/' + key + '.exe', runtime: '/runtime/wine',
});
function snapshot(app = wine('alpha', '/prefix-a')) {
  const events = Array.from({ length: 8 }, (_, i) => {
    const remainingMs = i === 6 ? 1300 : 30000;
    return {
      id: id(i + 1), block_group: token, block_group_count: 8, request_group: 'visual',
      state: 'awaiting-decision', first_seen: new Date(now - 1000 + i).toISOString(),
      deadline: new Date(now + remainingMs).toISOString(), remainingMs, scope_previews: { once: 'Once' },
      flow: { protocol: 'udp', direction: 'outgoing', local: '192.0.2.1:' + (40500 + i),
        remote: '198.51.100.1:443', network_scope: { zone: 'internet', revision: 'z1' } },
      attribution: {
        status: 'corroborated', visibility_complete: true, application: { ...app },
        owners: [{ pid: 44, start_ticks: '9', uid: 1000, application: { ...app } }],
      },
    };
  });
  return {
    publication: 9, observation: {},
    control: { generation: ref.generation, connected: true, readOnly: false, permissions: { can_decide: true },
      serverNow: now, block_group_capability: GROUP_BLOCK_CAPABILITY, events },
  };
}
test('permission projection carries only the reviewed IDs and shortest lifetime alongside the bound event', () => {
  const s = snapshot();
  const { events } = s.control;
  events[6].reason = 'private member detail';
  const ids = events.map(e => e.id);
  events.push({ ...events[1], id: id(9), block_group: undefined, block_group_count: undefined });
  const card = promptState(s, ref);
  assert.deepEqual(card.control.events.map(e => e.id), [ref.id]);
  assert.equal(card.prompt.pendingRequests, 9);
  assert.deepEqual(card.prompt.blockGroup, { ...ref, block_group: token, ids, remainingMs: 1300 });
  assert.deepEqual(reviewedBlockGroup(s.control, events[0]), card.prompt.blockGroup);
  assert(!JSON.stringify(card).includes('private member detail'));
  assert(!JSON.stringify(card).includes(id(9)));
  assert.equal(promptState(s, { ...ref, id: id(9) }).prompt.blockGroup, undefined);
  assert.equal(promptState(s, { ...ref, generation: 'old' }).prompt.blockGroup, undefined);
});
test('clock expires the grouped offer when an unseen member expires, leaving the representative actionable', () => {
  const s = snapshot();
  const card = promptState(s, ref);
  const tick = (ms, fields) => ({ generation: ref.generation, serverNow: now + ms, ...fields });
  const mid = advanceClock(card, tick(600));
  assert.equal(mid.prompt.blockGroup.remainingMs, 700);
  assert.equal(card.prompt.blockGroup.remainingMs, 1300, 'clock does not mutate an earlier review');
  for (const late of [tick(500), tick(1400, { publication: 8 }), tick(1500, { generation: 'other' })])
    assert.equal(advanceClock(mid, late), mid);
  const queue = { pendingRequests: 7, pendingGroups: 1, nextGroups: 0, similar: 7 };
  const expired = advanceClock(mid, tick(1300, { queue }));
  assert.equal(expired.prompt.blockGroup.remainingMs, 0);
  assert.equal(expired.prompt.pendingRequests, 7);
  assert.equal(expired.control.events[0].remainingMs, 28700);
  assert.equal(advanceClock(expired, tick(1800)).prompt.blockGroup.remainingMs, 0);
  const full = advanceClock(s, tick(1300));
  assert.equal(blockGroup(full.control, full.control.events[0]), undefined);
  assert.equal(promptState(full, ref).prompt.blockGroup, undefined);
});
test('a visual match or contradictory member cannot grant grouped Block once', () => {
  for (const change of [
    c => delete c.block_group_capability, c => c.reconciling = true, c => c.readOnly = true,
    c => c.connected = false, c => c.permissions.can_decide = false,
    c => c.events[2].attempt = { phase: 'unknown' }, c => c.events[2].state = 'blocked',
    c => delete c.events[2].scope_previews.once, c => c.events[2].flow.direction = 'incoming',
    c => c.events[2].flow.protocol = 'tcp', c => c.events[2].flow.network_scope.revision = 'z2',
    c => c.events[2].attribution.visibility_complete = false,
    c => c.events[2].attribution.owners.push({ ...c.events[2].attribution.owners[0], pid: 45 }),
    c => c.events[2].local_peer = { correlated_event_id: id(4) },
    c => c.events[2].id = id(4), c => c.events[2].block_group = 'b'.repeat(128),
  ]) {
    const s = snapshot();
    change(s.control);
    assert.equal(blockGroup(s.control, s.control.events[0]), undefined, String(change));
    assert.equal(promptState(s, ref).prompt.blockGroup, undefined, String(change));
  }
});
test('corroborated Wine groups cannot cross application, prefix or revision, or inherit a reported identity', () => {
  for (const [key, prefix, other, otherPrefix] of [
    ['alpha', '/prefix-a', 'beta', '/prefix-b'], ['beta', '/prefix-b', 'alpha', '/prefix-a'],
  ]) {
    const app = wine(key, prefix);
    assert.equal(promptState(snapshot(app), ref).prompt.blockGroup.ids.length, 8);
    for (const replacement of [wine(other, prefix), wine(key, otherPrefix), { ...app, revision: 'r2' }]) {
      const s = snapshot(app);
      const a = s.control.events[4].attribution;
      a.application = a.owners[0].application = replacement;
      assert.equal(promptState(s, ref).prompt.blockGroup, undefined);
    }
    const reported = snapshot(app);
    for (const e of reported.control.events) e.attribution.reported_wine = { application: app, uid: 1000 };
    assert.equal(promptState(reported, ref).prompt.blockGroup, undefined);
  }
});
