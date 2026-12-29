import test from 'node:test';
import assert from 'node:assert/strict';
import { Controller, generation } from './fixture.mjs';

function grouped() {
  const c = new Controller(true, () => {});
  const eligible = c.make(8);
  const [unrelated] = c.make(1, { uid: 1001 });
  c.replace([eligible[0], unrelated, ...eligible.slice(1)], eligible);
  return {
    c,
    eligible,
    unrelated,
    q: {
      generation,
      version: 1,
      operation: 'block-group-once',
      block_group: c.offer.token,
      event_ids: eligible.map((e) => e.id),
    },
  };
}

test('fixture counts one exact group even inside a wider presentation group', () => {
  const { c, eligible, unrelated, q } = grouped();
  const events = c.list().events;
  assert.equal(new Set(events.map((e) => e.request_group)).size, 1);
  assert.equal(events.filter((e) => e.block_group).length, 8);
  assert.equal(events[1].block_group, undefined);
  assert.equal(c.answer(q).block_group_result.blocked, 8);
  assert.deepEqual(c.events, [unrelated]);
  assert.equal(c.rules.length, 0);
  assert.equal(c.sessions.length, 0);
  const [fresh] = c.make();
  assert(!eligible.some((e) => e.id === fresh.id));
  c.replace([fresh]);
  assert.deepEqual(c.list().events, [fresh]);
});

test('reject omission, duplicate, foreign member, unwanted scope, stale token and replay in the fixture', () => {
  for (const mutate of [
    (q) => q.event_ids.pop(),
    (q) => (q.event_ids[1] = q.event_ids[0]),
    (q, other) => q.event_ids.push(other.id),
    (q) => (q.scope = 'persistent'),
    (q) => (q.generation = 'stale'),
    (q) => (q.block_group = '0'.repeat(128)),
  ]) {
    const { c, q, unrelated } = grouped();
    mutate(q, unrelated);
    assert.throws(() => c.answer(q));
    assert.equal(c.events.length, 9);
  }
  const { c, q } = grouped();
  c.answer(q);
  assert.throws(() => c.answer(q));
});

test('partial reply reports only submitted IDs and the retry stays pending', () => {
  const { c, q, eligible, unrelated } = grouped();
  c.partial = true;
  const r = c.answer(q).block_group_result;
  assert.equal(r.blocked, 7);
  assert.equal(r.skipped, 1);
  assert.equal(r.members.at(-1).status, 'retry');
  assert.deepEqual(c.events, [unrelated, eligible.at(-1)]);
});

function session() {
  const c = new Controller(true, () => {});
  c.resetSessions(true);
  const [e] = c.make(1, { direction: 'incoming', ipv6: true });
  e.process_session = 'process';
  c.replace([e]);
  const p = {
    version: 1,
    generation,
    operation: 'process-session-preview',
    id: e.id,
    action: 'block',
    session_match: { address: 'current', port: 'current' },
  };
  const { token, permission } = c.answer(structuredClone(p)).process_session_preview;
  const q = { ...p, operation: 'process-session-confirm', preview_token: token };
  return { c, permission, q };
}
test('session scope uses incoming service port, process generation and reviewed fields', () => {
  const { c, permission, q } = session();
  assert.equal(permission.service_port, 443);
  assert.equal(permission.remote_address, '2001:db8:2::12');
  assert.equal(permission.start, '1024');
  assert.equal(c.sessions.length, 0);
  assert.deepEqual(c.answer(q).process_session, permission);
  assert.equal(c.sessions.length, 1);
  assert.equal(c.rules.length, 0);
  const revoke = { version: 1, generation, operation: 'process-session-revoke', id: permission.id };
  assert.equal(c.answer(revoke).revoked_session_id, permission.id);
  assert.equal(c.sessions.length, 0);
  assert.throws(() => c.answer(revoke));
});

test('session fixture refuses changed scope, mismatched action or aged token', () => {
  for (const change of [
    (q) => (q.session_match.port = 'any'),
    (q) => (q.session_match.address = 'any'),
    (q) => (q.action = 'allow'),
    (q, c) => (c.sessionPreviews.get(q.preview_token).deadline = Date.now() - 1),
  ]) {
    const { c, q } = session();
    change(q, c);
    assert.throws(() => c.answer(q));
    assert.equal(c.sessions.length, 0);
    assert.equal(c.events.length, 1);
  }
});

test('Remember replies preserve explicit zones and cap preview expiry by the request', () => {
  const c = new Controller(true, () => {});
  const [event] = c.make(1, { lifetime: 2000 });
  c.replace([event]);
  const q = {
    version: 1,
    operation: 'decision-preview',
    generation,
    id: event.id,
    action: 'allow',
    scope: 'persistent',
    remember: { protocol: true, port: true, address: true, process: false },
    network_zone: 'internet',
    zone_revision: 'zones',
  };
  const zoned = c.answer(q).decision_preview;
  assert.equal(zoned.rule.schema, 4);
  assert.equal(zoned.rule.filter.network_zone, 'internet');
  assert.equal(zoned.expires_at, event.deadline);
  assert.equal(zoned.rule.filter.remote_port, 443);
  const any = c.answer({ ...q, network_zone: 'any' }).decision_preview;
  assert.equal(any.rule.schema, 2);
  assert.equal(c.rules.length, 0);
});
