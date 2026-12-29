const { socketDirectory } = require('./socket-directory.cjs');
// Queue reconciliation (queue-reconcile-v1), For a while from an ended request
// whose process is alive (request-for-a-while-v1) and For a while durations
// (decision-for-a-while-durations-v1). Synthetic sockets and a minimal DOM; no
// daemon, no window.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { Backend, reconcileListed, settlementKey } = require('../dist/test/backend.cjs');
const { AutomaticPrompts, inputSettled, requestGroups } = require('../dist/test/automatic-prompts.cjs');
const { validateDecision, parseReply } = require('../dist/test/protocol.cjs');
const lease = require('../dist/test/process-lease.cjs');
const pd = require('../dist/test/prompt-decision.cjs');
const { REMEMBER_FIELDS_CAPABILITY, DEFAULT_REMEMBER } = require('../dist/test/decision-remember.cjs');
const { REQUEST_RULE_CAPABILITY } = require('../dist/test/request-rule.cjs');

const CAPS = [
  'explicit-administrator-v1',
  REMEMBER_FIELDS_CAPABILITY,
  REQUEST_RULE_CAPABILITY,
  lease.FOR_A_WHILE_CAPABILITY,
  lease.FOR_A_WHILE_DURATIONS_CAPABILITY,
  pd.REQUEST_FOR_A_WHILE_CAPABILITY,
  'queue-reconcile-v1',
];
const DURATIONS = [15, 60, 300, 600, 1800, 3600];
const ev = (id, over = {}) => ({
  id,
  state: 'awaiting-decision',
  reason: 'waiting',
  deadline: new Date(Date.now() + 60000).toISOString(),
  first_seen: new Date(Date.now() - 1000).toISOString(),
  permission: '',
  flow: { direction: 'outgoing', protocol: 'tcp', local: '10.1.0.1:40000', remote: '10.1.0.2:443' },
  attribution: {
    application: { key: 'k', revision: 'r', name: 'curl', executable: '/usr/bin/curl' },
    owners: [{ pid: 4242, start_ticks: '9', uid: 1000 }],
    status: 'directly-associated',
    reason: 'one holder',
    visibility_complete: true,
  },
  scope_previews: { once: 'Once', 'for-a-while': 'For a while' },
  remembered_filter: { application: 'k', revision: 'r', uid: 1000, direction: 'outgoing', protocol: 'tcp', remote_address: '10.1.0.2', local_port: 0, remote_port: 443 },
  ...over,
});
const endedLive = (over = {}) =>
  ev('ended', {
    state: 'expired',
    reason: 'Connection ended: original socket is no longer present; process/executable change is not established',
    revalidation: {
      code: 'connection_ended',
      reason: 'Connection ended: original socket is no longer present; process/executable change is not established',
      checked_at: new Date().toISOString(),
      changes: [{ field: 'socket_inode_cookie', before: 'a', after: '' }],
    },
    request_rule: { available: true, process_state: 'running', until: new Date(Date.now() + 600000).toISOString(), process_lease_available: true, pid: 4242 },
    ...over,
  });

// One fake control endpoint. `hold` delays list responses until released;
// every response's events are produced from `world` at RESPONSE time unless
// the list was held, in which case they are the snapshot at request time.
async function fixture(t, { caps = CAPS, handle } = {}) {
  const dir = socketDirectory(),
    endpoint = path.join(dir, 's'),
    sent = [],
    world = { events: [], leases: [], hold: false, held: [], serverTime: () => new Date().toISOString() };
  const base = (events = world.events) => ({
    version: 1, generation: world.generation || 'g', read_only: false, mode: 'daemon-monitor', server_time: world.serverTime(),
    ...(world.groupCapability ? { block_group_capability: world.groupCapability } : {}),
    ...(world.sessions ? { process_session_capability: 'process-session-v1', process_sessions: world.sessions } : {}),
    ...(world.snapshotRevision ? { snapshot_revision: world.snapshotRevision, snapshot_at: world.serverTime() } : {}),
    capabilities: caps, for_a_while_durations: DURATIONS,
    permissions: { role: 'administrator', observation_scope: 'machine', policy_scope: 'machine', can_manage_rules: true, can_decide: true },
    events: JSON.parse(JSON.stringify(events)), process_leases: world.leases,
  });
  const server = net.createServer((s) =>
    s.once('data', (raw) => {
      const q = JSON.parse(raw);
      sent.push(q);
      if (q.operation === 'list' && world.dropLists) return s.end();
      if (q.operation === 'list' && world.hold) {
        const snapshot = base();
        world.held.push(() => s.end(JSON.stringify(snapshot) + '\n'));
        return;
      }
      if (q.operation !== 'list' && handle) {
        const r = handle(q, world);
        if (r === 'drop') return s.end();
        return s.end(JSON.stringify({ ...base(), ...r }) + '\n');
      }
      s.end(JSON.stringify(base()) + '\n');
    }),
  );
  await new Promise((r) => server.listen(endpoint, r));
  const b = new Backend(endpoint, endpoint, () => {});
  t.after(() => {
    b.stop();
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const release = () => {
    world.hold = false;
    for (const f of world.held.splice(0)) f();
  };
  return { b, sent, world, release };
}
const visible = (b) => requestGroups(b.view().control.events).flatMap((g) => g.events.map((e) => e.id));
const until = (fn) =>
  new Promise((resolve, reject) => {
    const end = Date.now() + 2000;
    const tick = () => (fn() ? resolve() : Date.now() > end ? reject(Error('timeout')) : setTimeout(tick, 5));
    tick();
  });

// The signed offer covers individual event IDs. The old request_group alone
// must never confer this authority, even when endpoint labels are identical.
const signedGroup = 'a'.repeat(128);
const groupedEvents = (n = 8) => Array.from({ length: n }, (_, i) =>
  ev((i + 1).toString(16).padStart(32, '0'), {
    request_group: 'visual',
    block_group: signedGroup,
    block_group_count: n,
    flow: { ...ev('x').flow, local: '10.1.0.1:' + (40000 + i) },
  }));
function offer(world, n = 8) {
  world.groupCapability = 'grouped-block-once-v1';
  world.events = groupedEvents(n);
  return { generation: 'g', id: world.events[1].id, block_group: signedGroup, ids: world.events.map(e => e.id) };
}
function blockResult(ids, statuses = []) {
  const members = ids.map((id, i) => ({ id, status: statuses[i] ?? 'blocked' }));
  const blocked = members.filter(m => m.status === 'blocked').length;
  return { block_group_result: { blocked, skipped: ids.length - blocked, members } };
}
test('one grouped Block once reserves exactly eight requests and keeps newer arrivals and unrelated requests open', async t => {
  const unrelated = ev('d'.repeat(32), { request_group: 'visual' });
  const arrival = ev('e'.repeat(32), { request_group: 'visual' });
  const { b, world, release, sent } = await fixture(t, {
    handle(q, w) {
      w.events = [unrelated, arrival];
      return blockResult(q.event_ids);
    },
  });
  const choice = offer(world);
  world.events.push(unrelated);
  await b.pollControl();
  world.hold = true;
  const stale = b.pollControl();
  await until(() => world.held.length === 1);
  const submission = b.blockGroupOnce(choice);
  assert.equal(b.view().control.events.filter(e => e.attempt?.phase === 'submitting').length, 8);
  assert.equal((await b.blockGroupOnce(choice)).phase, 'rejected', 'repeated click cannot race a submission');
  const ack = await submission;
  assert.equal(ack.phase, 'acknowledged');
  assert.equal(ack.result.blocked, 8);
  assert.equal(ack.result.skipped, 0);
  assert.deepEqual(visible(b), [unrelated.id]);
  release();
  await stale;
  assert.deepEqual(visible(b), [unrelated.id], 'a held list cannot revive the submitted eight');
  await until(() => !b.view().control.reconciling);
  assert.deepEqual(visible(b).sort(), [unrelated.id, arrival.id]);
  assert.deepEqual(sent.filter(q => q.operation !== 'list'), [{
    version: 1, operation: 'block-group-once', generation: 'g', block_group: signedGroup, event_ids: choice.ids,
  }]);
});
test('256 incoming IPv6 attempts with distinct remote source ports use one reviewed request', async t => {
  const { b, world, sent } = await fixture(t, {
    handle(q, w) {
      w.events = [];
      return blockResult(q.event_ids);
    },
  });
  const choice = offer(world, 256);
  for (const [i, event] of world.events.entries())
    event.flow = { direction: 'incoming', protocol: 'udp', family: 'ipv6',
      local: '[2001:db8:1::1]:4000', remote: '[2001:db8:2::1]:' + (40100 + i) };
  await b.pollControl();
  const ack = await b.blockGroupOnce(choice);
  assert.equal(ack.phase, 'acknowledged');
  assert.equal(ack.result.blocked, 256);
  assert.equal(sent.filter(q => q.operation !== 'list').length, 1);
  await until(() => !b.view().control.reconciling);
});
test('group reply confirms only blocked members, including races with expiry and external decisions', async t => {
  const { b, world } = await fixture(t, {
    handle(q, w) {
      w.events = w.events.slice(2, 4);
      return blockResult(q.event_ids, ['expired', 'unavailable', 'changed', 'retry']);
    },
  });
  const choice = offer(world);
  await b.pollControl();
  const ack = await b.blockGroupOnce(choice);
  assert.equal(ack.phase, 'acknowledged');
  assert.match(ack.message, /Blocked 4 once.*4 skipped/);
  assert.deepEqual(ack.result, blockResult(choice.ids, ['expired', 'unavailable', 'changed', 'retry']).block_group_result);
  assert(b.view().control.events.slice(0, 4).every(e => e.attempt?.message === 'Skipped · refreshing'));
  assert.deepEqual(b.view().control.events.filter(e => e.state === 'blocked').map(e => e.id), choice.ids.slice(4));
  await until(() => !b.view().control.reconciling);
  assert.deepEqual(visible(b).sort(), choice.ids.slice(2, 4));
  assert(b.view().control.events.every(e => !e.attempt));
});
test('Block once group validates a complete live signed list and never falls back to single requests', async t => {
  const { b, world, sent } = await fixture(t);
  for (const change of [
    w => delete w.groupCapability,
    w => w.groupCapability = 'grouped-block-once-v2',
    w => w.events.pop(),
    w => w.events[0].block_group_count++,
    w => w.events[0].block_group = 'b'.repeat(128),
    w => w.events[0].attribution.owners[0].start_ticks = '10',
    w => w.events[0].attribution.owners[0].uid++,
    w => w.events[0].attribution.application.key = 'other',
    w => w.events[0].flow.remote = '10.1.0.2:8443',
    w => w.events[0].deadline = new Date(Date.now() - 1).toISOString(),
    w => w.events[0].state = 'allowed',
    w => w.generation = 'new',
  ]) {
    const choice = offer(world);
    change(world);
    await b.pollControl();
    assert.equal((await b.blockGroupOnce(choice)).phase, 'rejected', String(change));
    await b.pollControl();
  }
  world.generation = 'g';
  const choice = offer(world);
  await b.pollControl();
  for (const bad of [{ action: 'allow' }, { scope: 'always' }, { ids: [choice.id] },
    { ids: [choice.id, choice.id] }, { ids: groupedEvents(257).map(e => e.id) }, { block_group: 'visual' }])
    await assert.rejects(b.blockGroupOnce({ ...choice, ...bad }), /Invalid Block once selection/);
  for (const bad of [{ ids: choice.ids.slice(1) }, { block_group: 'f'.repeat(128) }, { generation: 'older' }])
    assert.equal((await b.blockGroupOnce({ ...choice, ...bad })).phase, 'rejected');
  assert(sent.every(q => q.operation === 'list'));
});
test('lost, contradictory or incomplete group receipts stay unknown and are never resubmitted', async t => {
  let response;
  const { b, world, sent } = await fixture(t, { handle: () => response });
  const choice = offer(world);
  await b.pollControl();
  let writes = 0;
  for (response of ['drop', {}, { generation: 'old', ...blockResult(choice.ids) },
    { error: 'publication failed', error_code: 'snapshot_unavailable' },
    blockResult(choice.ids.slice(1)), blockResult([...choice.ids].reverse()), blockResult(choice.ids, ['granted']),
    { block_group_result: { ...blockResult(choice.ids).block_group_result, blocked: 0 } }]) {
    const outcome = await b.blockGroupOnce(choice);
    assert.equal(outcome.phase, 'unknown');
    assert(b.view().control.events.every(e => e.attempt?.phase === 'unknown'));
    await until(() => !b.view().control.reconciling);
    assert.equal(sent.filter(q => q.operation !== 'list').length, ++writes);
    assert(b.view().control.events.every(e => !e.attempt));
  }
  response = { error: 'request changed', error_code: 'stale_decision' };
  assert.equal((await b.blockGroupOnce(choice)).phase, 'rejected');
  await until(() => !b.view().control.reconciling);
  assert.equal(sent.filter(q => q.operation !== 'list').length, ++writes);
});
test('reconcileListed: a stale list never reopens; only a newer observation may', () => {
  const settled = new Map([[settlementKey('g', 'a'), { issued: 5, serverTime: 1000, state: 'allowed', until: Infinity }]]);
  const listed = [ev('a'), ev('b')];
  // Issued before (or at) the acknowledgement: replaced, never awaiting.
  for (const [issued, time] of [[3, 2000], [5, 2000]]) {
    const out = reconcileListed(listed, 'g', issued, time, settled);
    assert.equal(out[0].state, 'allowed');
    assert.equal(out[1].state, 'awaiting-decision', 'unrelated request untouched');
  }
  // Issued after but with an older server clock: still stale.
  assert.equal(reconcileListed(listed, 'g', 6, 999, settled)[0].state, 'allowed');
  // Another generation is a different request.
  assert.equal(reconcileListed(listed, 'h', 3, 0, settled)[0].state, 'awaiting-decision');
  // A non-awaiting authoritative state passes through unchanged.
  assert.equal(reconcileListed([ev('a', { state: 'blocked' })], 'g', 3, 0, settled)[0].state, 'blocked');
  // Newer authoritative observation (issued after the ack, server time not earlier) wins.
  assert.equal(reconcileListed(listed, 'g', 6, 1000, settled)[0].state, 'awaiting-decision');
  assert.equal(settled.size, 0, 'the backend reopened it; the local record is dropped');
});

test('acknowledged Allow removes the request at once; settled ids are removed; a stale poll cannot reopen', async (t) => {
  const { b, world, release, sent } = await fixture(t, {
    handle: (q, w) => {
      if (q.operation !== 'decide') return {};
      const decided = { ...w.events.find((e) => e.id === q.id), state: 'allowed', reason: 'explicit' };
      w.events = w.events.map((e) => (e.id === q.id ? decided : e.id === 'covered' ? { ...e, state: 'allowed' } : e));
      return { decision: decided, settled: [{ id: 'covered', state: 'allowed', rule: 'user:x' }] };
    },
  });
  world.events = [ev('first'), ev('covered', { request_group: 'G' }), ev('other', { flow: { ...ev('x').flow, local: '10.1.0.1:40009' } })];
  await b.pollControl();
  assert.deepEqual(visible(b).sort(), ['covered', 'first', 'other']);
  // A poll issued BEFORE the acknowledgement, answered after it (stale).
  world.hold = true;
  const stale = b.pollControl();
  await until(() => world.held.length === 1);
  const once = await b.decide({ generation: 'g', id: 'first', action: 'allow', scope: 'once' });
  assert.equal(once.phase, 'acknowledged');
  const prompts = new AutomaticPrompts();
  assert.equal(b.view().control.reconciling, true);
  assert.equal(prompts.next(b.view(), false), undefined, 'acknowledgement alone cannot present the next card');
  assert.deepEqual(visible(b), ['other'], 'decided and settled ids removed immediately; nothing guessed');
  release();
  await stale;
  assert.deepEqual(visible(b), ['other'], 'stale list did not reopen decided/settled requests');
  // Reconnect-style list issued after the ack: authoritative non-awaiting states.
  await b.pollControl();
  assert.deepEqual(visible(b), ['other']);
  assert.equal(b.view().control.events.find((e) => e.id === 'first').state, 'allowed');
  assert.equal(sent.filter((q) => q.operation === 'decide').length, 1);
});

for (const action of ['allow', 'block']) {
  test(action + ' waits for a new list even when the acknowledgement omits other affected requests', async t => {
    const { b, world, release } = await fixture(t, {
      handle(q, w) {
        const state = action === 'allow' ? 'allowed' : 'blocked';
        w.events = w.events.map(e => e.id === 'next' ? e : { ...e, state });
        return { decision: w.events[0] };
      },
    });
    world.events = [ev('first'), ev('covered'), ev('next')];
    await b.pollControl();
    world.hold = true;
    const result = await b.decide({ generation: 'g', id: 'first', action, scope: 'once' });
    assert.equal(result.phase, 'acknowledged');
    await until(() => world.held.length === 1);
    const prompts = new AutomaticPrompts();
    assert.equal(prompts.next(b.view(), false), undefined);
    assert.deepEqual(visible(b), ['covered', 'next']);
    release();
    await until(() => !b.view().control.reconciling);
    assert.equal(prompts.next(b.view(), false).id, 'next');
  });
}
test('other requests stay until the backend reports them non-awaiting (no guessing by name/endpoint)', async (t) => {
  const { b, world } = await fixture(t, {
    handle: (q, w) => {
      const decided = { ...w.events.find((e) => e.id === q.id), state: 'allowed' };
      w.events = w.events.map((e) => (e.id === q.id ? decided : e));
      return { decision: decided };
    },
  });
  // Same application, same endpoint, same group: still a separate request.
  world.events = [ev('a', { request_group: 'G' }), ev('b', { request_group: 'G' })];
  await b.pollControl();
  await b.decide({ generation: 'g', id: 'a', action: 'allow', scope: 'once' });
  assert.deepEqual(visible(b), ['b']);
  world.events = world.events.map((e) => (e.id === 'b' ? { ...e, state: 'blocked' } : e));
  await b.pollControl();
  assert.deepEqual(visible(b), []);
});

test('lost acknowledgement: no new prompt until an authoritative list issued afterwards was read', async (t) => {
  const { b, world, release } = await fixture(t, { handle: () => 'drop' });
  world.events = [ev('a'), ev('b', { flow: { ...ev('x').flow, local: '10.1.0.1:40002' } })];
  await b.pollControl();
  const prompts = new AutomaticPrompts();
  assert.equal(prompts.next(b.view(), false).id, 'a');
  // A list already in flight before the failure must not end reconciliation.
  world.hold = true;
  const inflight = b.pollControl();
  await until(() => world.held.length === 1);
  const result = await b.decide({ generation: 'g', id: 'a', action: 'allow', scope: 'once' });
  assert.equal(result.phase, 'unknown');
  assert.equal(b.view().control.reconciling, true);
  assert.equal(prompts.next(b.view(), false), undefined, 'no popup while reconciling');
  assert.deepEqual(prompts.follow(b.view(), { generation: 'g', id: 'a' }), { generation: 'g', id: 'a' }, 'card stays');
  // The backend did decide it (the ack was lost).
  world.events = world.events.map((e) => (e.id === 'a' ? { ...e, state: 'allowed', reason: 'explicit' } : e));
  release();
  await inflight;
  // The chained authoritative read completes reconciliation.
  await until(() => !b.view().control.reconciling);
  assert.equal(b.view().control.events.find((e) => e.id === 'a').state, 'allowed');
  assert.equal(prompts.next(b.view(), false).id, 'b', 'next request only after reconciliation');
});

test('rejected decision also reconciles before the next prompt', async (t) => {
  const { b, world } = await fixture(t, {
    handle: (q, w) => {
      w.events = w.events.map((e) => (e.id === q.id ? { ...e, state: 'expired', revalidation: endedLive().revalidation } : e));
      return { error: 'Connection ended: original socket is no longer present', error_code: 'connection_ended' };
    },
  });
  world.events = [ev('a'), ev('b', { flow: { ...ev('x').flow, local: '10.1.0.1:40002' } })];
  await b.pollControl();
  const r = await b.decide({ generation: 'g', id: 'a', action: 'allow', scope: 'once' });
  assert.equal(r.phase, 'rejected');
  assert.match(pd.shortError(r.message.replace(/^Backend rejected: /, '')), /^This connection has ended\.$/);
  await until(() => !b.view().control.reconciling);
  assert.equal(new AutomaticPrompts().next(b.view(), false).id, 'b');
});

test('no automatic advance under the same click or keypress (input-release + pacing guard)', () => {
  const g = { now: 1000, transitionUntil: 0, keys: 0, rendererKeys: 0, pointerDown: false };
  assert.equal(inputSettled(g), true);
  assert.equal(inputSettled({ ...g, pointerDown: true }), false, 'pointer still down after the click');
  assert.equal(inputSettled({ ...g, keys: 1 }), false, 'Enter/Space still held');
  assert.equal(inputSettled({ ...g, rendererKeys: 1 }), false);
  assert.equal(inputSettled({ ...g, transitionUntil: 1650 }), false, '650 ms pacing after release');
  assert.equal(inputSettled({ ...g, now: 1650, transitionUntil: 1650 }), true);
  const main = fs.readFileSync(path.join(__dirname, '../src/main.ts'), 'utf8');
  assert.equal((main.match(/promptInputSettled\(\)/g) || []).length, 2, 'both presentation paths use the guard');
  assert.match(main, /TRANSITION_MS = 650/);
});

test('ended request whose process runs: For a while creates the lease only, settles queued ids', async (t) => {
  const leaseUntil = new Date(Date.now() + 60000).toISOString();
  const { b, world, sent } = await fixture(t, {
    handle: (q, w) => {
      assert.equal(q.operation, 'request-for-a-while');
      const l = { id: 'L1', action: q.action, direction: 'outgoing', application: 'k', application_name: 'curl', executable: '/usr/bin/curl', uid: 1000, pid: 4242, start: '9', until: leaseUntil, remaining_ms: 60000, seconds: q.duration_seconds ?? 15, event_id: q.id };
      w.leases = [l];
      w.events = w.events.map((e) => (e.id === 'queued' ? { ...e, state: 'blocked', rule: 'while:L1' } : e));
      return { process_lease: l, request_ended: true, settled: [{ id: 'queued', state: 'blocked', rule: 'while:L1' }], scope_preview: 'For a while: Block for process 4242 (1 minute), outgoing connections only. This ended request was not delivered.' };
    },
  });
  world.events = [endedLive(), ev('queued', { flow: { ...ev('x').flow, local: '10.1.0.1:40002' } }), ev('sibling', { attribution: { ...ev('x').attribution, owners: [{ pid: 5, start_ticks: '1', uid: 1000 }] }, flow: { ...ev('x').flow, local: '10.1.0.1:40003' } })];
  await b.pollControl();
  const ended = b.view().control.events.find((e) => e.id === 'ended');
  assert.ok(pd.endedRequest(ended));
  assert.ok(pd.endedLeaseAvailable(ended, CAPS));
  assert.equal(pd.endedLeaseReason(ended, CAPS), '');
  const plan = pd.promptPlan(ended, 'block', { generation: 'g', zoneRevision: '', capabilities: CAPS, forAWhile: true, forAWhileSeconds: 60, remember: false, fields: { ...DEFAULT_REMEMBER }, duration: 0 });
  assert.deepEqual(plan, { kind: 'ended-lease', choice: { generation: 'g', id: 'ended', action: 'block', duration_seconds: 60 } });
  const r = await b.requestForAWhile(plan.choice);
  assert.equal(r.lease.pid, 4242);
  assert.equal(pd.endedLeaseResult(r.lease), 'For a while: Block for process 4242 (1 min). This ended request was not delivered.');
  assert.deepEqual(visible(b), ['sibling'], 'queued same-process request removed by the settled id; sibling stays');
  assert.equal(b.view().control.processLeases[0].id, 'L1');
  // No decision or rule operation; a repeated click returns the same result without a second call.
  await b.requestForAWhile(plan.choice);
  assert.equal(sent.filter((q) => q.operation === 'request-for-a-while').length, 1);
  assert.ok(!sent.some((q) => q.operation === 'decide' || /rule/.test(q.operation)));
  assert.deepEqual(sent.find((q) => q.operation === 'request-for-a-while'), { version: 1, operation: 'request-for-a-while', generation: 'g', id: 'ended', action: 'block', duration_seconds: 60 });
  assert.throws(() => pd.validateEndedLease({ ...plan.choice, duration_seconds: 20 }));
  assert.throws(() => pd.validateEndedLease({ ...plan.choice, scope: 'once' }));
});

test('ended request whose process exited: For a while unavailable with one short reason; Remember stays', async (t) => {
  const exited = endedLive({ request_rule: { available: true, process_state: 'ended', until: new Date(Date.now() + 600000).toISOString(), process_lease_available: false } });
  const { b, world, sent } = await fixture(t, { handle: () => ({ error: 'The process has exited (PID 4242); For a while has nothing to cover', error_code: 'process_ended' }) });
  world.events = [exited];
  await b.pollControl();
  const e = b.view().control.events[0];
  assert.equal(pd.endedLeaseReason(e, CAPS), 'The process has exited; For a while has nothing to cover.');
  assert.deepEqual(pd.promptPlan(e, 'block', { generation: 'g', zoneRevision: '', capabilities: CAPS, forAWhile: true, remember: false, fields: { ...DEFAULT_REMEMBER }, duration: 0 }), { kind: 'unavailable', note: pd.ENDED_PROCESS_EXITED });
  await assert.rejects(b.requestForAWhile({ generation: 'g', id: 'ended', action: 'block' }), /unavailable/);
  assert.equal(sent.filter((q) => q.operation === 'request-for-a-while').length, 0);
  // Remember -> Allow/Block still plans the request-rule save.
  assert.equal(pd.promptPlan(e, 'allow', { generation: 'g', zoneRevision: '', capabilities: CAPS, forAWhile: false, remember: true, fields: { ...DEFAULT_REMEMBER }, duration: 0 }).kind, 'request-rule');
  // A backend refusal is shown short.
  assert.equal(pd.shortError('process_ended: The process has exited (PID 4242); For a while has nothing to cover'), pd.ENDED_PROCESS_EXITED);
  // Live process but old backend: unavailable, plain explanation.
  assert.equal(pd.endedLeaseReason(endedLive(), CAPS.filter((c) => c !== pd.REQUEST_FOR_A_WHILE_CAPABILITY)), 'Unavailable: this request has ended.');
});

test('ended card: one short main message; raw connection_ended reasons stay in Details', () => {
  const failure = { code: 'connection_ended', message: 'Connection ended: original socket is no longer present; process/executable change is not established' };
  assert.equal(pd.endedSummary(failure), 'This connection has ended.');
  assert.equal(pd.ENDED_MESSAGE, 'This connection has ended.');
  assert.equal(pd.shortError('connection_ended: ' + failure.message), 'This connection has ended.');
  assert.equal(pd.ENDED_NEEDS_CHOICE, 'Check Remember to save a rule, or For a while for the running process.');
  const src = fs.readFileSync(path.join(__dirname, '../src/renderer.ts'), 'utf8');
  assert.ok(!src.includes('reviewFailureSummary('), 'renderer uses the short ended summary');
  assert.ok(src.includes("$('revalidationDetails').textContent = failure ? `${failure.code}: ${failure.message}` : '—'"), 'raw reason in Details');
});

test('durations: offered set, saved default, expiry preview, validated decisions, backend until', async (t) => {
  const control = { capabilities: CAPS, forAWhileDurations: [15, 60, 300, 600, 1800, 3600, 7] };
  assert.deepEqual(lease.forAWhileDurations(control), DURATIONS, 'unknown values ignored');
  assert.deepEqual(lease.forAWhileDurations({ capabilities: [lease.FOR_A_WHILE_CAPABILITY] }), [15], 'old backend: fixed 15 s');
  assert.equal(lease.defaultForAWhile(300, DURATIONS), 300);
  assert.equal(lease.defaultForAWhile(300, [15]), 15, 'saved choice not offered -> 15 s');
  assert.equal(lease.defaultForAWhile('x', DURATIONS), 3600);
  assert.equal(lease.defaultForAWhile(undefined, DURATIONS), 3600);
  assert.equal(lease.defaultForAWhile(15, DURATIONS), 15, 'explicit shorter choice is preserved');
  assert.ok(lease.validForAWhileSeconds(3600) && !lease.validForAWhileSeconds(20) && !lease.validForAWhileSeconds('60'));
  assert.deepEqual(DURATIONS.map(lease.durationLabel), ['15 s', '1 min', '5 min', '10 min', '30 min', '1 h']);
  const now = new Date(2026, 9, 19, 14, 2, 0).getTime();
  assert.match(lease.expiryPreview(1800, now), /^until 14:32$/);
  assert.match(lease.expiryPreview(15, now), /^until 14:02:15$/);
  assert.match(lease.forAWhileNote(3600), /^For 1 h · /);
  // Decision shape: 15 s omits the field (compatible); others send it.
  const base = { generation: 'g', zoneRevision: '', capabilities: CAPS, forAWhile: true, remember: false, fields: { ...DEFAULT_REMEMBER }, duration: 0 };
  assert.deepEqual(pd.promptPlan(ev('a'), 'allow', { ...base, forAWhileSeconds: 15 }).decision, { generation: 'g', id: 'a', action: 'allow', scope: 'for-a-while' });
  const hour = pd.promptPlan(ev('a'), 'block', { ...base, forAWhileSeconds: 3600 }).decision;
  assert.deepEqual(hour, { generation: 'g', id: 'a', action: 'block', scope: 'for-a-while', duration_seconds: 3600 });
  assert.deepEqual(validateDecision(hour), hour);
  const initial = lease.defaultForAWhile(undefined, lease.forAWhileDurations(control));
  assert.equal(pd.promptPlan(ev('a'), 'allow', { ...base, forAWhileSeconds: initial }).decision.duration_seconds, 3600, 'first use sends a real one-hour duration rather than the legacy omitted-field default');
  assert.throws(() => validateDecision({ ...hour, duration_seconds: 20 }));
  // Remember stays exclusive with For a while.
  assert.deepEqual(lease.toggleDecisionOption({ forAWhile: true, remember: false }, 'remember', true), { forAWhile: false, remember: true });
  // Backend: sends duration_seconds, countdown from the backend's until.
  const backendUntil = new Date(Date.now() + 3600000).toISOString();
  const { b, world, sent } = await fixture(t, {
    handle: (q, w) => {
      const decided = { ...w.events[0], state: 'blocked', reason: 'for a while', lease: { id: 'L', until: backendUntil, seconds: 3600 } };
      w.events = [decided];
      w.leases = [{ id: 'L', action: 'block', direction: 'outgoing', application: 'k', executable: '/usr/bin/curl', uid: 1000, pid: 4242, start: '9', until: backendUntil, remaining_ms: 3600000, seconds: 3600, event_id: 'a' }];
      return { decision: decided };
    },
  });
  world.events = [ev('a'), ev('b')];
  await b.pollControl();
  assert.deepEqual(b.view().control.forAWhileDurations, DURATIONS);
  const result = await b.decide(hour);
  assert.equal(result.leaseUntil, backendUntil, 'result uses the backend until');
  assert.equal(sent.find((q) => q.operation === 'decide').duration_seconds, 3600);
  await b.pollControl();
  const listed = b.view().control.processLeases[0];
  assert.equal(listed.seconds, 3600);
  const t0 = Date.parse(backendUntil) - 3600000;
  assert.equal(lease.leaseLine(listed, t0 + 1000), 'For a while: Block · process 4242 · Out · 60 min left');
  assert.equal(lease.leaseLine(listed, Date.parse(backendUntil) - 30000), 'For a while: Block · process 4242 · Out · 30 s left');
  // A 1-hour lease keeps the popup card only briefly (15 s), not for the hour.
  assert.ok(lease.leaseHolds({ processLeases: [listed], events: [] }, 'a', t0 + 5000));
  assert.ok(!lease.leaseHolds({ processLeases: [listed], events: [] }, 'a', t0 + 20000));
  // Not offered by the backend: refused locally, nothing sent.
  world.events = [ev('c')];
  await b.pollControl();
  await assert.rejects(b.decide({ generation: 'g', id: 'c', action: 'block', scope: 'for-a-while', duration_seconds: 20 }));
  assert.equal(sent.filter((q) => q.operation === 'decide').length, 1);
});

// ---- minimal DOM for the card ----
class El {
  constructor(tag) {
    Object.assign(this, { tagName: tag.toUpperCase(), children: [], parent: null, text: '', className: '', id: '', dataset: {}, attrs: {}, hidden: false, title: '' });
  }
  set textContent(t) {
    this.children = [];
    this.text = String(t);
  }
  get textContent() {
    return this.text + this.children.map((c) => c.textContent).join('');
  }
  append(...nodes) {
    for (let n of nodes) {
      if (typeof n === 'string') {
        const t = new El('#text');
        t.text = n;
        n = t;
      }
      n.parent = this;
      this.children.push(n);
    }
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
  }
  *walk() {
    yield this;
    for (const c of this.children) yield* c.walk();
  }
}
function card(e, options = {}) {
  global.document = { createElement: (t) => new El(t) };
  global.Option = class extends El {
    constructor(label, value) {
      super('option');
      this.text = label;
      this.value = value;
    }
  };
  global.window = { flowgate: { applicationMetadata: async () => ({}) } };
  const { buildRequestCard } = require('../dist/test/prompt-card.cjs');
  const root = new El('div');
  root.append(...buildRequestCard(e, { name: 'curl', rememberMode: true, forAWhile: true, rememberOptions: [], ...options }));
  const all = [...root.walk()];
  return { root, byId: (id) => all.find((n) => n.id === id) };
}

test('card: duration selector beside the decision controls, hidden until For a while is checked', () => {
  const { byId } = card(ev('a'), { forAWhileDurations: DURATIONS });
  const wrap = byId('forAWhileDurationWrap');
  assert.ok(wrap && wrap.hidden, 'hidden by default (renderer shows it only with For a while)');
  assert.equal(wrap.parent.id, 'decisionOptions', 'grouped with the scope controls');
  assert.deepEqual(byId('forAWhileDuration').children.map((o) => [o.text, o.value]), DURATIONS.map((d) => [lease.durationLabel(d), String(d)]));
  assert.ok(byId('forAWhileExpiry'));
  const options = byId('decisionOptions').children.map(c => c.id || c.children[0]?.id);
  assert.deepEqual(options, ['rememberToggle', 'forAWhileToggle', 'forAWhileDurationWrap']);
  // Old backend (only 15 s): no selector.
  assert.equal(card(ev('a'), { forAWhileDurations: [15] }).byId('forAWhileDuration'), undefined);
  const src = fs.readFileSync(path.join(__dirname, '../src/renderer.ts'), 'utf8');
  assert.match(src, /\$\('forAWhileDurationWrap'\)\.hidden = !promptID && !showLease/);
  assert.match(src, /preferences\(\{ forAWhileSeconds: seconds \}\)/, 'choice persisted in preferences');
  assert.match(src, /scope: 'for-a-while' as const,\s*\/\/[^\n]*\n\s*\.\.\.\(forAWhileSeconds !== 15/, 'card decision carries the selected duration');
});

test('card: one short line when a rule exists for an earlier revision (display only)', () => {
  const plain = card(ev('a'));
  assert.equal(plain.byId('previousRevisionNotice'), undefined);
  const { byId } = card(ev('a', { previous_revision_rules: [{ id: 'user:old', action: 'allow', revision: '1:2:3' }] }));
  // A Details field (Rule section), not a first-view line.
  const notice = byId('previousRevisionNotice');
  assert.ok(notice.text.startsWith('A rule exists for an earlier version of this application (updated executable).'));
  assert.match(notice.text, /user:old \(Allow\) · revision 1:2:3/);
  assert.match(notice.text, /Not applied/);
  assert.ok([...byId('requestMore').walk()].includes(notice));
});


test('snapshot revisions retain full uint64 precision and reject malformed metadata', () => {
  const base = { version: 1, generation: 'g', read_only: false, server_time: new Date().toISOString(), snapshot_at: new Date().toISOString() };
  assert.equal(parseReply({ ...base, snapshot_revision: '18446744073709551615' }).snapshot_revision, '18446744073709551615');
  for (const revision of [0, '0', '01', '-1', '1.5', '18446744073709551616'])
    assert.throws(() => parseReply({ ...base, snapshot_revision: revision }), /snapshot metadata/);
  assert.throws(() => parseReply({ ...base, snapshot_revision: '1', snapshot_at: 'bad' }), /snapshot metadata/);
  assert.equal(parseReply(base).snapshot_revision, undefined, 'legacy server remains supported');
  assert.throws(() => parseReply({ ...base, capabilities: ['request-list-snapshot-v1'] }), /snapshot metadata/);
  const analysis = { ...base, capabilities: ['request-list-snapshot-v1', 'activity-connection-analysis-v1'] };
  assert.equal(parseReply(analysis, 'connection-analyze').snapshot_revision, undefined);
  assert.throws(() => parseReply({ ...analysis, snapshot_revision: '0' }, 'connection-analyze'), /snapshot metadata/);
});

test('snapshot revision fences survive polling after an acknowledgement and reset on generation change', async (t) => {
  const { b, world } = await fixture(t, {
    handle: (q, w) => {
      w.snapshotRevision = '9007199254740993';
      return { decision: { ...w.events[0], state: 'allowed' } };
    },
  });
  world.snapshotRevision = '9007199254740992';
  world.events = [ev('a')];
  await b.pollControl();
  assert.deepEqual(visible(b), ['a']);
  assert.equal((await b.decide({ generation: 'g', id: 'a', action: 'allow', scope: 'once' })).phase, 'acknowledged');
  world.snapshotRevision = '9007199254740992';
  await b.pollControl();
  assert.deepEqual(visible(b), [], 'older revision issued after ack cannot reopen');
  world.snapshotRevision = '9007199254740993';
  await b.pollControl();
  assert.deepEqual(visible(b), [], 'same published revision cannot undo its acknowledgement');
  world.generation = 'new-generation';
  world.snapshotRevision = '1';
  await b.pollControl();
  assert.deepEqual(visible(b), ['a'], 'restarted daemon has its own revision sequence');
});

test('pair outcomes retain transport uncertainty and bind both distinct reply IDs before acknowledging', async (t) => {
  const { pairSubmissionOutcome } = require('../dist/test/permission-results.cjs');
  const outgoing = ev('a1', { state: 'allowed' });
  const incoming = ev('b2', { flow: { ...outgoing.flow, direction: 'incoming' } });
  const pair = { events: [outgoing, { ...incoming, state: 'allowed' }], sentence: 'Accepted both sides' };
  const admission = { action: 'allow', outcome: 'pair', local: '127.0.0.1:8080', remote: '127.0.0.1:50000', sentence: 'Incoming admission' };
  for (const [label, reply, expected, single] of [
    ['explicit refusal', { generation: 'new', error_code: 'generation_conflict', error: 'Backend changed; reload' }, 'error'],
    ['unverifiable generation', { generation: 'new', pair }, 'unknown'],
    ['publication failed after mutation', { pair, error_code: 'snapshot_unavailable', error: 'Operation completed; list publication failed' }, 'unknown'],
    ['contradictory refusal and pair', { generation: 'new', pair, error_code: 'generation_conflict', error: 'Backend changed' }, 'unknown'],
    ['reply lost', 'drop', 'unknown'],
    ['duplicate id', { pair: { ...pair, events: [outgoing, outgoing] } }, 'unknown'],
    ['foreign id', { pair: { ...pair, events: [outgoing, { ...incoming, id: 'c3' }] } }, 'unknown'],
    ['both exact sides', { pair }, 'ok'],
    ['staged admission', { pair: { ...pair, events: [outgoing], incoming_admission: admission } }, 'ok', true],
    ['missing staged incoming admission', { pair: { ...pair, events: [outgoing] } }, 'unknown', true],
  ]) {
    await t.test(label, async (t) => {
      const { b, world, sent } = await fixture(t, { caps: [...CAPS, 'local-pair-v1'], handle: (q) => q.operation === 'decide-pair' ? reply : {} });
      world.events = single ? [{ ...outgoing, state: 'awaiting-decision' }] : [outgoing, incoming];
      await b.pollControl();
      const ids = single ? ['a1'] : ['a1', 'b2'];
      const result = await b.decidePair({ generation: 'g', ids, action: 'allow', scope: 'once' });
      const outcome = pairSubmissionOutcome(result, 'allow');
      assert.equal(outcome.severity, expected);
      if (expected === 'unknown') assert.match(outcome.text, /unknown.*no retry/i);
      if (expected === 'error') assert.match(outcome.text, /Not decided:.*generation_conflict/i);
      const writes = sent.filter((q) => q.operation === 'decide-pair');
      assert.equal(writes.length, 1);
      assert.deepEqual(writes[0].event_ids, ids);
    });
  }
});

const sessionChoice = (action = 'allow', address = 'current', port = 'current') => ({
  generation: 'g', id: '1'.repeat(32), action, session_match: { address, port },
});
function sessionPreview(d) {
  const block = d.action === 'block';
  return {
    token: (block ? 'b' : 'a').repeat(64), expires_at: new Date(Date.now() + 20000).toISOString(), matching: 1,
    permission: {
      id: (block ? 'c' : 'd').repeat(32), event_id: d.id, action: d.action,
      direction: 'outgoing', protocol: 'tcp', application: 'k', application_name: 'Relay',
      executable: '/fixture/relay', revision: 'r', kind: 'native', pid: 4242, start: '9', uid: 1000,
      local_address: '10.1.0.1', remote_address: d.session_match.address === 'any' ? '*' : '10.1.0.2',
      service_port: d.session_match.port === 'any' ? 0 : 443, network_zone: 'internet', network_revision: 'z1',
      interface_index: 2, rule: 'default-ask', lifetime: 'process', description: 'Until this process exits',
    },
  };
}
async function sessionController(t, override) {
  const api = await fixture(t, {
    handle(q, w) {
      const fixtureReply = override?.(q, w);
      if (fixtureReply !== undefined) return fixtureReply;
      const preview = sessionPreview(q);
      if (q.operation === 'process-session-preview') return { process_session_preview: preview };
      const s = preview.permission;
      if (q.operation === 'process-session-confirm') {
        w.sessions = [s];
        w.events = [];
        return { process_session: s, settled: [{ id: q.id, state: s.action === 'allow' ? 'allowed' : 'blocked', rule: 'session:' + s.id }] };
      }
      throw Error('Unexpected request');
    },
  });
  const e = ev(sessionChoice().id, { process_session: 'process' });
  e.flow.network_scope = { state: 'known', zone: 'internet', revision: 'z1' };
  Object.assign(e.attribution.application, { name: 'Relay', executable: '/fixture/relay', kind: 'native' });
  api.world.events = [e];
  api.world.sessions = [];
  await api.b.pollControl();
  return api;
}
test('process confirmation consumes exactly one matching, unexpired action and scope preview', async t => {
  const { b, sent } = await sessionController(t);
  const allow = sessionChoice(), block = sessionChoice('block', 'any', 'current');
  const [a, p] = await Promise.all([b.processSessionPreview(allow), b.processSessionPreview(block)]);
  assert.equal(p.permission.remote_address, '*');
  assert.equal(p.permission.service_port, 443);
  for (const bad of [allow, sessionChoice('block'), sessionChoice('block', 'any', 'any')])
    assert.equal((await b.processSession({ ...bad, preview_token: p.token })).phase, 'rejected');
  const confirmed = { ...block, preview_token: p.token };
  const submission = b.processSession(confirmed);
  assert.equal((await b.processSession(confirmed)).phase, 'rejected');
  const reply = await submission;
  assert.equal(reply.phase, 'acknowledged');
  assert.equal(reply.settled, 1);
  assert.equal((await b.processSession({ ...allow, preview_token: a.token })).phase, 'rejected');
  assert.deepEqual(sent.filter(q => q.operation === 'process-session-confirm'), [
    { version: 1, operation: 'process-session-confirm', ...confirmed },
  ]);
  await until(() => !b.view().control.reconciling);
  assert.equal(b.view().control.processSessions[0].id, p.permission.id);
  assert.equal(visible(b).length, 0);
});
test('session previews expire, are lost on disconnect and cannot move to another process or generation', async t => {
  const { b, world, sent } = await sessionController(t);
  const d = sessionChoice();
  for (const change of [
    () => world.serverTime = () => new Date(Date.now() + 25000).toISOString(),
    () => world.events[0].attribution.owners[0].start_ticks = '10',
    () => world.dropLists = true,
    () => world.generation = 'replacement',
  ]) {
    const p = await b.processSessionPreview(d);
    change();
    await b.pollControl();
    if (world.dropLists) {
      assert.equal(b.view().control.processSessions, undefined);
      world.dropLists = false;
      await b.pollControl();
    }
    assert.equal((await b.processSession({ ...d, preview_token: p.token })).phase, 'rejected');
    world.serverTime = () => new Date().toISOString();
    world.events[0].attribution.owners[0].start_ticks = '9';
    await b.pollControl();
  }
  assert(sent.every(q => q.operation === 'list' || q.operation === 'process-session-preview'));
});
test('a process decision with lost or contradictory acknowledgement remains unknown and does not replay', async t => {
  let response = 'drop';
  const { b, sent } = await sessionController(t, q => q.operation === 'process-session-confirm' ? response : undefined);
  const d = sessionChoice();
  const permission = sessionPreview(d).permission;
  for (response of ['drop', { process_session: permission }, {
    process_session: { ...permission, service_port: 0 },
    settled: [{ id: d.id, state: 'allowed', rule: 'session:' + permission.id }],
  }]) {
    const preview = await b.processSessionPreview(d), choice = { ...d, preview_token: preview.token };
    assert.equal((await b.processSession(choice)).phase, 'unknown');
    await until(() => !b.view().control.reconciling);
    assert.equal((await b.processSession(choice)).phase, 'rejected');
  }
  assert.equal(sent.filter(q => q.operation === 'process-session-confirm').length, 3);
});
test('End now uses the reviewed permission ID and generation, and a delayed list cannot resurrect it', async t => {
  const { b, world, sent, release } = await sessionController(t, (q, w) => {
    if (q.operation === 'process-session-revoke') {
      w.sessions = [];
      return { revoked_session_id: q.id };
    }
  });
  const first = sessionPreview(sessionChoice()).permission;
  world.sessions = [first];
  await b.pollControl();
  const target = { generation: 'g', id: first.id };
  world.sessions = [{ ...first, id: '8'.repeat(32) }];
  await b.pollControl();
  assert.equal((await b.revokeProcessSession(target)).phase, 'rejected');
  const current = { ...target, id: world.sessions[0].id };
  assert.equal((await b.revokeProcessSession({ ...current, generation: 'old' })).phase, 'rejected');
  world.hold = true;
  const stale = b.pollControl();
  await until(() => world.held.length === 1);
  const run = b.revokeProcessSession(current);
  assert.equal((await b.revokeProcessSession(current)).phase, 'rejected');
  assert.equal((await run).phase, 'acknowledged');
  assert.equal(b.view().control.processSessions, undefined);
  release();
  await stale;
  assert.equal(b.view().control.processSessions, undefined);
  await until(() => !b.view().control.reconciling);
  assert.deepEqual(b.view().control.processSessions, []);
  assert.deepEqual(sent.filter(q => q.operation !== 'list'), [{ version: 1, operation: 'process-session-revoke', ...current }]);
});
test('End now never claims a missing or mismatched acknowledgement succeeded', async t => {
  let response;
  const { b, world, sent } = await sessionController(t, () => response);
  const first = sessionPreview(sessionChoice()).permission;
  world.sessions = [first];
  await b.pollControl();
  for (response of ['drop', { revoked_session_id: 'a'.repeat(32) }]) {
    const reply = await b.revokeProcessSession({ id: first.id, generation: 'g' });
    assert.equal(reply.phase, 'unknown');
    await until(() => !b.view().control.reconciling);
  }
  assert.equal(sent.filter(q => q.operation === 'process-session-revoke').length, 2);
});
test('session inventory distinguishes current empty, unavailable and unsupported; cards receive no session list', async t => {
  const { promptState } = require('../dist/test/prompt-state.cjs');
  const { b, world, sent } = await sessionController(t);
  const d = sessionChoice();
  const first = sessionPreview(d).permission;
  assert.deepEqual(b.view().control.processSessions, []);
  world.sessions = [first];
  await b.pollControl();
  const card = promptState(b.view(), d);
  assert.equal(card.control.process_session_capability, 'process-session-v1');
  assert.equal(card.control.events[0].process_session, 'process');
  assert.equal(card.control.processSessions, undefined);
  assert(!JSON.stringify(card).includes(first.id));
  for (const bad of [[first, first], [{ ...first, lifetime: 'application' }], [{ ...first, pid: 0 }],
    [{ ...first, network_zone: 'unknown' }], [{ ...first, kind: 'wine' }], Array(257).fill(first)]) {
    world.sessions = bad;
    await b.pollControl();
    assert.equal(b.view().control.processSessions, undefined);
  }
  world.sessions = [first];
  world.events[0].process_session = 'unsupported';
  world.events[0].process_session_reason = 'No verified process';
  await b.pollControl();
  assert.equal(promptState(b.view(), d).control.events[0].process_session_reason, 'No verified process');
  await assert.rejects(b.processSessionPreview(d), /unavailable/);
  world.sessions = undefined;
  world.events[0].process_session = 'process';
  await b.pollControl();
  assert.equal(b.view().control.process_session_capability, undefined);
  assert.equal(b.view().control.processSessions, undefined);
  await assert.rejects(b.processSessionPreview(d), /unavailable/);
  assert(sent.every(q => q.operation === 'list'));
});
test('session IPC rejects guessed scopes, extra fields, mismatched preview identity, policy and destinations', async t => {
  let replace = {};
  const { b, sent } = await sessionController(t, q => {
    const preview = sessionPreview(q);
    Object.assign(preview.permission, replace);
    return { process_session_preview: preview };
  });
  const d = sessionChoice();
  for (const bad of [{ action: 'permit' }, { session_match: { address: 'any' } }, { scope: 'once' },
    { session_match: { address: 'current', port: 'any', direction: 'both' } }, { preview_token: 'a'.repeat(64) }])
    await assert.rejects(b.processSessionPreview({ ...d, ...bad }), /Invalid/);
  await assert.rejects(b.revokeProcessSession({ ...d }), /Invalid/);
  assert(sent.every(q => q.operation === 'list'));
  for (replace of [{ pid: 4243 }, { uid: 1001 }, { start: '11' }, { application: 'other' },
    { executable: '/fixture/other' }, { revision: 'new' }, { protocol: 'udp' }, { direction: 'incoming' },
    { network_revision: 'other' }, { rule: 'other' }, { local_address: '10.1.0.7' },
    { remote_address: '*' }, { service_port: 0 }, { action: 'block' }])
    await assert.rejects(b.processSessionPreview(d), /changed or expired/);
});
