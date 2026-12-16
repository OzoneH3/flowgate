const test = require('node:test');
const assert = require('node:assert/strict');
const { UDPDesk } = require('../dist/test/udp-desk.cjs');
const {
  additionalWarnings,
  packetEffect,
  samePreview,
  timeLabel,
  udpLabel,
} = require('../dist/test/udp-view.cjs');
const {
  TEMPORARY_UDP,
  TEMPORARY_UDP_INTERACTIVE,
  TEMPORARY_UDP_AUTO,
  parseTemporaryUDP,
} = require('../dist/test/temporary-udp.cjs');
const recorded = require('./fixtures/temporary-udp-v1.json');
const token = 'only_the_main_adapter_should_see_this';
function fixture(
  name,
  capabilities = [TEMPORARY_UDP, TEMPORARY_UDP_INTERACTIVE, TEMPORARY_UDP_AUTO],
) {
  const calls = [];
  const data = structuredClone(recorded);
  let live = name;
  const control = {
    connected: true,
    generation: 'gen',
    capabilities,
    permissions: {
      role: 'administrator',
      can_manage_machine_rules: true,
      can_control_protection: true,
    },
  };
  const backend = { controller: '/fixture', view: () => ({ control }) };
  const get = (name, full = false) => {
    const state = structuredClone(data[name]);
    if (full) state.features = data.idle.features;
    return {
      state: parseTemporaryUDP(state),
      requestedAt: performance.now(),
      generation: control.generation,
      replayed: false,
    };
  };
  const handlers = {
    status: () => get(live, true),
    preview: () => ({
      ...get(live === 'retry_only' ? 'retry_preview' : live === 'ended' ? 'advance' : 'preview'),
      previewToken: token,
    }),
    watch: () => get((live = 'waiting')),
    decline: () => get((live = 'declined')),
    confirm: () => get((live = 'active')),
    receipt: () => get('receipt'),
    permissions: () => get('permissions'),
    end: () => get((live = 'ended')),
    outcomes: (cursor) => get(cursor === '0' ? 'outcomes' : 'outcomes_next'),
  };
  const desk = new UDPDesk(
    backend,
    () => {},
    () =>
      new Proxy(
        {},
        {
          get(_, op) {
            return async (...args) => {
              calls.push([op, ...args]);
              return handlers[op](...args);
            };
          },
        },
      ),
  );
  let version = 0;
  async function run(op, args = {}) {
    const result = await desk.run({ version, op, ...args });
    assert.ok(!JSON.stringify(result).includes(token));
    assert.equal(result.frame.state?.preview, undefined);
    version = result.frame.version;
    return result;
  }
  return {
    run,
    data,
    calls,
    handlers,
    desk,
    control,
    get,
    set(name) {
      live = name;
    },
  };
}
const service = {
  link: recorded.pending.review.attachment,
  zone: 'local',
  policy: 'informed',
  port: 37001,
};
const exact = {
  ...service,
  target: 'exact',
  peer: '10.77.1.2',
  duration: 120000,
  review: recorded.pending.review.review_id,
};
const both = { machine_acknowledged: true, hidden_risk_acknowledged: true };

test('administrator gate and old daemon do not expose unsupported actions', async () => {
  for (const reason of ['unsupported', 'forbidden', 'disconnected']) {
    const f = fixture('idle');
    if (reason === 'unsupported') f.control.capabilities = [];
    if (reason === 'forbidden') f.control.readOnly = true;
    if (reason === 'disconnected') f.control.connected = false;
    assert.equal((await f.run('status')).problem, reason);
    assert.equal(f.calls.length, 0);
  }
  const f = fixture('pending', [TEMPORARY_UDP]);
  await f.run('status');
  const view = await f.run('preview', exact);
  assert.ok(view.handle);
  assert.equal(view.frame.auto, false);
  assert.equal(f.calls.at(-1)[1].interactive, undefined);
});
test('stamps come from status, consent is exact and preview handles are single use', async () => {
  const f = fixture('pending');
  await f.run('status');
  let result = await f.run('preview', {
    ...exact,
    socket: 'bad',
    at_ns: '1',
    revision: '1',
    preview_token: 'bad',
    consent: both,
  });
  assert.ok(result.frame.previewMs > 0);
  const handle = result.handle,
    q = f.calls.at(-1)[1];
  assert.equal(q.revision, recorded.pending.revision);
  assert.equal(q.at_ns, recorded.pending.at_ns);
  assert.equal(q.socket, undefined);
  assert.equal(q.interactive, true);
  assert.equal(q.consent, undefined);
  for (const checks of [
    {},
    { ...both, changing_acknowledged: true },
    { ...both, machine_acknowledged: false },
  ]) {
    assert.equal((await f.run('confirm', { handle, checks })).problem, 'acknowledgement_required');
  }
  assert.equal(f.calls.filter(([op]) => op === 'confirm').length, 0);
  result = await f.run('confirm', { handle, checks: both });
  assert.equal(result.receipt.code, 'permission_activated');
  assert.equal(result.frame.state.permissions.length, 1);
  assert.ok((await f.run('confirm', { handle, checks: both })).problem);
  assert.equal(f.calls.filter(([op]) => op === 'confirm').length, 1);
});
test('expired preview keeps unchanged facts, updates require a new confirmation', async () => {
  const f = fixture('retry_only');
  await f.run('status');
  const input = { ...exact, review: f.data.retry_only.review.review_id };
  const v = await f.run('preview', input);
  const checks = { ...both, future_acknowledged: true };
  f.data.retry_only.at_ns = f.data.retry_preview.preview.expires_ns;
  await f.run('status');
  assert.equal((await f.run('confirm', { handle: v.handle, checks })).problem, 'preview_expired');
  f.data.retry_preview.at_ns = f.data.retry_only.at_ns;
  f.data.retry_preview.preview.expires_ns = (
    BigInt(f.data.retry_preview.at_ns) + 30000000000n
  ).toString();
  const next = await f.run('preview', input);
  assert.notEqual(next.handle, v.handle);
  assert.ok(next.frame.previewMs > 28000);
  assert.ok(samePreview(v.preview, next.preview));
  for (const change of [
    { warnings: ['different'] },
    { retained: 2 },
    { original: 'first-window-open' },
    { scope: { ...v.preview.scope, port: 53 } },
  ]) {
    assert.equal(samePreview(v.preview, { ...next.preview, ...change }), false);
  }
  assert.equal(f.calls.filter(([op]) => op === 'confirm').length, 0);
  assert.equal(
    (await f.run('confirm', { handle: v.handle, checks })).problem,
    'preview_unavailable',
  );
  f.handlers.confirm = () => f.get('refused');
  const refusal = await f.run('confirm', { handle: next.handle, checks });
  assert.equal(refusal.receipt.code, 'permission_refused');
  assert.equal(refusal.frame.state.permissions.length, 0);
});
test('receipt-only recovery and no concurrent submissions', async () => {
  const f = fixture('pending');
  await f.run('status');
  const { handle } = await f.run('preview', exact);
  let resolve;
  f.handlers.confirm = async () => {
    await new Promise((r) => (resolve = r));
    throw Error('lost acknowledgement');
  };
  const submit = () => f.run('confirm', { handle, checks: both });
  const first = submit();
  await new Promise((r) => setImmediate(r));
  assert.equal((await submit()).problem, 'busy');
  resolve();
  assert.equal((await first).receipt.code, 'permission_activated');
  assert.deepEqual(
    f.calls.slice(-2).map(([op]) => op),
    ['confirm', 'receipt'],
  );
  assert.equal(f.calls.at(-1)[1], token);
  assert.ok((await submit()).problem);
});
test('independent question, slot epoch, history and automatic-review controls', async () => {
  const f = fixture('idle');
  await f.run('status');
  let result = await f.run('watch', { ...service, mode: 'retained' });
  assert.equal(
    result.frame.state.features.default_duration_ms,
    recorded.idle.features.default_duration_ms,
  );
  assert.equal(result.frame.state.review.decision, 'block');
  assert.equal((await f.run('decline', { id: '8' })).problem, 'review_changed');
  await f.run('decline', { id: result.frame.state.review.review_id });
  f.set('active');
  await f.run('status');
  const p = recorded.active.permissions[0],
    id = p.permission_id;
  assert.equal((await f.run('end', { id, epoch: '1' })).problem, 'permission_changed');
  assert.equal((await f.run('end', { id, epoch: p.epoch })).frame.state.permissions.length, 0);
  assert.deepEqual(f.calls.at(-1), ['end', id, p.epoch]);
  assert.equal((await f.run('outcomes')).more, true);
  await f.run('more');
  assert.deepEqual(f.calls.at(-1), ['outcomes', recorded.outcomes.next]);
  assert.notEqual(recorded.outcomes.next, recorded.outcomes.sequence);
  f.set('idle');
  f.data.idle.actions.push('auto-review');
  f.handlers.autoReview = () => f.get('idle');
  await f.run('status');
  const auto = {
    link: service.link,
    zone: 'local',
    policy: 'positive-clearance',
    mode: 'retry-only',
  };
  assert.ok((await f.run('auto-review', { ...auto, port: 53 })).problem);
  assert.equal((await f.run('auto-review', auto)).problem, undefined);
  assert.equal(f.calls.at(-1)[0], 'autoReview');
  assert.equal(f.calls.at(-1)[1].port, undefined);
});
test('reconnect, changed scope and closed reviews never transfer authority', async () => {
  for (const change of ['generation', 'session', 'closed', 'revision']) {
    const f = fixture('pending');
    await f.run('status');
    for (const mismatch of [
      { review: undefined },
      { link: 'other' },
      { zone: 'internet' },
      { peer: '10.77.1.3' },
      { port: 53 },
      { policy: 'positive-clearance' },
      { duration: 0 },
    ]) {
      assert.ok((await f.run('preview', { ...exact, ...mismatch })).problem);
    }
    const { handle } = await f.run('preview', exact);
    if (change === 'generation') f.control.generation = 'two';
    else if (change === 'closed') f.set('closed');
    else f.data.pending[change] = '23';
    await f.run('status');
    assert.ok((await f.run('confirm', { handle, checks: both })).problem);
    assert.equal(
      f.calls.some(([op]) => op === 'confirm'),
      false,
    );
  }
});
test('one-port advance has no peer, no application decision or implied delivery', async () => {
  const f = fixture('ended');
  await f.run('status');
  const spec = { ...service, target: 'one-port', duration: 1100 };
  assert.ok((await f.run('preview', { ...spec, peer: '10.77.1.2' })).problem);
  const v = await f.run('preview', spec);
  assert.equal(v.preview.scope.target, 'one-port');
  assert.equal(f.calls.at(-1)[1].peer, undefined);
  assert.match(packetEffect(v.preview.original, 0, false), /future sends only/i);
  assert.match(packetEffect('peer-window-unknown', 0, false), /unknown/i);
  assert.match(packetEffect('retry-required', 0, true), /discarded/i);
  assert.match(udpLabel('overlap'), /active permission/);
  assert.equal(timeLabel(90000), '1m 30s');
});

test('revocation overtakes a slow read and never restores the old permission', async () => {
  const f = fixture('active');
  await f.run('status');
  let done;
  f.handlers.status = () =>
    new Promise((resolve) => {
      done = resolve;
    });
  f.desk.nextRead = 0;
  f.desk.sync();
  const old = f.desk.reading;
  const { permission_id: id, epoch } = recorded.active.permissions[0];
  const end = await f.run('end', { id, epoch });
  assert.equal(end.frame.state.permissions.length, 0);
  done(f.get('active'));
  await old;
  assert.equal(f.desk.frame().state.permissions.length, 0);
  assert.equal(f.calls.filter(([op]) => op === 'end').length, 1);
});

test('refused or unconfirmed revocation remains visible', async () => {
  const f = fixture('active');
  await f.run('status');
  f.handlers.end = () => f.get('active');
  const { permission_id: id, epoch } = recorded.active.permissions[0];
  const result = await f.run('end', { id, epoch });
  assert.equal(result.problem, 'end_unconfirmed');
  assert.equal(result.frame.state.permissions.length, 1);
});
test('unknown receipt remains unconfirmed and is never resubmitted', async () => {
  const f = fixture('pending');
  await f.run('status');
  const { handle } = await f.run('preview', exact);
  f.handlers.confirm = f.handlers.receipt = () => {
    throw Error('connection closed');
  };
  const result = await f.run('confirm', { handle, checks: both });
  assert.equal(result.problem, 'unknown_receipt');
  assert.equal(result.frame.state.permissions.length, 0);
  assert.equal((await f.run('confirm', { handle, checks: both })).problem, 'preview_unavailable');
  assert.equal(f.calls.filter(([op]) => op === 'confirm').length, 1);
});

test('preview cards cover v1 warnings and keep additional warnings readable', () => {
  const previews = Object.values(recorded)
    .map((x) => x.preview)
    .filter(Boolean);
  assert.ok(previews.length);
  for (const v of previews) {
    assert.deepEqual(additionalWarnings(v.warnings), []);
    assert.deepEqual(additionalWarnings([...v.warnings, 'new_restriction']), ['new restriction']);
  }
  assert.match(packetEffect('first-window-open', 150, false), /may proceed/);
  assert.match(packetEffect('first-window-open', 0, false), /closed/);
  assert.match(packetEffect('peer-window-unknown', 150, true), /unknown.*may need to retry/);
  assert.doesNotMatch(udpLabel('unsupported'), /still available/);
});
