const test = require('node:test');
const assert = require('node:assert/strict');
const {
  availability,
  defaults,
  display,
  parseTemporaryUDP,
  TemporaryUDPClient,
  TEMPORARY_UDP,
  TEMPORARY_UDP_WAKE,
  TEMPORARY_UDP_AUTO,
  TEMPORARY_UDP_INTERACTIVE,
  previewRemaining,
} = require('../dist/test/temporary-udp.cjs');
const snapshots = require('./fixtures/temporary-udp-v1.json');

test('temporary UDP accepts recorded daemon states without inventing authority', () => {
  for (const [label, raw] of Object.entries(snapshots)) {
    const s = parseTemporaryUDP(raw);
    assert.equal(display(s, 0).decision, 'block', label);
    assert.equal(s.preview_token, undefined);
  }
  assert.equal(defaults.target, 'exact');
  assert.equal(defaults.duration_ms, 120000);
  assert.equal(defaults.autoApprove, false);
  assert.equal(snapshots.read_only.reason, 'forbidden');
  assert.equal(snapshots.inactive.reason, 'protection_inactive');
  assert.equal(snapshots.waiting.review.state, 'waiting');
  assert.equal(snapshots.pending.review.state, 'pending');
  assert.equal(snapshots.preview.permissions.length, 0);
  assert.equal(snapshots.active.permissions.length, 1);
  assert.equal(snapshots.closed.inspection.state, 'declined');
  assert.equal(snapshots.closed.review, undefined);
  assert.equal(snapshots.refused.receipt.code, 'permission_refused');
  for (const name of ['ended', 'expired', 'declined', 'refused'])
    assert.deepEqual(snapshots[name].permissions, []);
  const events = [...snapshots.outcomes.outcomes, ...snapshots.outcomes_next.outcomes];
  for (let i = 1; i < events.length; i++)
    assert.equal(BigInt(events[i].sequence), BigInt(events[i - 1].sequence) + 1n);
  for (const code of [
    'permission_activated',
    'permission_ended',
    'permission_expired',
    'permission_declined',
    'packet_released',
    'socket_verified',
    'delivery_unconfirmed',
  ])
    assert.ok(
      events.some((e) => e.code === code),
      code,
    );
  assert.ok(!events.some((e) => e.code === 'receiver_confirmed'));
});

test('timestamps stay exact and the watch, original, preview and lease have distinct clocks', () => {
  const s = structuredClone(snapshots.preview);
  const now = 2n ** 62n + 1n;
  s.at_ns = String(now);
  s.preview.expires_ns = String(now + 10000000n);
  s.review.end_ns = String(now + 10000000000n);
  s.review.created_ns = String(now - 100000000n);
  s.review.first_cutoff_ns = s.preview.first_cutoff_ns = String(now + 20999999n);
  const ui = display(parseTemporaryUDP(s), 0.1);
  assert.equal(ui.firstMs, 19);
  assert.equal(ui.watchMs, 9999);
  assert.equal(ui.previewMs, 9);
  assert.equal(display(s, 21).original, 'original-window-ended');
  assert.equal(display(s, 3000).refresh, true);
  for (const elapsed of [-1, NaN, Infinity]) assert.equal(display(s, elapsed).refresh, true);
  assert.equal(display(snapshots.retry_only, 0).firstMs, 0);
  assert.equal(display(snapshots.ended, 0).permissions.length, 0);
  const l = display(snapshots.active, 1).permissions[0];
  assert.ok(l.remainingMs > 0 && l.remainingMs < 120000);
  assert.equal(l.epoch, snapshots.active.permissions[0].epoch);
  assert.equal(l.replyMs, undefined);
});

test('a multi-peer aggregate never supplies an exact-destination original deadline', () => {
  const s = structuredClone(snapshots.pending);
  s.review.peers.push('10.77.1.3');
  const ui = display(s, 0);
  assert.equal(ui.firstMs, 0);
  assert.equal(ui.original, 'peer-window-unknown');
  assert.ok(display(s, 0, 'one-port').firstMs > 0);
  s.preview = snapshots.preview.preview;
  assert.throws(() => parseTemporaryUDP(s));
});

test('inconsistent frames, incomplete consent and unsafe numbers fail validation', () => {
  for (const [key, change] of [
    ['active', (s) => (s.permissions[0].epoch = 9223372036854775808)],
    ['active', (s) => (s.permissions[0].end_ns = s.permissions[0].start_ns)],
    ['active', (s) => (s.permissions[0].reply = 'any-recipient')],
    ['active', (s) => (s.permissions[0].peer = '10.1.1.999')],
    ['preview', (s) => (s.preview.requires = ['machine_acknowledged'])],
    ['preview', (s) => (s.preview.scope.machine_wide = false)],
    ['preview', (s) => (s.preview.scope.duration_ms = 900001)],
    ['pending', (s) => (s.review.decision = 'allow')],
    ['pending', (s) => (s.review.review_id = '018')],
    ['pending', (s) => (s.review.first_cutoff_ns = '18446744073709551616')],
    ['pending', (s) => s.review.flow_count++],
    ['pending', (s) => (s.authorized = false)],
    ['idle', (s) => (s.features.default_decision = 'allow')],
    ['idle', (s) => (s.features.targets = ['wildcard'])],
    ['read_only', (s) => (s.inspection = snapshots.closed.inspection)],
    [
      'retry_preview',
      (s) => (s.preview.requires = s.preview.requires.filter((v) => v !== 'future_acknowledged')),
    ],
  ]) {
    const s = structuredClone(snapshots[key]);
    change(s);
    assert.throws(() => parseTemporaryUDP(s), key);
  }
});

test('capability, authorization and reconnect checks precede any socket operation', async () => {
  const control = {
    connected: true,
    generation: 'g1',
    capabilities: [],
    permissions: {
      role: 'administrator',
      can_manage_machine_rules: true,
      can_control_protection: true,
    },
  };
  const backend = { controller: 'no.ipc.permitted', view: () => ({ control }) };
  assert.equal(availability(backend), 'unsupported');
  assert.throws(() => new TemporaryUDPClient(backend), { code: 'unsupported' });
  control.capabilities.push(TEMPORARY_UDP);
  const c = new TemporaryUDPClient(backend);
  await assert.rejects(c.wait('0'), { code: 'unsupported' });
  await assert.rejects(c.autoReview({}), { code: 'unsupported' });
  await assert.rejects(c.stopAutoReview('1'), { code: 'unsupported' });
  await assert.rejects(c.preview({ interactive: true }), { code: 'unsupported' });
  control.capabilities.push(TEMPORARY_UDP_WAKE, TEMPORARY_UDP_AUTO, TEMPORARY_UDP_INTERACTIVE);
  assert.equal(availability(backend), 'query-status');
  assert.throws(() => c.confirm('unsolicited', {}), { code: 'preview_unavailable' });
  control.readOnly = true;
  assert.equal(availability(backend), 'forbidden');
  await assert.rejects(c.autoReview({}), { code: 'forbidden' });
  await assert.rejects(c.stopAutoReview('1'), { code: 'forbidden' });
  await assert.rejects(c.decline('17'), { code: 'forbidden' });
  control.readOnly = false;
  control.generation = 'g2';
  await assert.rejects(c.status(), { code: 'stale_generation' });
  control.connected = false;
  assert.equal(availability(backend), 'disconnected');
});

const desktop = require('./fixtures/temporary-udp-desktop-v1.json');

test('automatic questions on a single Ethernet attachment never preapprove an answer', () => {
  for (const [label, raw] of Object.entries(desktop)) {
    const s = parseTemporaryUDP(raw);
    assert.equal(display(s, 0).decision, 'block', label);
    assert.equal(s.preview_token, undefined);
    if (s.available) assert.equal(s.attachments.length, 1);
  }
  assert.equal(desktop.enabled.review, undefined);
  assert.equal(desktop.enabled.permissions.length, 0);
  assert.equal(desktop.enabled.auto_review.mode, 'retained');
  assert.equal(desktop.pending.review.automatic, true);
  assert.equal(desktop.pending.review.review_id, desktop.notification.notification.review_id);
  assert.equal(desktop.preview.preview.expires_ns, desktop.pending.review.first_cutoff_ns);
  assert.equal(desktop.disabled_active.auto_review, undefined);
  assert.deepEqual(desktop.disabled_active.permissions, desktop.active.permissions);
  assert.equal(desktop.ended.permissions.length, 0);
  assert.equal(desktop.retry_only.review.retained, 0);
  assert.ok(desktop.retry_preview.preview.requires.includes('future_acknowledged'));
  for (const change of [
    (s) => delete s.auto_review,
    (s) => (s.auto_review.auto_id = 1),
    (s) => (s.auto_review.attachment = '99'),
    (s) => (s.auto_review.zone = 'internet'),
    (s) => (s.review.policy = 'positive-clearance'),
    (s) => (s.review.mode = 'retry-only'),
    (s) => (s.review.automatic = 'true'),
  ]) {
    const s = structuredClone(desktop.pending);
    change(s);
    assert.throws(() => parseTemporaryUDP(s));
  }
});

test('interactive confirmation needs recent live state even while the preview is valid', () => {
  const x = { generation: 'g', requestedAt: 0, state: structuredClone(desktop.preview) };
  const y = { generation: 'g', requestedAt: 3170, state: structuredClone(desktop.refreshed) };
  assert.equal(previewRemaining(x, x, 3170), 0);
  const ahead = 2n ** 57n;
  const shifted = (s) => String(BigInt(s) + ahead);
  x.state.at_ns = shifted(x.state.at_ns);
  x.state.preview.expires_ns = shifted(x.state.preview.expires_ns);
  y.state.at_ns = shifted(y.state.at_ns);
  const remaining = BigInt(x.state.preview.expires_ns) - BigInt(y.state.at_ns);
  assert.ok(remaining > 0n && remaining < 2000000000n);
  assert.equal(previewRemaining(x, y, 3170.1), Number(remaining / 1000000n) - 1);
  assert.equal(previewRemaining(x, y, 6170), 0);
  assert.equal(previewRemaining(x, { ...y, generation: 'new' }, 3171), 0);
  for (const key of ['session', 'revision', 'review', 'available']) {
    assert.equal(previewRemaining(x, { ...y, state: { ...y.state, [key]: undefined } }, 3171), 0);
  }
  y.state.at_ns = x.state.preview.expires_ns;
  assert.equal(previewRemaining(x, y, 3170), 0);
});
