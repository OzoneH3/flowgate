// Synthetic controller and real Electron transport. No kernel verdicts.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { socketDirectory } = require('./socket-directory.cjs');
const { Backend } = require('../dist/test/backend.cjs');
const { parseReply } = require('../dist/test/protocol.cjs');
const { promptState } = require('../dist/test/prompt-state.cjs');
const {
  scopedTemporaryOffer, validateScopedTemporaryChoice, matchesScopedTemporary, offeredTemporaryChoice,
  parseScopedTemporaryPermission, parseScopedTemporaryPermissions, parseScopedTemporaryEnds,
  parseScopedTemporaryPreview, canRevokeScopedTemporary, scopedTemporaryScope,
} = require('../dist/test/scoped-temporary.cjs');

const id = n => n.toString(16).padStart(32, '0');
const iso = n => new Date(n).toISOString();
const now = Date.parse('2026-01-30T10:00:00Z');
const durations = [15, 30, 60, 300, 600, 1800, 3600];
const request = n => ({
  id: id(n), first_seen: iso(now), deadline: iso(now + 60000), state: 'awaiting-decision',
  scope_previews: { once: 'Once' },
  flow: { direction: 'outgoing', protocol: 'udp', local: '192.0.2.1:' + (4000 + n), remote: '192.0.2.2:443',
    interface_index: 7, network_scope: { state: 'known', zone: 'internet', revision: 'z1' } },
  attribution: {
    application: { key: 'a', name: 'Relay', revision: 'r1', executable: '/fixture/relay', kind: 'native' },
    owners: [{ uid: 1000, pid: 321, start_ticks: '501' }], visibility_complete: true, status: 'directly-associated',
  },
  scoped_temporary: { identities: ['process', 'application'], protocols: ['current', 'udp', 'both'],
    addresses: ['current', 'any'], ports: ['current', 'any'], networks: ['current'] },
});
const choice = () => ({
  generation: 'g', id: id(1), action: 'block', temporaryRevision: 1, duration_seconds: 300,
  temporary_match: { identity: 'process', protocol: 'current', address: 'current', port: 'current', network: 'current' },
});
const world = () => ({
  version: 1, generation: 'g', read_only: false, mode: 'isolated-lab', server_time: iso(now),
  permissions: { role: 'administrator', observation_scope: 'machine', policy_scope: 'machine',
    can_manage_rules: true, can_decide: true },
  events: Array.from({ length: 8 }, (_, i) => request(i + 1)),
  scoped_temporary_capability: 'scoped-temporary-v1', scoped_temporary_durations: durations.slice(),
  scoped_temporary_permissions: [], scoped_temporary_ends: [],
});
const preview = (d = choice()) => ({
  token: 'a'.repeat(64), expires_at: iso(now + 30000), matching: 8, permission: {
    id: id(100), event_id: d.id, action: d.action, direction: 'outgoing',
    protocol: d.temporary_match.protocol === 'current' ? 'udp' : d.temporary_match.protocol,
    application: 'a', application_name: 'Relay', executable: '/fixture/relay', kind: 'native',
    revision: 'r1', pid: 321, start: '501', uid: 1000, local_address: '192.0.2.1',
    remote_address: d.temporary_match.address === 'current' ? '192.0.2.2' : '*',
    service_port: d.temporary_match.port === 'current' ? 443 : 0,
    network_zone: 'internet', network_revision: 'z1', interface_index: 7, rule: 'default-ask',
    lifetime: 'fixed', duration_seconds: d.duration_seconds, identity_scope: d.temporary_match.identity,
    description: 'Matching requests and future attempts under the same policy.',
  },
});
const active = (d = choice()) => ({
  ...preview(d).permission, expires_at: iso(now + d.duration_seconds * 1000), remaining_ms: d.duration_seconds * 1000,
});
const ack = (q, ids = [q.id]) => ({
  scoped_temporary_permission: active(q),
  settled: ids.map(id => ({ id, state: q.action === 'allow' ? 'allowed' : 'blocked', rule: 'session:' + active(q).id })),
});
async function controller(t, respond = () => undefined, configure = () => {}) {
  const dir = socketDirectory(), endpoint = path.join(dir, 'd');
  const w = world(), sent = [];
  configure(w);
  const server = net.createServer(s => s.once('data', data => {
    const q = JSON.parse(data);
    if (q.operation !== 'list') sent.push(q);
    const send = body => s.end(JSON.stringify({ version: 1, generation: w.generation, read_only: false,
      server_time: w.server_time, ...body }) + '\n');
    const custom = respond(q, w, send);
    if (custom === 'hold') return;
    if (custom === 'drop') return s.destroy();
    if (custom) return send(custom);
    if (q.operation === 'list') return send(w);
    if (q.operation === 'scoped-temporary-preview') return send({ scoped_temporary_preview: preview(q) });
    assert.fail('Unexpected operation ' + q.operation);
  }));
  await new Promise(resolve => server.listen(endpoint, resolve));
  const b = new Backend(endpoint, endpoint, () => {});
  b.now = () => Date.parse(w.server_time);
  t.after(() => {
    b.stop();
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  await b.pollControl();
  const control = () => b.view().control;
  assert.equal(control().connected, true, control().message);
  return { b, w, sent, control };
}
test('fixed-duration scope requires the advertised options and exact checked IPC fields', () => {
  const d = choice();
  for (const n of durations) assert.equal(validateScopedTemporaryChoice({ ...d, duration_seconds: n }).duration_seconds, n);
  for (const change of [{ id: 'foreign' }, { duration_seconds: 120 }, { action: 'ask' },
    { temporaryRevision: 0 }, { preview_token: preview().token }, { rule: 'other' },
    ...[{ network: 'any' }, { identity: 'owner' }, { protocol: 'all' }, { local: '*' }, { address: 'all' },
      { port: 'all' }].map(m => ({ temporary_match: { ...d.temporary_match, ...m } }))])
    assert.throws(() => validateScopedTemporaryChoice({ ...d, ...change }));
  const r = world();
  delete r.scoped_temporary_capability;
  assert.equal(parseReply(r).events[0].scoped_temporary, undefined);
  r.scoped_temporary_capability = 'scoped-temporary-v1';
  r.scoped_temporary_durations = [15, 15];
  assert.equal(parseReply(r).scoped_temporary_durations, undefined);
  r.events[0].scoped_temporary.networks.push('any');
  assert.equal(parseReply(r).events[0].scoped_temporary, undefined);
});
test('fixed permission binds both addresses, service direction, interface, policy and process generation', () => {
  const e = request(1), d = choice(), p = preview().permission;
  assert(matchesScopedTemporary(p, d, e));
  for (const change of [{ identity_scope: 'application' }, { direction: 'incoming' }, { protocol: 'both' },
    { remote_address: '*' }, { service_port: 0 }, { network_zone: 'local' }, { network_revision: 'z2' },
    { pid: 322 }, { start: '502' }, { uid: 2000 }, { rule: 'other' }, { duration_seconds: 600 },
    { action: 'allow' }, { application: 'different' }, { executable: '/other' }, { interface_index: 8 }])
    assert(!matchesScopedTemporary({ ...p, ...change }, d, e));
  e.flow.direction = 'incoming';
  const incoming = { ...p, direction: 'incoming', service_port: 4001 };
  assert(matchesScopedTemporary(incoming, d, e));
  assert(!matchesScopedTemporary({ ...incoming, service_port: 443 }, d, e));
  assert.match(scopedTemporaryScope(incoming), /Incoming UDP.*Remote 192\.0\.2\.2.*local port 4001.*Internet/);
});
test('invalid, unbounded and duplicate entries never produce a partial active inventory or review', () => {
  const p = active();
  for (const row of [{ ...p, lifetime: 'process' }, { ...p, remaining_ms: -1 }, { ...p, duration_seconds: 900 },
    { ...p, expires_at: undefined }, { ...p, remaining_ms: undefined }, { ...p, policy_expires_at: iso(now) }])
    assert.equal(parseScopedTemporaryPermissions([row]), undefined);
  for (const rows of [[p, p], [p, {}], Array(257).fill(p), null]) assert.equal(parseScopedTemporaryPermissions(rows), undefined);
  assert.equal(parseScopedTemporaryPermission(p, 'preview'), undefined);
  assert.equal(parseScopedTemporaryPreview({ ...preview(), matching: 0 }), undefined);
  assert.equal(parseScopedTemporaryEnds([{ id: p.id, uid: -1, ended_at: iso(now), reason: 'ended' }]), undefined);
});

test('one five-minute Block uses the reviewed scope, accepts a changed estimate, and settles only acknowledged IDs', async t => {
  const { b, control, w, sent } = await controller(t, (q, w) => {
    if (q.operation !== 'scoped-temporary-confirm') return;
    const ids = w.events.slice(0, 7).map(e => e.id);
    w.events = w.events.slice(7);
    w.scoped_temporary_permissions.push(active(q));
    return { ...ack(q, ids), scoped_temporary_unsettled: [id(8)] };
  });
  const d = choice(), e = control().events[0];
  assert(offeredTemporaryChoice(control(), e, d));
  assert.equal(offeredTemporaryChoice(control(), e, { ...d,
    temporary_match: { ...d.temporary_match, protocol: 'tcp' } }), false);
  const review = await b.scopedTemporaryPreview(d);
  assert.equal(review.matching, 8);
  w.events.push(request(9));
  const other = request(10);
  other.flow.remote = '192.0.2.3:443';
  w.events.push(other);
  await b.pollControl();
  assert.equal(control().events[0].temporaryRevision, d.temporaryRevision);
  const confirmed = { ...d, preview_token: review.token };
  const confirmation = b.scopedTemporary(confirmed);
  assert.equal((await b.scopedTemporary(confirmed)).phase, 'rejected');
  const response = await confirmation;
  assert.equal(response.phase, 'acknowledged');
  assert.equal(response.settled, 7);
  assert.equal(response.unsettled, 1);
  assert.match(response.message, /7 settled, 1 unconfirmed/);
  await b.pollControl();
  assert.deepEqual(control().events.map(e => e.id), [id(8), id(9), id(10)]);
  assert(scopedTemporaryOffer(control(), control().events[2]));
  const { temporaryRevision, ...wire } = d;
  assert.deepEqual(sent, [
    { version: 1, operation: 'scoped-temporary-preview', ...wire },
    { version: 1, operation: 'scoped-temporary-confirm', ...wire, preview_token: review.token },
  ]);
  assert.equal(control().scopedTemporaryPermissions.length, 1);
  const card = promptState(b.view(), { id: id(10), generation: 'g' }).control;
  assert.deepEqual(card.scopedTemporaryDurations, durations);
  assert.equal(card.scopedTemporaryPermissions, undefined);
  assert.equal(card.scopedTemporaryEnds, undefined);
  assert.equal(card.events.length, 1);
  assert(scopedTemporaryOffer(card, card.events[0]));
});
test('application and broad scope must be explicit, reviewed together, and never sent as a legacy lease', async t => {
  const { b, control, sent } = await controller(t, q => q.operation === 'scoped-temporary-confirm' ? ack(q) : undefined,
    w => { w.events[0].scoped_temporary.identities = ['application']; });
  const d = choice();
  assert.deepEqual(scopedTemporaryOffer(control(), control().events[0]).identities, ['application']);
  await assert.rejects(b.scopedTemporaryPreview(d), /unavailable/);
  d.temporary_match = { identity: 'application', protocol: 'both', address: 'any', port: 'any', network: 'current' };
  const review = await b.scopedTemporaryPreview(d);
  assert.match(scopedTemporaryScope(review.permission), /TCP \+ UDP.*Any remote address.*Any remote port/);
  const confirmation = { ...d, preview_token: review.token };
  for (const edit of [{ duration_seconds: 1800 }, { action: 'allow' }, { preview_token: 'b'.repeat(64) },
    { temporary_match: { ...d.temporary_match, port: 'current' } }])
    assert.equal((await b.scopedTemporary({ ...confirmation, ...edit })).phase, 'rejected');
  assert.equal((await b.scopedTemporary(confirmation)).phase, 'acknowledged');
  assert.deepEqual(sent.map(q => q.operation), ['scoped-temporary-preview', 'scoped-temporary-confirm']);
  assert.deepEqual(sent[1].temporary_match, d.temporary_match);
  await b.pollControl();
});
test('policy, application, generation, endpoint, capability, and identity changes retire previews even after a return to the prior list', async t => {
  const { b, w, control, sent } = await controller(t);
  for (const change of [
    w => { w.events[0].attribution.application.key = 'other'; },
    w => { w.events[0].attribution.owners[0].start_ticks = '502'; },
    w => { w.events[0].flow.remote = '192.0.2.222:9090'; },
    w => { w.events[0].flow.network_scope.revision = 'z2'; },
    w => { w.events[0].ask_rule = { id: 'override', version: 2 }; },
    w => { w.scoped_temporary_durations = [15, 60]; },
    w => { w.scoped_temporary_capability = undefined; },
    w => { w.generation = 'next'; },
    w => { w.events.push(request(1)); },
    w => { w.events.length = 0; },
  ]) {
    const d = { ...choice(), temporaryRevision: control().events[0].temporaryRevision };
    const { token } = await b.scopedTemporaryPreview(d);
    change(w);
    await b.pollControl();
    Object.assign(w, world());
    await b.pollControl();
    assert.notEqual(control().events[0].temporaryRevision, d.temporaryRevision);
    assert.equal((await b.scopedTemporary({ ...d, preview_token: token })).phase, 'rejected');
  }
  assert(sent.every(q => q.operation === 'scoped-temporary-preview'));
});
test('a late preview, a policy cap or token expiration cannot authorize a delayed click', async t => {
  let release, resolve;
  const arrived = new Promise(done => { resolve = done; });
  const { b, w, control, sent } = await controller(t, (q, w, send) => {
    if (q.operation === 'scoped-temporary-preview' && !release) {
      release = () => send({ scoped_temporary_preview: preview(q) });
      resolve();
      return 'hold';
    }
    if (q.operation === 'scoped-temporary-preview') {
      const p = preview(q);
      p.permission.policy_expires_at = iso(now + 10000);
      return { scoped_temporary_preview: p };
    }
  });
  const pending = b.scopedTemporaryPreview(choice());
  await arrived;
  w.events[0].scoped_temporary.ports = ['current'];
  await b.pollControl();
  release();
  await assert.rejects(pending, /changed/);
  const d = { ...choice(), temporaryRevision: control().events[0].temporaryRevision };
  const { token } = await b.scopedTemporaryPreview(d);
  w.server_time = iso(now + 10001);
  assert.equal((await b.scopedTemporary({ ...d, preview_token: token })).phase, 'rejected');
  assert(sent.every(q => q.operation === 'scoped-temporary-preview'));
});
test('lost, conflicting or malformed confirmation replies cannot silently create another attempt', async t => {
  let result;
  const { b, control, sent } = await controller(t, q => q.operation === 'scoped-temporary-confirm' ? result : undefined);
  const a = ack(choice());
  const cases = [
    ['unknown', 'drop'],
    ['unknown', { ...a, generation: 'replacement' }],
    ['unknown', { ...a, scoped_temporary_permission: { ...active(), duration_seconds: 600 } }],
    ['unknown', { ...a, scoped_temporary_permission: { ...active(), remaining_ms: undefined } }],
    ['unknown', { ...a, settled: [] }],
    ['unknown', { ...a, scoped_temporary_unsettled: [id(1)] }],
    ['unknown', { ...a, settled: [...a.settled, {}] }],
    ['unknown', { ...a, settled: [...a.settled, ...a.settled] }],
    ['unknown', { ...a, settled: [{ ...a.settled[0], state: 'allowed' }] }],
    ['unknown', { ...a, error: 'snapshot failed' }],
    ['rejected', { error: 'Conflicting temporary permission. End it first.' }],
  ];
  for (const [expected, reply] of cases) {
    result = reply;
    const d = { ...choice(), temporaryRevision: control().events[0].temporaryRevision };
    const { token } = await b.scopedTemporaryPreview(d);
    const r = await b.scopedTemporary({ ...d, preview_token: token });
    assert.equal(r.phase, expected);
    if (expected === 'rejected') assert.match(r.message, /Conflicting/);
    await b.pollControl();
  }
  assert.equal(sent.filter(q => q.operation === 'scoped-temporary-confirm').length, cases.length);
});
test('resume requires a fresh list and retires pre-sleep temporary reviews', async t => {
  const { b, control, sent } = await controller(t);
  const d = choice();
  const { token } = await b.scopedTemporaryPreview(d);
  b.resumePermissions();
  assert.equal(control().scopedTemporaryPermissions, undefined);
  await b.pollControl();
  assert.notEqual(control().events[0].temporaryRevision, d.temporaryRevision);
  assert.equal((await b.scopedTemporary({ ...d, preview_token: token })).phase, 'rejected');
  assert.deepEqual(sent.map(q => q.operation), ['scoped-temporary-preview']);
});
test('End now targets one current ID, preserves uncertainty and drops expired permissions without polling', async t => {
  let mode = 'drop';
  const { b, control, w, sent } = await controller(t, (q, w) => {
    if (q.operation !== 'scoped-temporary-revoke') return;
    w.scoped_temporary_permissions = [];
    w.scoped_temporary_ends.push({ id: q.id, uid: 1000, reason: 'manual revocation', ended_at: w.server_time });
    if (mode === 'drop') return 'drop';
    return { revoked_session_id: q.id };
  }, w => { w.scoped_temporary_permissions = [active()]; });
  const d = { generation: 'g', id: active().id };
  assert(canRevokeScopedTemporary(control(), control().scopedTemporaryPermissions[0]));
  assert.equal((await b.revokeScopedTemporary({ ...d, generation: 'other' })).phase, 'rejected');
  const pending = b.revokeScopedTemporary(d);
  assert.equal((await b.revokeScopedTemporary(d)).phase, 'rejected');
  assert.equal((await pending).phase, 'unknown');
  await b.pollControl();
  assert.deepEqual(control().scopedTemporaryPermissions, []);
  assert.equal(control().scopedTemporaryEnds[0].reason, 'manual revocation');
  mode = 'ack';
  w.scoped_temporary_permissions = [{ ...active(), id: id(101) }];
  await b.pollControl();
  assert.equal((await b.revokeScopedTemporary(d)).phase, 'rejected');
  assert.equal((await b.revokeScopedTemporary({ ...d, id: id(101) })).phase, 'acknowledged');
  await b.pollControl();
  w.scoped_temporary_permissions = [{ ...active(), id: id(102) }];
  await b.pollControl();
  assert.equal(control().scopedTemporaryPermissions.length, 1);
  w.server_time = iso(now + 300000);
  assert.deepEqual(control().scopedTemporaryPermissions, []);
  assert.equal((await b.revokeScopedTemporary({ ...d, id: id(102) })).phase, 'rejected');
  assert.deepEqual(sent.map(q => q.id), [id(100), id(101)]);
});

function windows(protocol, application, prefix) {
  const e = request(1);
  e.flow.protocol = protocol;
  e.scoped_temporary.protocols = ['current', protocol, 'both'];
  const w = e.wine_execution = {
    windows_pid: 32, creation_time: '133900000000000001', linux_pid: 124, linux_start: '401',
    broker_pid: 543, broker_start: '201', runtime: 'proton', version: 'example',
    provider_sha256: 'e'.repeat(64), generation: '1700000000000000001',
  };
  const owners = [{ uid: 1000, pid: w.broker_pid, start_ticks: w.broker_start }];
  if (protocol === 'udp') owners.push({ uid: 1000, pid: w.linux_pid, start_ticks: w.linux_start });
  const app = { key: prefix + '/' + application, name: application, revision: 'r1',
    executable: '/fixture/' + application, kind: 'wine', prefix };
  e.attribution = { visibility_complete: true, status: 'corroborated-runtime-table', application: app, owners,
    runtime_table: { broker_pid: w.broker_pid, broker_start_ticks: w.broker_start, uid: 1000,
      prefix, runtime: w.version, table_generation: w.generation, socket_cookie: 'cookie',
      windows_handle_holders: [{ pid: w.windows_pid, creation_time: w.creation_time, image: app.executable }] } };
  e.process_session = 'unsupported';
  return e;
}
function windowsPermission(e) {
  const a = e.attribution.application, w = e.wine_execution;
  return { ...preview().permission, application: a.key, application_name: a.name, kind: a.kind,
    prefix: a.prefix, executable: a.executable, pid: w.linux_pid, start: w.linux_start,
    protocol: e.flow.protocol, wine_execution: { ...w } };
}
for (const proto of ['tcp', 'udp']) {
  test('fixed ' + proto + ' Windows proof pins provider, creation, prefix and client independent of lifetime eligibility', async t => {
    const source = windows(proto, 'Alpha.exe', '/fixture/one');
    const { control } = await controller(t, undefined, w => { w.events = [source]; });
    const e = control().events[0];
    assert.equal(e.process_session, 'unsupported');
    assert(scopedTemporaryOffer(control(), e));
    const p = parseScopedTemporaryPermission(windowsPermission(e), 'preview');
    assert(matchesScopedTemporary(p, choice(), e));
    for (const other of [windows(proto, 'Beta.exe', '/fixture/two'), windows(proto, 'Alpha.exe', '/fixture/two')])
      assert(!matchesScopedTemporary(p, choice(), other));
    for (const diff of [{ windows_pid: 42 }, { creation_time: '133900000000000002' },
      { broker_start: '202' }, { linux_start: '405' }, { generation: '2' }, { provider_sha256: 'd'.repeat(64) }])
      assert(!matchesScopedTemporary(p, choice(), { ...e, wine_execution: { ...e.wine_execution, ...diff } }));
    assert.equal(scopedTemporaryOffer(control(), { ...e, wine_execution: undefined }), undefined);
    assert.equal(parseScopedTemporaryPermission({ ...p, pid: e.wine_execution.broker_pid }, 'preview'), undefined);
    assert.equal(parseScopedTemporaryPermission({ ...p, wine_execution: undefined }, 'preview'), undefined);
  });
}

test('separately negotiated Windows lifetime routes once, never sends process IDs, and revokes its exact inventory row', async t => {
  const { processSessionOffer, canRevokeProcessSession } = require('../dist/test/process-session.cjs');
  const source = windows('tcp', 'Alpha.exe', '/fixture/one');
  source.wine_process_session = 'process';
  const { duration_seconds, identity_scope, ...permission } = windowsPermission(source);
  permission.lifetime = 'windows-process';
  const d = { generation: 'g', id: source.id, wine: true, session_match: { address: 'current', port: 'current' }, action: 'block' };
  const { b, control, w, sent } = await controller(t, (q, w) => {
    if (q.operation === 'process-session-wine-preview')
      return { process_session_preview: { ...preview(), permission } };
    if (q.operation === 'process-session-wine-confirm') {
      w.events = [];
      w.wine_process_sessions = [permission];
      return { process_session: permission, settled: [{ id: source.id, state: 'blocked', rule: 'session:' + permission.id }] };
    }
    if (q.operation === 'process-session-revoke') {
      w.wine_process_sessions = [];
      delete w.wine_process_session_capability;
      w.wine_process_session_ends = [{ id: permission.id, uid: 1000, reason: 'manual revocation', ended_at: w.server_time }];
      return { revoked_session_id: permission.id };
    }
  }, w => {
    w.events = [source];
    w.process_session_capability = 'process-session-v1';
    w.process_sessions = [];
    w.wine_process_sessions = [];
    delete w.scoped_temporary_capability;
  });
  assert.equal(processSessionOffer(control(), control().events[0]), false);
  await assert.rejects(b.processSessionPreview(d), /unavailable/);
  w.wine_process_session_capability = 'wine-process-session-v1';
  await b.pollControl();
  const c = promptState(b.view(), { id: d.id, generation: 'g' }).control;
  assert.equal(processSessionOffer(c, c.events[0]), true);
  assert.equal(c.wineProcessSessions, undefined);
  const { wine, ...native } = d;
  await assert.rejects(b.processSessionPreview(native), /unavailable/);
  const review = await b.processSessionPreview(d);
  assert.equal(review.permission.wine_execution.windows_pid, 32);
  assert.equal((await b.processSession({ ...native, preview_token: review.token })).phase, 'rejected');
  w.events[0].wine_process_session = 'unsupported';
  w.events[0].wine_process_session_reason = 'Proof expired';
  await b.pollControl();
  assert.equal(control().events[0].wine_process_session_reason, 'Proof expired');
  w.events[0].wine_process_session = 'process';
  await b.pollControl();
  assert.equal((await b.processSession({ ...d, preview_token: review.token })).phase, 'rejected');
  const valid = await b.processSessionPreview(d);
  assert.equal((await b.processSession({ ...d, preview_token: valid.token })).phase, 'acknowledged');
  await b.pollControl();
  assert.equal(control().processSessions.length, 0);
  assert.equal(control().wineProcessSessions.length, 1);
  assert.equal(canRevokeProcessSession(control(), control().wineProcessSessions[0]), true);
  const end = { id: permission.id, generation: 'g' };
  assert.equal((await b.revokeProcessSession(end)).phase, 'rejected');
  assert.equal((await b.revokeScopedTemporary(end)).phase, 'rejected');
  assert.equal((await b.revokeProcessSession({ ...end, wine: true })).phase, 'acknowledged');
  await b.pollControl();
  assert.equal(control().wineProcessSessionEnds[0].reason, 'manual revocation');
  assert.deepEqual(sent, [
    ...Array(2).fill({ version: 1, operation: 'process-session-wine-preview', ...native }),
    { version: 1, operation: 'process-session-wine-confirm', ...native, preview_token: valid.token },
    { version: 1, operation: 'process-session-revoke', ...end },
  ]);
});

test('session inventory changes retire previews even for another app, clock changes alone do not', async t => {
  const { b, w, control } = await controller(t);
  const d = choice();
  const { token } = await b.scopedTemporaryPreview(d);
  w.scoped_temporary_permissions = [{ ...active(), application: 'other', event_id: id(90) }];
  await b.pollControl();
  const revision = control().events[0].temporaryRevision;
  assert.notEqual(revision, d.temporaryRevision);
  assert.equal((await b.scopedTemporary({ ...d, preview_token: token })).phase, 'rejected');
  w.scoped_temporary_permissions[0].remaining_ms -= 1000;
  w.server_time = iso(now + 1000);
  await b.pollControl();
  assert.equal(control().events[0].temporaryRevision, revision);
  w.scoped_temporary_permissions = [];
  await b.pollControl();
  assert.notEqual(control().events[0].temporaryRevision, revision);
});

test('stale permission inventory is labelled only during reconciliation, including a failed refresh', async t => {
  let fail = false;
  const { b, control } = await controller(t, q => fail && q.operation === 'list' ? 'drop' : undefined);
  for (fail of [false, true]) {
    b.invalidateTemporary();
    assert.equal(control().scopedTemporaryRefreshing, true);
    assert.equal(control().scopedTemporaryPermissions, undefined);
    await b.pollControl();
    assert.equal(control().scopedTemporaryRefreshing, undefined);
    assert.equal(control().connected, !fail);
  }
});
