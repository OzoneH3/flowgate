// Synthetic control replies. The Windows handle holder and the Linux socket
// holder can have different identities even with a single Linux owner.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { parseReply } = require('../dist/test/protocol.cjs');
const { promptState } = require('../dist/test/prompt-state.cjs');
const { agreesWithDecision, rememberOptions } = require('../dist/test/decision-remember.cjs');
const { liveLeaseReason } = require('../dist/test/prompt-decision.cjs');
const { processSessionOffer } = require('../dist/test/process-session.cjs');
const { activityRuntimeFields, identityWarning, linuxHolder, requestProcessLabel,
  socketHolders, windowsName } = require('../dist/test/ownership.cjs');
const { eventLabel } = require('../dist/test/permission-results.cjs');

const now = Date.parse('2026-01-02T03:04:05Z');
const reason = 'Requires one verified process leader and socket, without broker, report or shared ownership';
const owner = (pid, application) => ({
  pid, thread_group_pid: pid, start_ticks: String(pid + 100), uid: 1000, application,
  executable: application.executable,
});
function runtimeEvent(protocol, name, prefix, pid) {
  const application = { key: prefix + '/' + name, revision: 'r1', name, kind: 'wine', prefix,
    executable: prefix + '/drive_c/' + name, runtime: '11.0' };
  const broker = owner(pid, { key: 'broker', revision: 'rb', name: 'Broker',
    kind: 'wine-unresolved', executable: '/fixture/broker' });
  return {
    id: pid.toString(16).padStart(32, '0'), state: 'awaiting-decision', request_group: 'visual',
    deadline: new Date(now + 60000).toISOString(), first_seen: new Date(now).toISOString(),
    flow: { protocol, direction: 'outgoing', local: '192.0.2.1:50000', remote: '198.51.100.1:443' },
    process_session: 'unsupported', process_session_reason: reason,
    scope_previews: { once: 'Once', persistent: 'Application rule' },
    remembered_filter: { application: application.key, revision: 'r1', uid: 1000, direction: 'outgoing',
      protocol, remote_address: '198.51.100.1', remote_port: 443 },
    attribution: {
      status: 'corroborated-runtime-table', reason_code: 'runtime_owner_observed',
      visibility_complete: true, application,
      owners: protocol === 'tcp' ? [broker] : [owner(pid - 2, application), broker],
      runtime_table: {
        runtime: '11.0', prefix, broker_pid: pid, broker_start_ticks: broker.start_ticks,
        socket_cookie: 'cookie-' + pid, uid: 1000, method: 'two matching snapshots',
        windows_handle_holders: [{ pid: 32, creation_time: '133900000000000001', image: application.executable }],
      },
    },
  };
}
function project(events) {
  const reply = parseReply({
    version: 1, generation: 'g', read_only: false, mode: 'host-enforcement', server_time: new Date(now).toISOString(),
    permissions: { role: 'user', can_decide: true, can_manage_rules: true, observation_scope: 'self', policy_scope: 'self' },
    capabilities: ['decision-for-a-while-v1'], process_session_capability: 'process-session-v1',
    process_sessions: [], events,
  }, 'list');
  const control = {
    connected: true, readOnly: reply.read_only, generation: reply.generation, serverNow: now,
    permissions: reply.permissions, capabilities: reply.capabilities,
    process_session_capability: reply.process_session_capability,
    events: reply.events.map(e => ({ ...e, remainingMs: Date.parse(e.deadline) - now })),
  };
  return ref => promptState({ control, observation: {} }, ref).control;
}
function checkProcessChoices(c, enabled) {
  const [e] = c.events;
  assert.equal(processSessionOffer(c, e), enabled);
  assert.equal(liveLeaseReason(e, c.capabilities) === '', enabled);
  assert.equal(rememberOptions(e, 'Application').find(o => o.field === 'process').available, enabled);
}
for (const protocol of ['tcp', 'udp']) {
  test(protocol + ' preserves distinct runtime evidence without granting a process scope to a broker', () => {
    const events = [runtimeEvent(protocol, 'Alpha.exe', '/fixture/one', 4010),
      runtimeEvent(protocol, 'Beta.exe', '/fixture/two', 5020)];
    const card = project(events);
    for (const raw of events) {
      const c = card({ generation: 'g', id: raw.id });
      assert.deepEqual(c.events.map(e => e.id), [raw.id]);
      const [e] = c.events, a = e.attribution;
      assert.equal(a.status, 'corroborated-runtime-table');
      assert.equal(a.reason_code, 'runtime_owner_observed');
      assert.equal(a.application.prefix, raw.attribution.application.prefix);
      assert.equal(e.remembered_filter.application, raw.attribution.application.key);
      assert.deepEqual(a.runtime_table, raw.attribution.runtime_table);
      const identity = o => [o.pid, o.thread_group_pid, o.start_ticks, o.application.key];
      assert.deepEqual(a.owners.map(identity), raw.attribution.owners.map(identity));
      assert.equal(e.process_session, 'unsupported');
      assert.equal(e.process_session_reason, reason);
      assert.equal(windowsName(a), raw.attribution.application.name);
      assert.equal(requestProcessLabel(e), 'Windows PID 32');
      assert.equal(identityWarning(a), 'Windows app corroborated');
      assert.match(socketHolders(a), protocol === 'tcp' ? /Wine broker/ : /Shared/);
      const broker = a.owners.at(-1);
      assert.match(linuxHolder(broker, a.runtime_table), /^Wine broker · Linux PID/);
      assert.doesNotMatch(linuxHolder({ ...broker, start_ticks: '7' }, a.runtime_table), /broker/);
      assert.equal(eventLabel(e).application, a.application.name);
      checkProcessChoices(c, false);
      const other = events.find(x => x !== raw);
      assert(!JSON.stringify(c).includes(other.attribution.application.prefix));
    }
    assert.deepEqual(card({ generation: 'old', id: events[0].id }).events, []);
  });
}
test('a reviewed application rule cannot move to another Windows application or prefix', () => {
  const raw = runtimeEvent('tcp', 'Alpha.exe', '/fixture/one', 4010);
  const [e] = project([raw])({ generation: 'g', id: raw.id }).events;
  const d = { generation: 'g', id: e.id, action: 'allow', scope: 'persistent', network_zone: 'any',
    remember: { protocol: true, process: false, port: true, address: true } };
  const preview = { ...d, event_id: e.id, expires_at: e.deadline, scope_preview: 'Application', summary: 'Save',
    rule: { id: 'rule', version: 1, action: d.action, expires: '0001-01-01T00:00:00Z', filter: e.remembered_filter } };
  assert.equal(agreesWithDecision(preview, d, e, now), preview);
  for (const [name, prefix] of [['Beta.exe', '/fixture/one'], ['Alpha.exe', '/fixture/two']]) {
    const changed = runtimeEvent('tcp', name, prefix, 4010);
    const [replacement] = project([changed])({ generation: 'g', id: e.id }).events;
    assert.throws(() => agreesWithDecision(preview, d, replacement, now), /does not match/);
  }
});

test('a verified native owner can receive process offers while a reported Windows identity cannot', () => {
  const native = runtimeEvent('udp', 'Alpha.exe', '/fixture/one', 4010);
  const application = { key: 'native', revision: 'r1', name: 'Relay', executable: '/fixture/relay', kind: 'native' };
  native.attribution = { application, status: 'directly-associated', visibility_complete: true,
    owners: [owner(4100, application)] };
  native.remembered_filter.application = application.key;
  native.process_session = 'process';
  delete native.process_session_reason;
  native.scope_previews['for-a-while'] = 'This process';
  const reported = runtimeEvent('udp', 'Beta.exe', '/fixture/two', 5020);
  reported.attribution = { status: 'unidentified', visibility_complete: false, owners: [],
    reported_wine: { application: reported.attribution.application, uid: 1000 } };
  reported.scope_previews = { once: 'Once' };
  delete reported.remembered_filter;
  const card = project([reported, native]);
  const direct = card({ generation: 'g', id: native.id });
  checkProcessChoices(direct, true);
  assert.equal(requestProcessLabel(direct.events[0]), 'Linux PID 4100');
  assert.equal(identityWarning(direct.events[0].attribution), '');
  assert.match(socketHolders(direct.events[0].attribution), /One verified Linux holder/);
  const c = card({ generation: 'g', id: reported.id });
  assert.equal(c.events[0].attribution.reported_wine.application.prefix, '/fixture/two');
  assert.equal(c.events[0].attribution.application, undefined);
  assert.equal(windowsName(c.events[0].attribution), undefined);
  assert.equal(socketHolders(c.events[0].attribution), 'Ownership unresolved');
  checkProcessChoices(c, false);
});

test('a broker or ambiguous runtime evidence cannot identify a Windows PID', () => {
  for (const change of [
    a => a.runtime_table.windows_handle_holders.push({ ...a.runtime_table.windows_handle_holders[0], pid: 40 }),
    a => { a.runtime_table.prefix = '/fixture/two'; },
    a => { a.runtime_table.uid++; },
    a => { a.visibility_complete = false; },
    a => { a.owners = []; },
    a => { a.status = 'unidentified'; },
  ]) {
    const raw = runtimeEvent('tcp', 'Alpha.exe', '/fixture/one', 4010);
    change(raw.attribution);
    const c = project([raw])({ generation: 'g', id: raw.id });
    const [e] = c.events;
    assert.equal(windowsName(e.attribution), undefined);
    assert.equal(identityWarning(e.attribution), 'Windows owner unresolved');
    assert.equal(requestProcessLabel(e), 'Windows PID unavailable');
    checkProcessChoices(c, false);
  }
});

test('Activity distinguishes current, historical and aggregate runtime evidence', () => {
  const a = runtimeEvent('udp', 'Beta.exe', '/fixture/two', 4010).attribution;
  const runtime = { application: a.application, evidence: a.runtime_table, uid: 1000 };
  const socket = { runtime_application: runtime, owners: ['direct', 'broker'] };
  const fields = rows => Object.fromEntries(activityRuntimeFields({ runtimeApplication: runtime, rows },
    { direct: a.owners[0], broker: a.owners[1] }));
  const current = fields([socket]);
  assert.equal(current['Identity observation'], 'Windows app corroborated');
  assert.match(current['Windows handle holders'], /Windows PID 32/);
  assert.match(current['Visible Linux holders'], /Wine broker · Linux PID 4010/);
  assert.match(current['Socket ownership'], /Shared/);
  const old = { ...socket, runtime_application: { ...runtime, display_source: 'last-verified-partial-snapshot' } };
  assert.match(fields([old])['Identity observation'], /display only/);
  assert.match(fields([old]).Ownership, /unconfirmed/);
  assert.match(fields([])['Identity observation'], /No current socket evidence/);
  const group = fields([socket, old]);
  assert.match(group['Identity observation'], /1 of 2/);
  assert.doesNotMatch(JSON.stringify(group), /PID/);
});
