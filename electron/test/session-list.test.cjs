const test = require('node:test');
const assert = require('node:assert/strict');
const { processSessionScope, renderSessions } = require('../dist/test/session-list.cjs');

const session = {
  id: 'a'.repeat(32), event_id: 'b'.repeat(32),
  action: 'block', direction: 'outgoing', protocol: 'tcp',
  application: 'wine-fixture', application_name: 'Synthetic.exe', revision: 'r1',
  executable: '/fixture/one/Synthetic.exe', kind: 'wine', prefix: '/fixture/one',
  pid: 704, uid: 1001, start: '20498', local_address: '192.0.2.1',
  remote_address: '198.51.100.27', service_port: 443, network_zone: 'internet',
  network_revision: 'n1', interface_index: 3, rule: 'default-ask', lifetime: 'process',
  description: 'Synthetic session',
};
const snapshot = (changes = {}) => ({
  observation: { connected: true, generation: 'g' },
  control: { connected: true, generation: 'g', readOnly: false, permissions: { can_decide: true },
    process_session_capability: 'process-session-v1', processSessions: [{ ...session }], ...changes },
});
const processRow = {
  kind: 'process', children: [],
  process: { uid: session.uid, pid: session.pid, start_ticks: session.start,
    application: { key: session.application, kind: 'wine', prefix: session.prefix,
      revision: session.revision, executable: session.executable } },
};

class Element {
  constructor(tag = 'div') {
    this.tagName = tag.toUpperCase();
    this.dataset = {};
    this.children = [];
  }
  append(...items) {
    for (const child of items) {
      child.parent = this;
      this.children.push(child);
    }
  }
  get firstElementChild() { return this.children[0]; }
  get firstChild() { return this.children[0]; }
  get isConnected() { return !!this.parent; }
  setAttribute(name, value) { this[name] = value; }
  closest(selector) { return selector === '[hidden]' && this.parent?.hidden ? this.parent : null; }
  remove() {
    this.parent.children = this.parent.children.filter(c => c !== this);
    this.parent = null;
  }
}
const feedback = new Element('span');
global.document = { createElement: tag => new Element(tag), getElementById: () => feedback };
global.window = { flowgate: {} };

test('effective scope distinguishes a remote destination from a local listening port', () => {
  assert.equal(processSessionScope(session), 'Outgoing TCP · Remote 198.51.100.27 · remote port 443');
  assert.equal(processSessionScope({ ...session, direction: 'incoming', protocol: 'udp', remote_address: '*' }),
    'Incoming UDP · Any remote address · local port 443');
  assert.equal(processSessionScope({ ...session, service_port: 0 }),
    'Outgoing TCP · Remote 198.51.100.27 · Any remote port');
});

test('live listing keeps an open disclosure and clears it on removal, authority loss or missing inventory', () => {
  const list = new Element();
  assert(renderSessions(list, snapshot()));
  const details = list.firstChild;
  details.open = true;
  assert.match(details.firstChild.textContent, /Active · Block · Synthetic.exe · Linux PID 704.*Until this process exits/);
  assert.match(details.children[1].children.map(c => c.textContent).join(' '), /Wine prefix .*established connections open/);
  assert(renderSessions(list, snapshot()));
  assert.equal(list.firstChild, details);
  assert.equal(details.open, true);
  assert(renderSessions(list, snapshot({ processSessions: undefined })));
  assert.match(list.firstChild.textContent, /unavailable/);
  for (const changes of [{ processSessions: [] }, { connected: false }, { readOnly: true },
    { process_session_capability: undefined }, { permissions: { can_decide: false } }]) {
    assert(renderSessions(list, snapshot()));
    assert(!renderSessions(list, snapshot(changes)));
    assert.equal(list.children.length, 0);
    assert(list.hidden);
  }
});

test('inspector uses an exact direct process, never a launcher child, sibling prefix or stale selection', () => {
  const list = new Element(), state = snapshot();
  const app = { kind: 'application', children: [processRow] };
  assert(renderSessions(list, state, app));
  assert(renderSessions(list, state, processRow));
  for (const row of [null, { kind: 'application', children: [app] }, { kind: 'launch', children: [processRow] },
    { kind: 'socket', process: processRow.process }]) assert(!renderSessions(list, state, row));
  for (const changes of [{ pid: 705 }, { uid: 0 }, { start: '9999' }, { application: 'another' },
    { revision: 'r2' }, { prefix: '/fixture/two' }, { executable: '/fixture/other.exe' }, { kind: 'native' }]) {
    assert(!renderSessions(list, snapshot({ processSessions: [{ ...session, ...changes }] }), app));
  }
  state.observation.generation = 'older';
  assert(!renderSessions(list, state, app));
  assert(renderSessions(list, state));
});

test('End now binds the listed permission and generation, suppresses stale clicks and waits for reconciliation', async () => {
  const pending = new Element(), inspector = new Element(), calls = [];
  let settle;
  window.flowgate.revokeProcessSession = request => {
    calls.push(request);
    return new Promise(resolve => { settle = resolve; });
  };
  const button = list => {
    list.firstChild.open = true;
    return list.firstChild.children[2];
  };
  renderSessions(pending, snapshot({ generation: 'old' }));
  const obsolete = button(pending);
  const state = snapshot();
  renderSessions(pending, state);
  renderSessions(inspector, state, processRow);
  await obsolete.onclick({ detail: 1 });
  const first = button(pending), second = button(inspector);
  await first.onclick({ detail: 2 });
  assert.equal(calls.length, 0);
  const submit = first.onclick({ detail: 1 });
  await second.onclick({ detail: 0 });
  assert.deepEqual(calls, [{ generation: 'g', id: session.id }]);
  settle({ phase: 'unknown', message: 'Status unconfirmed' });
  await submit;
  assert.equal(feedback.textContent, 'Status unconfirmed');
  renderSessions(inspector, state, processRow);
  assert(second.disabled);
  assert.doesNotMatch(inspector.firstChild.firstChild.textContent, /Active/);
  renderSessions(pending, snapshot());
  assert(!button(pending).disabled);
  assert.equal(calls.length, 1);
});

test('verified Windows lifetime is listed and revoked separately from Linux and broker PIDs', async () => {
  const list = new Element();
  const windows = { ...session, lifetime: 'windows-process',
    wine_execution: { windows_pid: 32, creation_time: '134430171102159220',
      linux_pid: 704, linux_start: '20498', broker_pid: 301 } };
  const frame = snapshot({ processSessions: [], wine_process_session_capability: 'wine-process-session-v1',
    wineProcessSessions: [windows] });
  assert(renderSessions(list, frame));
  const row = list.firstChild;
  assert.match(row.firstChild.textContent, /Windows PID 32 .*Until this process exits/);
  assert.doesNotMatch(row.firstChild.textContent, /301|704/);
  const fields = row.children[1].children.map(c => c.textContent).join(' ');
  assert.match(fields, /Linux PID 704 .*Wine broker Linux PID 301 · transport only/);
  const calls = [];
  window.flowgate.revokeProcessSession = async request => {
    calls.push(request);
    return { phase: 'acknowledged', message: 'Ended' };
  };
  row.open = true;
  await row.children[2].onclick({ detail: 1 });
  assert.deepEqual(calls, [{ generation: 'g', id: windows.id, wine: true }]);
  delete frame.control.wine_process_session_capability;
  assert(!renderSessions(list, frame));
});
