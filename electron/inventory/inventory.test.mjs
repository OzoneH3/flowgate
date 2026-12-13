import assert from 'node:assert/strict';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { backgroundReady, bindDesktopAccount, captureOutput, matchesWindow, projectOnRequestClock, readProjectedControls, verifyRequestClock, verifyRequestClockAnchor, watchPermissionResult } from './browser.mjs';
import { identities, recipeNames, startSeed, verifyDecisionSubmission } from './seeds.mjs';

const expected = JSON.parse(await readFile(new URL('./expected.json', import.meta.url), 'utf8'));

test('capture retains both bounded logs, with endpoint discovery confined to loopback stderr', () => {
  const stdout = new PassThrough(), stderr = new PassThrough();
  const output = captureOutput({ stdout, stderr });
  stdout.write('DevTools listening on ws://127.0.0.1:1234/x\n');
  stderr.write('DevTools listening on ws://192.0.2.1:1234/x\nDevTools listen');
  stdout.write('FlowGate: automatic request route KWin\n');
  assert.equal(output.address(), '');
  stderr.write('ing on ws://127.0.0.1:4321/x\n');
  assert.equal(output.address(), '127.0.0.1:4321');
  stderr.write('x'.repeat(65000) + 'gpu error');
  assert.match(output.log(), /automatic request route KWin/);
  assert.match(output.log(), /gpu error$/);
  stdout.write('y'.repeat(65000) + 'placement failed');
  assert.match(output.log(), /^\[stdout\]\ny+placement failed\n\[stderr\]\nx+gpu error$/);
  assert(output.log().length <= 65536 + 32);
  assert.equal(output.address(), '127.0.0.1:4321');
});

test('settings wait for desktop checks while reporting every settled route', () => {
  const ready = (status, help = 'Keep app open') => runInNewContext('(' + backgroundReady + ')()', {
    document: { querySelector: id => ({ textContent: id === '#backgroundStatus' ? status : help }) },
  });
  assert.equal(ready(''), false);
  assert.equal(ready('Tray available. Checking how this desktop presents permission requests.'), false);
  assert.equal(ready('System notifications off', 'Checking desktop tray availability.'), false);
  assert.equal(ready('Tray available. System notifications off; permission requests use the popup and tray.'), true);
  assert.equal(ready('Tray available. Notifications follow desktop delivery and Do Not Disturb settings.'), true);
  assert.equal(ready('Desktop notifications unavailable. Open Pending requests in FlowGate.'), true);
});

test('every source surface has at least one unique expected file', () => {
  const states = expected.journeys.flatMap(j => j.states);
  assert.deepEqual(new Set(states.map(s => s.window)), new Set(Object.keys(expected.windows)));
  assert.equal(new Set(states.map(s => s.window + '/' + s.id)).size, states.length);
  for (const journey of expected.journeys) assert(recipeNames.includes(journey.seed));
});

test('renderer selection requires the exact semantic window and request generation', () => {
  const expected = { document: 'prompt.html', query: { request: 'one', generation: 'a' } };
  const url = 'flowgate://app/prompt.html?request=one&generation=a';
  assert(matchesWindow(url, expected));
  assert(!matchesWindow(url.replace('one', 'two'), expected));
  assert(!matchesWindow(url.replace('generation=a', 'generation=b'), expected));
  assert(!matchesWindow(url.replace('app/', 'other/'), expected));
  assert(!matchesWindow(url.replace('prompt.html', 'index.html'), expected));
});

async function fixture(t, recipe, packageBuild) {
  const dir = await mkdtemp(path.resolve(import.meta.dirname, '../../.workspace/gui-test-'));
  const control = path.join(dir, 'c'), observer = path.join(dir, 'o');
  const seed = await startSeed(recipe, control, observer, packageBuild);
  t.after(async () => { await seed.close(); await rm(dir, { recursive: true, force: true }); });
  function request(fields) {
    return new Promise((resolve, reject) => {
      const c = net.createConnection(control);
      let input = '';
      c.on('connect', () => c.write(JSON.stringify({ version: 1, ...fields }) + '\n'));
      c.on('data', data => { input += data; });
      c.on('error', reject);
      c.on('end', () => {
        try { resolve(JSON.parse(input)); } catch (error) { reject(error); }
      });
    });
  }
  return { request, seed };
}

test('seed preserves the unrelated pending request and linked historical identity', async t => {
  const { request } = await fixture(t, 'requests');
  const before = await request({ operation: 'list' });
  assert.deepEqual(before.events.map(e => e.id), [identities.request, identities.incoming]);
  assert.equal((await request({ operation: 'decide', id: identities.request, scope: 'once', action: 'allow' })).decision.state, 'allowed');
  assert.deepEqual((await request({ operation: 'list' })).events.map(e => e.id), [identities.incoming]);
  const pending = await request({ operation: 'decision-log-get', decision_id: identities.logPending });
  const outcome = await request({ operation: 'decision-log-outcome', decision_id: identities.logPending });
  assert.equal(pending.decision_record.id, identities.logPending);
  assert.equal(outcome.decision_record.id, identities.logFinal);
  assert.equal(pending.decision_record.request_id, outcome.decision_record.request_id);
  assert.equal(pending.decision_record.flow.local, outcome.decision_record.flow.local);
});

test('one-hour Beacon receipt requires the submitted duration and matching acknowledgement', async t => {
  const { decisionSubmission: { result, ...expectedDecision } } =
    expected.journeys.find(journey => journey.id === 'requests').states.find(state => state.id === 'pending-results');
  for (const [name, duration, error] of [
    ['exact hour', 3600],
    ['wrong duration', 60, /duration_seconds: expected 3600, got 60/],
    ['omitted duration', undefined, /duration_seconds: expected 3600, got missing/],
  ]) {
    await t.test(name, async t => {
      const { request, seed } = await fixture(t, 'requests');
      const { decision } = await request({ operation: 'decide', ...expectedDecision,
        duration_seconds: duration });
      assert.equal(decision.id, identities.incoming);
      assert.equal(decision.state, 'allowed');
      const wireEvidence = JSON.parse(JSON.stringify(seed.calls));
      if (error) {
        assert.throws(() => verifyDecisionSubmission(wireEvidence, expectedDecision), error);
        return;
      }
      const receipt = verifyDecisionSubmission(wireEvidence, expectedDecision);
      assert.equal(receipt.decision.duration_seconds, 3600);
      assert.throws(() => verifyDecisionSubmission([...wireEvidence, receipt], expectedDecision), /exactly one/);
      receipt.decisionReply.id = identities.request;
      assert.throws(() => verifyDecisionSubmission(wireEvidence, expectedDecision), /acknowledgement/);
    });
  }
});

test('seed exposes exact build identity, an older page and a separately arriving new record', async t => {
  const build = { source: 'a'.repeat(40), version: '1.2.3' };
  const { request, seed } = await fixture(t, 'logPages', build);
  assert.deepEqual((await request({ operation: 'list' })).build, { ...build, modified: false });
  const page = async query => (await request({ operation: 'decision-log', decision_query: query })).decision_log;
  const first = await page({});
  assert(first.next_before);
  assert(!first.records.some(record => record.id === 'inventory-log-older'));
  assert.deepEqual((await page({ before: first.next_before })).records.map(record => record.id), ['inventory-log-older']);
  assert.notEqual((await page({ limit: 1 })).records[0].id, 'inventory-log-new');
  seed.setStage('log-new');
  assert.equal((await page({ limit: 1 })).records[0].id, 'inventory-log-new');
});

test('binds all seven overview fields to the measured account only', () => {
  const local = 'local@desk.example', guest = 'lab@guest.example';
  const controls = account => [
    {id: 'group', text: 'Prefix ' + account + ' suffix'},
    {id: 'app', text: 'Prefix ' + account + ' suffix'},
    {id: 'rows/tr:overview', accessibleName: 'Collapse ' + [account, account, account].join(' ')},
    {id: 'rows/tr:overview/cell', accessibleName: 'Collapse ' + account + ' ' + account},
    ...['button', 'cell#4', 'group'].map(part => ({
      id: 'rows/tr:overview/' + part, accessibleName: account + ' rule status',
    })),
  ];
  const a = controls(local), b = controls(guest);
  assert.equal(bindDesktopAccount(a, local, true).length, 7);
  assert.equal(bindDesktopAccount(b, guest, true).length, 7);
  assert.deepEqual(a, b);
  for (const wrong of ['other@guest.example', 'lab@other.example']) {
    const original = controls(wrong);
    const before = structuredClone(original);
    assert.throws(() => bindDesktopAccount(original, guest, true), /all seven/);
    assert.deepEqual(original, before);
  }
  const changed = controls(guest);
  changed[0].text += ' changed';
  bindDesktopAccount(changed, guest, true);
  assert.notDeepEqual(a, changed);
  const wrongControl = controls(guest);
  wrongControl[0].id = 'other';
  assert.throws(() => bindDesktopAccount(wrongControl, guest, true), /all seven/);
});

test('a changed DOM order cannot assign another element’s accessible name or role', async () => {
  const calls = [];
  const ref = (name, objectId) => ({ name, value: { objectId } });
  const send = async (method, params) => {
    calls.push(method);
    switch (method) {
      case 'Runtime.evaluate': return { result: { objectId: 'snapshot' } };
      case 'Runtime.getProperties':
        return { result: params.objectId === 'snapshot'
          ? [ref('controls', 'controls'), ref('elements', 'elements')]
          : [ref('1', 'searchNode'), ref('0', 'pendingNode'), ref('2', 'expiredNode')] };
      case 'Runtime.callFunctionOn': return { result: { value: [
        { id: 'requestsTab', role: 'button', text: 'Pending requests 0', enabled: true },
        { id: 'search', role: 'textbox', text: '' },
        { id: 'allow', role: 'button', text: 'Allow always', enabled: false },
      ] } };
      case 'DOM.describeNode': return { node: {
        backendNodeId: { pendingNode: 32, searchNode: 14, expiredNode: 10 }[params.objectId],
      } };
      case 'Accessibility.getFullAXTree': return { nodes: [
        { backendDOMNodeId: 14, role: { value: 'searchbox' }, name: { value: 'Search Activity' } },
        { backendDOMNodeId: 400, role: { value: 'checkbox' }, name: { value: 'Other control' } },
        { backendDOMNodeId: 32, role: { value: 'button' }, name: { value: 'Pending requests 0' } },
      ] };
      case 'Runtime.releaseObjectGroup': return {};
      default: throw Error('Unexpected protocol call ' + method);
    }
  };
  assert.deepEqual(await readProjectedControls({ send }, 'body'), [
    { id: 'requestsTab', role: 'button', text: 'Pending requests 0', enabled: true },
    { id: 'search', role: 'searchbox', text: '', accessibleName: 'Search Activity' },
    { id: 'allow', role: 'button', text: 'Allow always', enabled: false },
  ]);
  assert.equal(calls.at(-1), 'Runtime.releaseObjectGroup');
});

test('both automatically opened permission fixtures trace keyboard focus on Allow once', () => {
  for (const id of ['request-udp', 'request-pair']) {
    const [state] = expected.journeys.find(j => j.id === id).states;
    assert.equal(state.window, 'permission');
    assert.equal(state.setup, undefined);
    assert.equal(state.tooltipAnchor, 'allowForAWhile');
    assert.deepEqual(state.steps.at(-1), { tabTo: '#allowForAWhile' });
  }
});

test('permission result clocks use the first matching publication and the visible row', () => {
  const cases = expected.journeys.flatMap(j => j.states.filter(s => s.resultClock));
  assert.deepEqual(cases.map(s => s.id), ['pending-results', 'uncertain-decision-result']);
  const result = { id: '1', eventId: 'atlas', generation: 'g', at: 3999.875, text: 'Result unknown', severity: 'unknown' };
  const time = { innerText: '12:00:03 AM' }, message = { innerText: result.text };
  const row = { dataset: { resultId: '1', event: 'atlas' },
    querySelector: selector => ({ '.result-time': time, '.result-text': message })[selector] };
  const root = { querySelectorAll: () => [row] };
  let send, removed = 0;
  const window = { flowgate: { subscribe(fn) { send = fn; return () => { removed++; }; } } };
  const begin = () => runInNewContext('(' + watchPermissionResult + ')()', {
    window, Date: { now: () => 4001 }, // fixture receives the request at 4000 ms
  });
  const publish = (record = result, publication = 7) => send({
    publication, control: { generation: 'g', serverNow: 4000.125, permissionResults: record ? [record] : [] },
  });
  const finish = () => window.finishInventoryResult(root, Boolean, String);
  begin();
  publish(null);
  publish();
  publish({ ...result, at: 4200 }, 8);
  assert.deepEqual(JSON.parse(JSON.stringify(finish())), { ...result, publication: 7, serverNow: 4000.125, observedAtMs: 4001,
    row: { id: '1', eventId: 'atlas', time: time.innerText, text: message.innerText } });
  assert.equal(removed, 1);
  assert.equal(window.finishInventoryResult, undefined);
  for (const change of [{ id: '2' }, { eventId: 'other' }, { generation: 'stale' }, { text: 'Allowed' }, { at: NaN }]) {
    begin();
    publish({ ...result, ...change });
    assert.throws(finish, /permission result/i);
  }
  begin();
  assert.throws(finish, /permission result/i);
  for (const rows of [[], [row, row]]) {
    begin();
    publish();
    assert.throws(() => window.finishInventoryResult({ querySelectorAll: () => rows }, Boolean, String),
      /permission result/i);
  }
  begin();
  publish();
  time.innerText = '';
  assert.throws(finish, /permission result/i);
  assert.equal(removed, 10);
});

const requestClock = {
  eventId: 'atlas', generation: 'gen', publication: 7, source: 'clock',
  serverNow: 999.75, remainingMs: 898000.25, deadline: new Date(899000).toISOString(), observedAtMs: 1000,
};

test('the countdown must match the selected request and exact published time across a rollover', () => {
  const states = expected.journeys.flatMap(j => j.states).filter(s => s.requestClock);
  assert.deepEqual(states.map(s => s.id), ['pending-populated', 'pending-selected', 'pending-details-expanded',
    'pending-results', 'temporary-process-leases', 'uncertain-decision-result']);
  const card = { eventId: 'atlas', selectedId: 'atlas', text: '899 s left' };
  const sample = { requestClock, requestTimerAtStart: card, requestTimerAtEnd: card, projectionStartedAtMs: 1001 };
  verifyRequestClock(sample);
  verifyRequestClock({ ...sample, requestClock: { ...requestClock, source: 'state' } });
  for (const change of [{ generation: '' }, { eventId: 'other' }, { publication: 0 }, { observedAtMs: 1002 },
    { source: 'wall' }, { deadline: 'bad' }, { remainingMs: NaN }, { serverNow: 1000 },
    { serverNow: 1000, remainingMs: 898000 }])
    assert.throws(() => verifyRequestClock({ ...sample, requestClock: { ...requestClock, ...change } }), /countdown/);
  for (const key of ['requestTimerAtStart', 'requestTimerAtEnd'])
    for (const change of [{ selectedId: 'other' }, { eventId: 'other' }, { text: '898 s left' }])
      assert.throws(() => verifyRequestClock({ ...sample, [key]: { ...card, ...change } }), /countdown/);
});

test('a countdown identifies its accepted primary list even with a newer reply in flight', async t => {
  const states = expected.journeys.flatMap(j => j.states);
  assert.deepEqual(states.filter(s => s.requestClockAnchor), states.filter(s => s.requestClock));
  const { request, seed } = await fixture(t, 'requests');
  const reply = await request({ operation: 'list' });
  const call = seed.calls.find(c => c.operation === 'list');
  const event = reply.events.find(e => e.id === identities.request);
  const anchor = { serverTime: reply.server_time, snapshotRevision: reply.snapshot_revision };
  const live = { anchor, generation: reply.generation, eventId: event.id, deadline: event.deadline,
    observedAtMs: call.receivedAtMs, serverNow: Date.parse(reply.server_time) };
  verifyRequestClockAnchor(live, seed.calls);

  const first = { ...call, receivedAtMs: 980, serverTime: new Date(980).toISOString(), snapshotRevision: '17' };
  const inflight = { ...first, receivedAtMs: 1000, serverTime: new Date(1000).toISOString(), snapshotRevision: '18' };
  const selected = { ...live, anchor: { serverTime: first.serverTime, snapshotRevision: '17' },
    observedAtMs: 1002, serverNow: 999.5242 };
  verifyRequestClockAnchor(selected, [first, inflight]);
  verifyRequestClockAnchor(selected, [first, { ...inflight, serverTime: first.serverTime }]);
  for (const change of [{ observer: true }, { operation: 'pending-wait' }, { generation: 'other' },
    { serverTime: inflight.serverTime }, { receivedAtMs: 1003 }, { receivedAtMs: 979 },
    { snapshotRevision: '18' }, { events: [] }, { events: [{...event, state: 'expired'}] },
    { events: [{...event, deadline: inflight.serverTime}] }])
    assert.throws(() => verifyRequestClockAnchor(selected, [{ ...first, ...change }, inflight]), /anchor/);
  for (const change of [{ anchor: undefined }, { anchor: { ...selected.anchor, snapshotRevision: 17 } },
    { anchor: { ...selected.anchor, snapshotRevision: '18', serverTime: inflight.serverTime } },
    { serverNow: 979.99 }])
    assert.throws(() => verifyRequestClockAnchor({ ...selected, ...change }, [first, inflight]), /anchor/);
  assert.throws(() => verifyRequestClockAnchor(selected, [first, first]), /anchor/);
});

test('a clock boundary must advance on the same selection within the capture budget', () => {
  const states = expected.journeys.flatMap(j => j.states);
  assert.deepEqual(states.filter(s => s.requestClockBoundary), states.filter(s => s.requestClock));
  const card = { eventId: 'atlas', selectedId: 'atlas', text: '899 s left' };
  const boundary = { eventId: 'atlas', generation: 'gen', deadline: requestClock.deadline,
    publication: 6, observedAtMs: 200, startedAtMs: 250 };
  const sample = { requestClock, requestTimerAtStart: card, requestTimerAtEnd: card,
    requestClockBoundary: boundary, projectionStartedAtMs: 1250 };
  verifyRequestClock(sample, true);
  assert.throws(() => verifyRequestClock({ ...sample, projectionStartedAtMs: 1251 }), /countdown/);
  assert.throws(() => verifyRequestClock({ ...sample, requestClockBoundary: null }, true), /advance/);
  for (const change of [{ eventId: 'other' }, { generation: 'other' }, { deadline: 'other' },
    { publication: 0 }, { publication: 7 }, { publication: 8 }, { publication: 1.5 },
    { observedAtMs: 251 }, { startedAtMs: 1001 }, { startedAtMs: 249 }])
    assert.throws(() => verifyRequestClock({ ...sample, requestClockBoundary: { ...boundary, ...change } }, true), /advance/);
});

test('one projection follows the next real publication, with no replay on a changed or stalled card', async () => {
  for (const mode of ['published', 'timeout', 'different request', 'generation', 'deadline', 'regression']) {
    const line = { dataset: { requestClock: JSON.stringify(requestClock) } };
    const details = { dataset: { eventId: 'atlas' }, querySelector: () => line };
    const row = { dataset: { id: 'atlas' } };
    let notify, timeout, stopped = false, cleared = false, projections = 0;
    const run = runInNewContext('(' + projectOnRequestClock.toString() + ')', {
      Date: { now: () => 1010 },
      document: { querySelector: () => details, querySelectorAll: () => [row] },
      MutationObserver: class {
        constructor(fn) { notify = fn; }
        observe(target) { assert.equal(target, details); }
        disconnect() { stopped = true; }
      },
      setTimeout(fn, ms) { assert.equal(ms, 1000); timeout = fn; return 42; },
      clearTimeout(id) { assert.equal(id, 42); cleared = true; },
    });
    const result = run(() => { projections++; return { observation: {} }; });
    notify(); // Re-rendering the current frame cannot satisfy the wait.
    assert.equal(projections, 0);
    const next = { ...requestClock, publication: 8, observedAtMs: 1100 };
    if (mode === 'different request') row.dataset.id = 'beacon';
    if (mode === 'generation') next.generation = 'other';
    if (mode === 'deadline') next.deadline = 'other';
    if (mode === 'regression') next.publication = 5;
    line.dataset.requestClock = JSON.stringify(next);
    if (mode === 'timeout') timeout();
    else notify();
    if (mode === 'published') {
      assert.equal((await result).observation.requestClockBoundary.publication, 7);
      assert.equal(projections, 1);
    } else {
      await assert.rejects(result, /selected request/i);
      assert.equal(projections, 0);
    }
    assert.ok(stopped && cleared);
  }
});

async function projectTimer(change) {
  let time = 1000;
  const status = { innerText: '898 s left', closest: () => null,
    dataset: { requestClock: JSON.stringify(requestClock) } };
  const details = { dataset: { eventId: 'atlas' }, querySelector: id => id === '#requestStatusLine' ? status : null };
  const row = { dataset: { id: 'atlas' } };
  const root = {
    localName: 'body', childNodes: [], children: [], dataset: {}, closest: () => null,
    contains: e => e === status, matches: () => false, hasAttribute: () => false, getAttribute: () => null,
    querySelectorAll: () => {
      time += 30;
      change(status, row);
      return [];
    },
  };
  const document = {
    querySelector: selector => ({ body: root, '#requestDetails': details })[selector],
    querySelectorAll: selector => selector === '#requestRows tr[aria-selected="true"]' ? [row] : [],
    getElementById: () => null, hasFocus: () => true,
  };
  let observation;
  const { send } = editorCapture();
  await readProjectedControls({ send: async (method, params) => {
    if (method === 'Runtime.evaluate' && !params.returnByValue) {
      ({ observation } = runInNewContext(params.expression, {
        document, window: {}, Date: { now: () => time }, getComputedStyle: () => ({}),
      }));
    }
    return send(method, params);
  } }, 'body');
  return observation;
}

test('one synchronous projection brackets the selected countdown before reading accessibility names', async () => {
  const observation = await projectTimer((_, row) => { row.dataset.id = 'beacon'; });
  assert.equal(observation.projectionStartedAtMs, 1000);
  assert.equal(observation.renderedAtMs, 1030);
  assert.equal(observation.projectionFinishedAtMs, 1030);
  assert.deepEqual({ ...observation.requestTimerAtStart }, { eventId: 'atlas', selectedId: 'atlas', text: '898 s left' });
  assert.deepEqual({ ...observation.requestTimerAtEnd }, { eventId: 'atlas', selectedId: 'beacon', text: '898 s left' });
  assert.deepEqual({ ...observation.requestClock }, requestClock);
  const changed = await projectTimer(line => {
    line.dataset.requestClock = JSON.stringify({ ...requestClock, publication: 8 });
  });
  assert.equal(changed.requestClock, undefined);
  assert.throws(() => verifyRequestClock(changed), /countdown/);
});

function editorCapture({ transitions = 0, mismatch } = {}) {
  let phase = 0;
  let time = 0;
  let projected;
  const snapshot = () => ({ atMs: ++time, state: {
    selected: { id: 'inventory-rule-disabled', version: '2' },
    draft: [['editEnabled', true, false]],
    preview: { scope: ['Preview pending.', 'Reviewed scope'][phase] ?? `Reviewed scope ${phase}`, saveDisabled: !phase },
    disclosure: { text: phase ? 'Verified application' : 'Saved application' },
  } });
  const send = async (method, params) => {
    switch (method) {
      case 'Runtime.evaluate':
        if (params.returnByValue) return { result: { value: snapshot() } };
        projected = snapshot();
        return { result: { objectId: 'projection' } };
      case 'Runtime.getProperties':
        return { result: (params.objectId === 'projection'
          ? ['observation', 'controls', 'elements', 'ruleEditor'] : ['0']).map(name =>
          ({ name, value: { objectId: name } })) };
      case 'Runtime.callFunctionOn':
        return { result: { value: {
          observation: { renderedAtMs: projected.atMs },
          ruleEditor: projected,
          controls: [{ id: 'editorApplication', role: 'disclosure', text: projected.state.disclosure.text }],
        }[params.objectId] } };
      case 'DOM.describeNode':
        return { node: { backendNodeId: 42 } };
      case 'Accessibility.getFullAXTree':
        if (phase < transitions) phase++;
        return { nodes: [{ backendDOMNodeId: 42, role: { value: 'DisclosureTriangle' },
          name: { value: mismatch ?? snapshot().state.disclosure.text } }] };
      case 'Runtime.releaseObjectGroup':
        return {};
      default:
        throw Error('Unexpected protocol call ' + method);
    }
  };
  return { send };
}

test('Rule editor retries a preview transition and retains a stable AX name difference', async () => {
  let evidence;
  const record = value => { evidence = value; };
  const pending = await readProjectedControls(editorCapture(), '#ruleEditor', record);
  assert.equal(evidence.ruleEditorReads.length, 1);
  assert.equal(evidence.ruleEditorReads[0].retryReason, null);
  assert.equal(pending[0].text, 'Saved application');
  assert.equal(Object.hasOwn(pending[0], 'accessibleName'), false);

  const resolved = await readProjectedControls(editorCapture({ transitions: 1, mismatch: 'Incorrect name' }),
    '#ruleEditor', record);
  const [rejected, accepted] = evidence.ruleEditorReads;
  assert.equal(evidence.ruleEditorReads.length, 2);
  assert.equal(rejected.beforeAX.state.preview.scope, 'Preview pending.');
  assert.equal(rejected.afterAX.state.preview.scope, 'Reviewed scope');
  assert(rejected.afterAX.atMs > rejected.beforeAX.atMs);
  assert.match(rejected.retryReason, /preview, disclosure/);
  assert.equal(accepted.retryReason, null);
  assert.equal(resolved[0].text, 'Verified application');
  assert.equal(resolved[0].accessibleName, 'Incorrect name');
});

test('Rule editor reports instability after three changing captures', async () => {
  let evidence;
  await assert.rejects(readProjectedControls(editorCapture({ transitions: 3 }), '#ruleEditor',
    value => { evidence = value; }), { code: 'UNSTABLE_RULE_EDITOR' });
  assert.equal(evidence.unstable, true);
  assert.deepEqual(evidence.ruleEditorReads.map(read => read.attempt), [1, 2, 3]);
  assert(evidence.ruleEditorReads.every(read => read.retryReason));
});
