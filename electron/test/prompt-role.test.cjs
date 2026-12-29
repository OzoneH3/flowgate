const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');
const { transformSync } = require('esbuild');

function exposedPreload(name) {
  let bridge;
  const contextBridge = {
    exposeInMainWorld(key, value) {
      assert.equal(key, 'flowgate');
      bridge = value;
    },
  };
  const require = () => ({ contextBridge, ipcRenderer: {} });
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../dist', name), 'utf8'), { require });
  return bridge;
}

test('permission preload exposes request controls and their supporting reads only', () => {
  const request = exposedPreload('prompt-preload.cjs');
  assert.deepEqual(Object.keys(request).sort(), [
    'accountName',
    'applicationIcons',
    'applicationMetadata',
    'blockGroupOnce',
    'decide',
    'decidePair',
    'decisionPreview',
    'decisionReconcile',
    'dismissPrompt',
    'onClock',
    'openFutureApplicationRule',
    'openTemporaryPermissions',
    'preferences',
    'processSession',
    'processSessionPreview',
    'promptLayout',
    'requestForAWhile',
    'requestRulePreview',
    'requestRuleSave',
    'scopedTemporary',
    'scopedTemporaryPreview',
    'snapshot',
    'subscribe',
  ]);
  assert(Object.isFrozen(request));
  const main = exposedPreload('preload.cjs');
  for (const operation of [
    'ruleSave',
    'ruleDelete',
    'applicationRuleDelete',
    'revokeProcessSession',
    'revokeScopedTemporary',
    'onTemporaryPermissions',
    'evaluation',
    'protection',
    'extended',
    'quit',
  ])
    assert.equal(typeof main[operation], 'function');
});

test('main process rejects non-main management calls prior to dispatch and preserves card duration preferences', async () => {
  // Exercise the real registered handlers with inert services. No daemon is contacted.
  const source = fs.readFileSync(path.join(__dirname, '../src/main.ts'), 'utf8');
  function between(start, end) {
    const a = source.indexOf(start),
      b = source.indexOf(end, a + start.length);
    assert(a >= 0 && b > a, start);
    return source.slice(a, b);
  }
  const ruleStart = source.lastIndexOf(
    '  for (const [channel, handler]',
    source.indexOf("'rule:draft':"),
  );
  const handlers = new Map(),
    writes = [];
  const service = new Proxy({}, { get: (_, op) => () => writes.push(op) });
  function sender(id, document) {
    const mainFrame = { url: 'flowgate://app/' + document };
    return { sender: { id, mainFrame }, senderFrame: mainFrame };
  }
  const main = sender(1, 'index.html'),
    card = sender(2, 'prompt.html?request=selected&generation=one'),
    pane = sender(3, 'pane.html');
  const windows = [main, card, pane].map((e) => ({
    webContents: e.sender,
    isDestroyed: () => false,
  }));
  const saved = { ui: { forAWhileSeconds: 60, keepInTray: true } };
  const prompt = { id: 'selected', generation: 'one' };
  const backendResults = [];
  const compiled = transformSync(
    [
      between('type AuxiliarySender', 'function presentationSender'),
      source.slice(ruleStart, source.indexOf("  ipcMain.handle('evaluation:state'", ruleStart)),
      between("  ipcMain.handle('extended:action'", "  ipcMain.handle('extended:state'"),
      between("  ipcMain.handle('prompt:preferences'", "  ipcMain.handle('preferences'"),
      between('  const requireSessionCard =', "  ipcMain.handle('block-group-once'"),
      between("  ipcMain.handle('block-group-once'", '  // local-pair-v1:'),
      between('function trackResult<T>', '// Closed by FlowGate'),
    ].join('\n'),
    { loader: 'ts' },
  ).code;
  vm.runInNewContext(compiled, {
    URL,
    windows,
    promptDocumentMatches: require('../dist/test/prompt-state.cjs').promptDocumentMatches,
    promptRefs: new Map([[2, prompt]]),
    validateBlockGroupChoice: choice => choice,
    validateScopedTemporaryChoice: choice => choice,
    validateProcessSessionChoice: choice => choice,
    validateProcessSessionRevocation: choice => choice,
    processSessionScope: require('../dist/test/process-session.cjs').processSessionScope,
    promptTransitioning: ref => ref.transitioning,
    requireOpenCard: () => {},
    quitting: true,
    backend: {
      scopedTemporaryPreview: d => writes.push(d),
      scopedTemporary: async d => { writes.push(d); return { phase: 'unknown', message: 'Unknown' }; },
      processSessionPreview: d => writes.push(d),
      processSession: async d => { writes.push(d); return { phase: 'unknown', message: 'Unknown' }; },
      view: () => ({ control: { processSessions: [{
        id: 'selected', event_id: 'source', application_name: 'Viewer', pid: 88,
        direction: 'incoming', protocol: 'udp', remote_address: '192.0.2.7', service_port: 8020,
      }] } }),
      revokeProcessSession: async d => { writes.push(d); return { phase: 'unknown', message: 'Unconfirmed' }; },
      blockGroupOnce: async choice => {
        writes.push(choice);
        return { phase: 'unknown', message: 'Block once outcome unknown' };
      },
      noteResult: (...args) => backendResults.push(args),
    },
    paneRoles: new Map([[3, 'info']]),
    ipcMain: { handle: (name, fn) => handlers.set(name, fn) },
    rules: service,
    evaluation: service,
    extended: service,
    saved,
    validForAWhileSeconds: (n) => [60, 300].includes(n),
    persist: () => writes.push('preference'),
  });
  const channels = [
    'rule:draft',
    'rule:preview',
    'rule:save',
    'rule:reconcile',
    'rule:delete',
    'rule:delete-application',
    'evaluation:action',
    'extended:action',
  ];
  for (const name of channels) {
    assert.throws(() => handlers.get(name)(card, {}), /Unexpected IPC origin/);
    assert.throws(() => handlers.get(name)(pane, {}), /Unexpected IPC origin/);
  }
  assert.equal(writes.length, 0);
  for (const name of channels) handlers.get(name)(main, {});
  assert.equal(writes.length, channels.length);
  const preference = handlers.get('prompt:preferences');
  assert.deepEqual({ ...preference(card) }, { forAWhileSeconds: 60 });
  assert.throws(
    () => preference(card, { forAWhileSeconds: 300, keepInTray: false }),
    /Invalid permission duration/,
  );
  assert.throws(() => preference(card, { forAWhileSeconds: 0 }), /Invalid permission duration/);
  assert.throws(() => preference(main, {}), /Permission window required/);
  assert.throws(() => preference({ ...card, senderFrame: {} }, {}), /Untrusted IPC sender/);
  assert.throws(() => preference(pane, {}), /Unexpected IPC origin/);
  assert.equal(writes.length, channels.length);
  assert.deepEqual({ ...preference(card, { forAWhileSeconds: 300 }) }, { forAWhileSeconds: 300 });
  assert.equal(writes.at(-1), 'preference');
  assert.deepEqual({ ...saved.ui }, { forAWhileSeconds: 300, keepInTray: true });

  const block = handlers.get('block-group-once');
  const choice = { id: 'selected', generation: 'one', ids: ['selected', 'other'] };
  assert.throws(() => block(pane, choice), /Unexpected IPC origin/);
  assert.throws(() => block({ ...card, senderFrame: {} }, choice), /Untrusted IPC sender/);
  assert.throws(() => block(card, { ...choice, id: 'other' }), /different or transitioning/);
  assert.throws(() => block(card, { ...choice, generation: 'new' }), /different or transitioning/);
  prompt.transitioning = true;
  assert.throws(() => block(card, choice), /different or transitioning/);
  assert.equal(writes.at(-1), 'preference');
  prompt.transitioning = false;
  await block(card, choice);
  await block(main, choice);
  assert.deepEqual(writes.slice(-2), [choice, choice]);
  assert.equal(backendResults.length, 2);
  for (const [generation, id, result] of backendResults) {
    assert.equal(generation, choice.generation);
    assert.equal(id, choice.id);
    assert.equal(result.severity, 'unknown', 'retain an unconfirmed outcome even if every request has gone');
  }
  const end = handlers.get('process-session:revoke');
  assert.throws(() => end(card, choice), /Unexpected IPC origin/);
  assert.throws(() => end(pane, choice), /Unexpected IPC origin/);
  await end(main, choice);
  assert.equal(backendResults.at(-1)[1], 'source');
  assert.equal(backendResults.at(-1)[2].application, 'Viewer');
  assert.match(backendResults.at(-1)[2].detail, /Viewer.*88.*Incoming UDP.*192\.0\.2\.7.*local port 8020.*Unconfirmed/);
  assert.equal(writes.at(-1), choice);
  assert.throws(() => handlers.get('scoped-temporary:revoke')(card, choice), /Unexpected IPC origin/);
  assert.throws(() => handlers.get('scoped-temporary:revoke')(pane, choice), /Unexpected IPC origin/);
  assert.throws(() => handlers.get('scoped-temporary:open')(pane, choice.generation), /Unexpected IPC origin/);
  assert.throws(() => handlers.get('scoped-temporary:open')(card, 'old'), /Controller changed/);
  for (const op of ['process-session:preview', 'process-session:confirm',
    'scoped-temporary:preview', 'scoped-temporary:confirm']) {
    const handler = handlers.get(op);
    assert.throws(() => handler(pane, choice), /Unexpected IPC origin/);
    assert.throws(() => handler(card, { ...choice, id: 'other' }), /different or transitioning/);
    assert.throws(() => handler(card, { ...choice, generation: 'old' }), /different or transitioning/);
    prompt.transitioning = true;
    assert.throws(() => handler(card, choice), /different or transitioning/);
    prompt.transitioning = false;
    await handler(card, choice);
  }
  assert.equal(backendResults.at(-1)[2].severity, 'unknown');
});

test('permission frames retain only the selected request, its paired peer and nonidentifying queue totals', () => {
  const {
    promptState,
    promptMetadataKeys,
    promptAccountVisible,
    promptDocumentMatches,
  } = require('../dist/test/prompt-state.cjs');
  const app = (key) => ({ key, revision: 'r', name: key, executable: '/' + key });
  const event = (id, uid, request_group) => ({
    id,
    request_group,
    state: 'awaiting-decision',
    remainingMs: 2000,
    first_seen: '2021-01-01',
    attribution: { application: app(id), owners: [{ pid: 7, start_ticks: '11', uid }] },
  });
  const a = event('A', 1, 'g'),
    peer = event('B', 2, 'h'),
    rival = event('secret', 3, 'g');
  const unrelated = event('other', 4, 'i');
  a.local_peer = { correlated_event_id: 'B' };
  peer.local_peer = { correlated_event_id: 'A' };
  a.ask_rule = { id: 'my-ask' };
  const full = {
    publication: 9,
    observation: { activity: { rows: ['secret inventory row'], processes: {} } },
    control: {
      generation: 'boot',
      connected: true,
      readOnly: false,
      permissions: { can_decide: true },
      events: [rival, a, peer, unrelated],
      policy: { applications: ['secret policy'] },
      networkZones: { revision: 'zone', local_prefixes: ['secret subnet'] },
      rules: [{ id: 'my-ask' }, { id: 'secret rule' }],
      processLeases: [
        { event_id: 'A' },
        { pid: 7, start: '11', uid: 3, application: 'secret lease' },
      ],
      permissionResults: [
        { generation: 'boot', eventId: 'A' },
        { generation: 'old', eventId: 'A', detail: 'secret outcome' },
      ],
    },
  };
  const ref = { generation: 'boot', id: 'A' };
  const selected = promptState(full, ref);
  assert.deepEqual(
    selected.control.events.map((e) => e.id),
    ['A', 'B'],
  );
  assert.deepEqual(selected.prompt, {
    pendingRequests: 4,
    pendingGroups: 3,
    nextGroups: 2,
    similar: 2,
    zoneRevision: 'zone',
    gameApplication: undefined,
  });
  assert.equal(selected.publication, 9);
  assert.deepEqual(selected.control.rules, [{ id: 'my-ask' }]);
  assert.deepEqual(selected.control.permissionResults, [{ generation: 'boot', eventId: 'A' }]);
  assert.doesNotMatch(JSON.stringify(selected), /secret/);
  const ownKey = JSON.stringify(['A', 'r', '/A']),
    alien = JSON.stringify(['secret', 'r', '/secret']);
  assert.deepEqual(promptMetadataKeys(selected, [ownKey]), [ownKey]);
  assert.throws(() => promptMetadataKeys(selected, [ownKey, alien]), /another request/);
  assert.equal(promptAccountVisible(selected, 1), true);
  assert.equal(promptAccountVisible(selected, 3), false);
  assert.deepEqual(
    promptState(full, { ...ref, id: 'secret' }).control.events.map((e) => e.id),
    ['secret'],
  );
  peer.local_peer.correlated_event_id = 'other';
  assert.deepEqual(
    promptState(full, ref).control.events.map((e) => e.id),
    ['A'],
  );
  for (const empty of [
    promptState(full, { ...ref, generation: 'old' }),
    promptState(full, { id: '', generation: '' }),
  ]) {
    assert.equal(empty.control.connected, false);
    assert.deepEqual(empty.control.events, []);
    assert.deepEqual(empty.prompt.pendingGroups, 0);
    assert.throws(() => promptMetadataKeys(empty, [ownKey]), /another request/);
    assert.equal(promptAccountVisible(empty, 1), false);
  }
  assert.equal(
    promptDocumentMatches('flowgate://app/prompt.html?request=A&generation=boot', ref),
    true,
  );
  assert.equal(
    promptDocumentMatches('flowgate://app/prompt.html?request=B&generation=boot', ref),
    false,
  );
  assert.equal(
    promptDocumentMatches('flowgate://app/prompt.html?request=A&generation=old', ref),
    false,
  );
});

test('initial, refreshed, subscribed and retargeted states use the main-process recipient projection', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/main.ts'), 'utf8');
  assert.match(
    source,
    /w\.webContents\.send\('state', senderState\(w\.webContents, backend\.view\(\)\)\)/,
  );
  assert.match(source, /w\.webContents\.send\('state', senderState\(w\.webContents, state\)\)/);
  assert.match(
    source,
    /ipcMain\.handle\('snapshot',[\s\S]{1,130}return senderState\(e\.sender, backend\.view\(\)\)/,
  );
  assert.match(source, /if \(isPrompt\) w\.webContents\.on\('did-finish-load', refresh\)/);
  assert.match(
    source,
    /promptRefs\.set\(w\.webContents\.id, ref\);[\s\S]{1,650}w\.loadURL\(promptURL\(ref/,
  );
});
