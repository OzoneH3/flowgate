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
    'decide',
    'decidePair',
    'decisionPreview',
    'decisionReconcile',
    'dismissPrompt',
    'onClock',
    'openFutureApplicationRule',
    'preferences',
    'promptLayout',
    'requestForAWhile',
    'requestRulePreview',
    'requestRuleSave',
    'snapshot',
    'subscribe',
  ]);
  assert(Object.isFrozen(request));
  const main = exposedPreload('preload.cjs');
  for (const operation of [
    'ruleSave',
    'ruleDelete',
    'evaluation',
    'protection',
    'extended',
    'quit',
  ])
    assert.equal(typeof main[operation], 'function');
});

test('main process rejects non-main management calls prior to dispatch and preserves card duration preferences', () => {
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
    card = sender(2, 'prompt.html'),
    pane = sender(3, 'pane.html');
  const windows = [main, card, pane].map((e) => ({
    webContents: e.sender,
    isDestroyed: () => false,
  }));
  const saved = { ui: { forAWhileSeconds: 60, keepInTray: true } };
  const compiled = transformSync(
    [
      between('type AuxiliarySender', 'function presentationSender'),
      source.slice(ruleStart, source.indexOf("  ipcMain.handle('evaluation:state'", ruleStart)),
      between("  ipcMain.handle('extended:action'", "  ipcMain.handle('extended:state'"),
      between("  ipcMain.handle('prompt:preferences'", "  ipcMain.handle('preferences'"),
    ].join('\n'),
    { loader: 'ts' },
  ).code;
  vm.runInNewContext(compiled, {
    URL,
    windows,
    promptRefs: new Map([[2, {}]]),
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
});
