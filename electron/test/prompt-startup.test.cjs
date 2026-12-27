const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');
const { transformSync } = require('esbuild');
const { compactPromptBounds, edgePosition, PROMPT_HEIGHT, PROMPT_MIN_HEIGHT } = require('../dist/test/automatic-prompts.cjs');

test('an early request waits for native startup cleanup without ready-to-show', async () => {
  // Run the actual main-process creation and retarget functions while holding
  // the compositor startup operation open. There is no renderer paint event.
  const source = fs.readFileSync(path.join(__dirname, '../src/main.ts'), 'utf8');
  const functions = [
    source.slice(source.indexOf('function preparedPromptRoute('), source.indexOf('const measuredPrompts')),
    source.slice(source.indexOf('function retarget('), source.indexOf('// Temporary Allow/Block')),
    source.slice(source.indexOf('function windowFor('), source.indexOf('app.whenReady()')),
    source.slice(source.indexOf("ipcMain.handle('prompt:layout'"), source.indexOf("ipcMain.handle('prompt:dismiss'")),
  ].join('\n');
  const { code } = transformSync(functions, { loader: 'ts' });
  const calls = [];
  const ignoreMouse = [];
  const bounds = { x: 535, y: 151, width: 745, height: 590 };
  const ref = { id: 'early', generation: 'session', group: 'g:early' };
  let finishStartup;
  let resizeSucceeds = true;
  const startup = new Promise((resolve) => {
    finishStartup = resolve;
  });
  class Window extends EventEmitter {
    constructor(options) {
      super();
      assert.equal(options.webPreferences.focusOnNavigation, false);
      assert.equal(options.webPreferences.backgroundThrottling, false);
    }
    static fromWebContents(sender) { return context.prompt.webContents === sender && context.prompt; }
    id = 2;
    webContents = Object.assign(new EventEmitter(), {
      id: 7,
      setWindowOpenHandler() {},
      send() {},
    });
    setTitle() {}
    setMenu() {}
    setIgnoreMouseEvents(ignore) { ignoreMouse.push(ignore); }
    setBounds() { calls.push(['electron-set-bounds']); }
    getBounds() {
      return bounds;
    }
    isDestroyed() {
      return false;
    }
    loadURL(url) {
      calls.push(['load', url]);
    }
    minimize() {
      calls.push(['map-minimized']);
    }
    showInactive() {
      calls.push(['show-inactive']);
    }
  }
  const context = vm.createContext({
    BrowserWindow: Window,
    background: undefined,
    ipcMain: { handle: (_name, handler) => { context.layout = handler; } },
    trusted() {},
    URL,
    console,
    path,
    __dirname,
    process: { pid: 42 },
    PROMPT_TITLE: 'Permission',
    APP_ICON: '',
    PROMPT_MIN_HEIGHT,
    PROMPT_SCALES: [75, 85, 100, 115, 125],
    activePromptScale: 100,
    configuredPromptScale: () => 100,
    PROMPT_HEIGHT,
    compactPromptBounds,
    edgePosition,
    nativeWayland: true,
    prompt: undefined,
    promptIdle: true,
    promptKDEReady: false,
    notifyForAutomaticPrompt: false,
    promptDismissed: false,
    promptRemember: false,
    promptPointerDown: false,
    rendererPromptKeys: new Set(),
    transitionUntil: 0,
    TRANSITION_MS: 650,
    profile: 'fixture-profile',
    windows: new Set(),
    promptRefs: new Map(),
    measuredPrompts: new WeakSet(),
    editingPrompts: new WeakSet(),
    promptOutputRefresh: new WeakSet(),
    revealedScale: new WeakMap(),
    promptLayouts: new Map(),
    promptPlacement: new Map(),
    promptTitle: (id) => 'Permission ' + id,
    promptURL: ({ id, generation }) =>
      `flowgate://app/prompt.html?request=${id}&generation=${generation}`,
    screen: {
      getPrimaryDisplay: () => ({ workArea: bounds }),
      getDisplayMatching: () => ({ workArea: { ...bounds, height: 1000 } }),
    },
    backend: {
      view: () => ({
        control: {
          generation: ref.generation,
          events: [{ ...ref, state: 'awaiting-decision', remainingMs: 10000 }],
        },
      }),
    },
    placeKDEPrompt: async (_profile, pid, id, _bounds, live, prepared, reveal) => {
      assert.equal(pid, 42);
      assert.equal(id, 2);
      assert(live());
      assert.equal(reveal, false);
      calls.push(['prepare']);
      prepared(true);
      await startup;
      calls.push(['cleanup']);
    },
    resizeKDEPrompt: async (_profile, pid, id, requested, visible, retainOutput) => {
      assert.equal(visible, true);
      calls.push(['reveal', pid, id, requested.height, retainOutput]);
      return resizeSucceeds;
    },
    ref,
  });
  vm.runInContext(code, context);
  vm.runInContext(
    `
    prompt = windowFor(true, '__idle__', '__idle__');
    promptIdle = false;
    retarget(ref, true);
  `,
    context,
  );
  await new Promise(setImmediate);
  assert.deepEqual(calls, [
    ['load', 'flowgate://app/prompt.html?request=__idle__&generation=__idle__'],
    ['load', 'flowgate://app/prompt.html?request=early&generation=session'],
    ['prepare'],
    ['map-minimized'],
  ]);
  const report = (id, height) => context.layout({
    sender: context.prompt.webContents,
    senderFrame: { url: 'flowgate://app/prompt.html?request=' + id + '&generation=session' },
  }, { height, pointerDown: false, keysDown: [], remember: false });
  const layout = report('early', 730);
  assert.equal(context.measuredPrompts.has(ref), false, 'Native layout is still pending');
  finishStartup();
  assert.equal(await layout, true);
  assert.equal(context.measuredPrompts.has(ref), true, 'Can decide as soon as native layout is acknowledged');
  assert.deepEqual(ignoreMouse, [true, false], 'Ignore pointer input only through the invisible restore');
  assert.deepEqual(calls.slice(-2), [['cleanup'], ['reveal', 42, 2, PROMPT_HEIGHT, false]]);

  const count = calls.length;
  assert.equal(await report('early', 740), true);
  assert.equal(calls.length, count, 'Content changes must not reconfigure a mapped window');
  const next = { ...ref, id: 'next' };
  const oldLayout = report('early', 741);
  context.retarget(next);
  assert.equal(await oldLayout, false, 'An earlier completion cannot acknowledge a replacement card');
  assert.equal(await report('early', 740), false, 'Layout from a superseded renderer is refused');
  assert.equal(context.measuredPrompts.has(next), false);
  assert.equal(await report('next', 740), true);
  assert.equal(context.measuredPrompts.has(next), true);
  assert.deepEqual(calls.slice(count).map(c => c[0]), ['load']);
  assert.deepEqual(ignoreMouse, [true, false]);

  const reopened = { ...ref, id: 'reopened' };
  context.retarget(reopened, true);
  assert.equal(await report('reopened', 740), false, 'A request removed before reveal stays hidden');
  context.backend.view = () => ({ control: { generation: reopened.generation,
    events: [{...reopened, state:'awaiting-decision', remainingMs:10000}] } });
  resizeSucceeds = false;
  assert.equal(await report('reopened', 740), false);
  assert.equal(context.measuredPrompts.has(reopened), false, 'A failed reveal cannot enable hidden actions');
  resizeSucceeds = true;
  assert.equal(await report('reopened', 740), true);
  assert.deepEqual(calls.at(-1), ['reveal', 42, 2, PROMPT_HEIGHT, false]);
  assert.deepEqual(ignoreMouse, [true, false, true, false, true, false]);

  // The next document may load only behind a confirmed hide. Its native
  // reveal and first accepted layout must wait for the remaining guard.
  let finishHide, finishGuard;
  const warm = { ...ref, id: 'warm' };
  context.backend.view = () => ({ control: { generation: warm.generation,
    events: [{...warm, state:'awaiting-decision', remainingMs:10000}] } });
  context.promptLayouts.set(7, new Promise(resolve => { finishHide = resolve; }));
  context.Date = { now: () => 1000 };
  context.setTimeout = (finish, ms) => { assert.equal(ms, 450); finishGuard = finish; };
  const before = calls.length;
  context.retarget(warm, true, undefined, false, 1450);
  await new Promise(setImmediate);
  assert.equal(calls.length, before);
  finishHide();
  await new Promise(setImmediate);
  const firstLayout = report('warm', 340);
  await new Promise(setImmediate);
  assert.deepEqual(calls.slice(before).map(c => c[0]), ['load']);
  assert.equal(context.measuredPrompts.has(warm), false);
  finishGuard();
  assert.equal(await firstLayout, true);
  assert.deepEqual(calls.slice(before).map(c => c[0]), ['load', 'reveal']);
});

test('a control-only update reuses the publication and sends full pane state only to detached panes', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/main.ts'), 'utf8');
  const { code } = transformSync(source.slice(
    source.indexOf('const paneFrame ='), source.indexOf('function paneWindow('),
  ), { loader: 'ts' });
  const calls = [];
  const window = id => ({
    webContents: { id, send: (channel, frame) => {
      if (id === 1) {
        assert(!('state' in frame));
        assert(!('row' in frame.presentation));
        calls.push([id, channel, frame.presentation.revision]);
      } else {
        assert.equal(frame.presentation.row.id, 'overview');
        calls.push([id, channel, frame.state.control.snapshotStarted]);
      }
    } },
    isDestroyed: () => false, isVisible: () => true, isMinimized: () => false,
  });
  const main = window(1);
  const context = vm.createContext({
    main, windows: [main, window(2), window(3)], promptRefs: new Map([[3, {}]]),
    quitting: false, paneModel: { value: { revision: 1, row: {id:'overview'} } },
    firewallPresentation: require('../dist/test/protection-model.cjs').firewallPresentation,
    backend: { view: () => assert.fail('must reuse the same state publication') },
  });
  vm.runInContext(code, context);
  const emit = snapshotStarted => context.publishPanes({control:{snapshotStarted}});
  emit(1);
  emit(2);
  context.paneModel.value.revision++;
  emit(3);
  const control = {
    connected: true, snapshotStarted: 3, serverNow: 2000,
    enforcement: { state: 'active', profile: 'incoming', stops_at: new Date(5000).toISOString() },
  };
  context.publishPanes({control});
  control.serverNow = 4000;
  context.publishPanes({control});
  control.serverNow = 5000;
  context.publishPanes({control});
  assert.deepEqual(calls, [
    [1, 'pane:frame', 1], [2, 'pane:frame', 1], [2, 'pane:frame', 2],
    [1, 'pane:frame', 2], [2, 'pane:frame', 3],
    [2, 'pane:frame', 3], [2, 'pane:frame', 3],
  ]);
});

test('a live permission card keeps receiving state and clock while Electron reports it minimized', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/main.ts'), 'utf8');
  const { code } = transformSync(source.slice(
    source.indexOf('function receivesBackendUpdates('),
    source.indexOf('let backend: Backend;'),
  ), { loader: 'ts' });
  const popup = {
    isDestroyed: () => false,
    webContents: { id: 1 },
    isVisible: () => false,
    isMinimized: () => true,
  };
  const main = { ...popup, webContents: { id: 2 } };
  const context = vm.createContext({ prompt: popup, promptIdle: false, paneRoles: new Map(), main });
  vm.runInContext(code, context);
  assert.equal(vm.runInContext('receivesBackendUpdates(prompt)', context), true);
  assert.equal(vm.runInContext('receivesBackendUpdates(main)', context), false);
  context.promptIdle = true;
  assert.equal(vm.runInContext('receivesBackendUpdates(prompt)', context), false);
  context.promptIdle = false;
  popup.isDestroyed = () => true;
  assert.equal(vm.runInContext('receivesBackendUpdates(prompt)', context), false);
});

test('automatic Wayland presentation waits for a verified passive reveal', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/main.ts'), 'utf8');
  const { code } = transformSync(source.slice(
    source.indexOf('function automaticDecision('), source.indexOf('const windows ='),
  ), { loader: 'ts' });
  const opened = [];
  const ref = { generation: 'g', id: 'target' };
  const ctx = vm.createContext({
    background: { reviewingQuit: false }, quitting: false, main: {}, prompt: undefined, transitionUntil: 0,
    backend: { view: () => ({ control: { events: [ref] } }) },
    automaticPrompts: { next: () => ref }, promptInputSettled: () => true,
    nextRemember: undefined, MIN_PROMPT_TIME_MS: 1000,
    openDecision: selected => opened.push(selected.id),
    nativeWayland: true, promptKDEReady: false,
  });
  vm.runInContext(code, ctx);
  ctx.automaticDecision();
  assert.deepEqual(opened, []);
  ctx.promptKDEReady = true;
  ctx.automaticDecision();
  ctx.promptKDEReady = false;
  ctx.nativeWayland = false;
  ctx.automaticDecision();
  ctx.background.reviewingQuit = true;
  ctx.automaticDecision();
  assert.deepEqual(opened, ['target', 'target']);
});

test('KWin confirmation is the only minimize for a reused permission window', async () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/main.ts'), 'utf8');
  const { code } = transformSync(source.slice(
    source.indexOf('function hidePrompt('), source.indexOf('// Temporary Allow/Block'),
  ), { loader: 'ts' });
  for (const result of ['confirmed', 'failed', 'error', 'superseded', 'non-kde']) {
    const calls = [];
    const w = {
      id: 2, webContents: { id: 8 }, isDestroyed: () => false,
      isMinimized: () => false, getBounds: () => ({}),
      minimize: () => calls.push('second-minimize'),
      destroy: () => calls.push('retire'),
      hide: () => calls.push('hide'),
    };
    const context = vm.createContext({
      prompt: w, promptIdle: true, promptKDEReady: result !== 'non-kde',
      promptAutoClosing: false, promptLayouts: new Map(), promptPlacement: new Map(),
      profile: '', process: {pid: 42}, console: {info() {}},
      resizeKDEPrompt: async (_profile, pid, id, _bounds, visible) => {
        calls.push([pid, id, visible]);
        if (result === 'superseded') context.prompt = {};
        if (result === 'error') throw Error('compositor gone');
        return result === 'confirmed';
      },
    });
    vm.runInContext(code, context);
    context.hidePrompt(w);
    await context.promptLayouts.get(w.webContents.id);
    const retire = result === 'failed' || result === 'error';
    assert.deepEqual(calls, result === 'non-kde' ? ['hide'] :
      retire ? [[42, 2, false], 'retire'] : [[42, 2, false]], result);
    assert.equal(context.promptAutoClosing, retire);
  }
});
