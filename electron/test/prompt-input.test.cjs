const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');
const { transformSync } = require('esbuild');

// Exercise the actual renderer gate and input listeners. No window activation,
// pointer movement or backend tick is needed to retry an unchanged measurement.
function renderer() {
  const source = fs.readFileSync(path.join(__dirname, '../src/renderer.ts'), 'utf8');
  const { code } = transformSync(
    source.slice(source.indexOf('let pointerDown = false;'), source.indexOf("  $('dismiss').onclick")) + '\n}',
    { loader: 'ts' },
  );
  const handlers = {}, reports = [], timers = new Map();
  let frame, updated = 0, live = true;
  const box = { getBoundingClientRect: () => ({ height: 600 }) };
  const ctx = vm.createContext({
    promptID: 'first', promptZoom: 1, state: {}, currentEvent: () => live ? {} : undefined,
    rememberOn: false, popupRuleEdited: false, Element: class {},
    document: { querySelector: () => box, addEventListener: (type, f) => { handlers[type] = f; } },
    $: () => box, getComputedStyle: () => ({ paddingTop: '0', paddingBottom: '0' }),
    requestAnimationFrame: f => { frame = f; return 1; }, cancelAnimationFrame() {},
    setTimeout: (f, ms) => { timers.set(f, ms); return f; }, clearTimeout: f => timers.delete(f),
    updateDecisions: () => updated++,
    window: { addEventListener: (type, f) => { handlers[type] = f; }, flowgate: { promptLayout: report =>
      new Promise((resolve, reject) => reports.push({ report, resolve, reject })) } },
  });
  vm.runInContext(code, ctx);
  return {
    handlers, reports, timers,
    ready: () => vm.runInContext('promptLayoutReady', ctx),
    updates: () => updated,
    placeholder: () => { live = false; },
    measure: () => vm.runInContext('measurePrompt()', ctx),
    frame: () => frame(),
    fire: ms => {
      const match = [...timers].find(([, duration]) => duration === ms);
      assert(match, 'Expected a ' + ms + 'ms timer');
      timers.delete(match[0]);
      match[0]();
    },
  };
}

for (const failure of ['refused', 'rejected', 'no reply']) {
  test('unfocused card retries its first layout with ' + failure + ' and no input', async () => {
    const view = renderer();
    view.measure();
    view.fire(16); // Wayland supplied no animation frames.
    const first = view.reports[0];
    if (failure === 'refused') first.resolve(false);
    if (failure === 'rejected') first.reject(Error('transport'));
    await new Promise(setImmediate);
    view.measure();
    view.frame();
    assert.equal(view.reports.length, 1, 'No duplicate report on a normal refresh');
    assert.equal(view.ready(), false);
    view.fire(failure === 'no reply' ? 1500 : 100);
    view.fire(16);
    const second = view.reports[1];
    assert.deepEqual(second.report, first.report);
    assert.equal(view.ready(), false, 'A timer alone must never unlock decisions');
    second.resolve(true);
    await new Promise(setImmediate);
    first.resolve(false);
    await new Promise(setImmediate);
    assert.equal(view.ready(), true);
    assert.equal(view.updates(), 1);
    assert.equal(view.timers.size, 0);
  });
}

test('placeholder and superseded acknowledgements cannot unlock or keep retrying a card', async () => {
  const view = renderer();
  view.measure();
  view.frame();
  view.placeholder();
  view.measure();
  view.frame();
  assert.equal(view.reports[1].report.height, null);
  view.reports[0].resolve(true);
  view.reports[1].resolve(false);
  await new Promise(setImmediate);
  assert.equal(view.ready(), false);
  assert.equal(view.timers.size, 0);
});

test('focus loss releases held keyboard inputs without cancelling a live pointer press', () => {
  const view = renderer();
  view.handlers.pointerdown({});
  view.handlers.keydown({ key: ' ' });
  view.frame();
  assert.deepEqual([...view.reports.at(-1).report.keysDown], [' ']);
  view.handlers.blur();
  view.frame();
  assert.deepEqual([...view.reports.at(-1).report.keysDown], []);
  assert.equal(view.reports.at(-1).report.pointerDown, true);
  view.handlers.pointerup();
  view.frame();
  assert.equal(view.reports.at(-1).report.pointerDown, false);
  assert.equal(view.ready(), false);
});

test('a press begun before reveal cannot answer on release, the next intentional click can', async () => {
  const view = renderer();
  const stopped = (detail) => {
    let blocked = false;
    view.handlers.click({ detail, preventDefault() {}, stopImmediatePropagation() { blocked = true; } });
    return blocked;
  };
  view.handlers.pointerdown({});
  view.frame();
  assert.equal(view.reports[0].report.pointerDown, true);
  view.reports[0].resolve(true);
  await new Promise(setImmediate);
  view.handlers.pointerup();
  assert(stopped(1));
  assert(!stopped(0), 'Keyboard activation is independent of the previous pointer press');
  view.handlers.pointerdown({});
  view.handlers.pointerup();
  assert(!stopped(1));
  assert(stopped(2), 'Do not forward a double-click into a subsequent card');
});

test('a retained expired card reports the next live group without changing the permission under review', () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/renderer.ts'), 'utf8');
  const body = source.slice(source.indexOf('function setCardText('), source.indexOf('function updateDecisions()'));
  const { code } = transformSync(body + '\nfunction refresh(){ updatePromptNavigation(e); }', { loader: 'ts' });
  const dismiss = { textContent: 'Decide later', dataset: {} };
  const pending = { textContent: '' };
  const state = { prompt: { nextGroups: 0, pendingGroups: 0 } };
  const ctx = vm.createContext({
    promptID: 'expired', e: { id: 'expired' }, state, keepPresentation: true,
    $: id => id === 'dismiss' ? dismiss : pending, awaiting: () => false,
  });
  vm.runInContext(code, ctx);
  ctx.refresh();
  assert.equal(dismiss.textContent, 'Close');
  assert.equal(pending.textContent, 'Pending requests (0)');
  state.prompt = { nextGroups: 2, pendingGroups: 2 };
  ctx.refresh();
  assert.equal(dismiss.dataset.nextRequest, 'true');
  assert.equal(dismiss.textContent, 'Next request');
  assert.equal(pending.textContent, 'Pending requests (2)');
  state.prompt = { nextGroups: 0, pendingGroups: 0 };
  ctx.refresh();
  assert.equal(dismiss.dataset.nextRequest, 'false');
  assert.equal(dismiss.textContent, 'Close');
  assert.equal(ctx.e.id, 'expired');
});

function scripting(reply, now = Date.now, files = []) {
  const source = fs.readFileSync(path.join(__dirname, '../src/kwin.ts'), 'utf8');
  const { code } = transformSync(source, { loader: 'ts', format: 'cjs' });
  const mod = {};
  vm.runInNewContext(code, {
    module: mod, performance: { now },
    require(name) {
      if (name === 'node:fs/promises') return { writeFile: async (_file, source) => files.push(source) };
      if (name === 'node:child_process') return { execFile(cmd, [service, ...args], options, callback) {
        assert.equal(cmd, 'qdbus6');
        assert.equal(service, 'org.kde.KWin');
        Promise.resolve().then(() => reply(args, options.timeout)).then(out => callback(null, out ?? ''), callback);
      } };
      return require(name);
    },
  });
  return mod.exports;
}

test('KWin reused D-Bus IDs are skipped and cleanup touches only owned registration names', async () => {
  const invoked = [], unloaded = [], files = [];
  let id = 2;
  const ctx = scripting(([path, method, arg], timeout) => {
    assert.equal(timeout, 1500);
    if (method.endsWith('Introspect')) return '<node><node name="Script0"/><node name="Script2"/></node>';
    if (method.endsWith('loadDeclarativeScript')) return String(id++);
    if (method.endsWith('unloadScript')) { unloaded.push(arg); return 'true'; }
    assert.equal(method, 'org.kde.kwin.Script.run');
    invoked.push(path);
  }, Date.now, files);
  const name = await ctx.runKWinScript('test.qml', 'own', key => 'signal ' + key);
  assert.equal(name, 'own-1');
  assert.deepEqual(invoked, ['/Scripting/Script3']);
  assert.deepEqual(files, ['signal own', 'signal own-1']);
  assert.deepEqual(unloaded, ['own']);
  await ctx.unloadKWinScript(name);
  assert.deepEqual(unloaded, ['own', 'own-1']);
});

test('cold prompt shares one deadline even across a KWin ID collision', async () => {
  let time = 0, id = 1;
  const calls = [];
  const ctx = scripting(([, method], timeout) => {
    calls.push(timeout);
    time += calls.length === 1 ? 1800 : 100;
    if (method.endsWith('Introspect')) return '<node name="Script1"/>';
    if (method.endsWith('loadDeclarativeScript')) return String(id++);
  }, () => time);
  assert.equal(await ctx.runKWinScript('test.qml', 'own', name => name, () => true), 'own-1');
  assert.deepEqual(calls, [4500, 2700, 2600, 2500, 2400, 1500]);
});

test('KWin timeout reports the operation and its remaining budget without the script arguments', async () => {
  const error = Object.assign(Error('command failed'), { killed: true, signal: 'SIGTERM', code: null });
  const ctx = scripting(() => { throw error; });
  await assert.rejects(ctx.kwin(['/Scripting', 'loadScript', 'sensitive'], 826),
    { message: 'KWin loadScript timed out (826 ms)', cause: error });
  error.code = 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER';
  await assert.rejects(ctx.kwin(['/Scripting', 'loadScript']), err => err === error);
});

test('expired or replaced cold prompt stops, cleans up owned loads and never replays an uncertain run', async () => {
  for (const stage of ['Introspect', 'loadDeclarativeScript', 'lost-window', 'run']) {
    let time = 0, live = true;
    const calls = [];
    const ctx = scripting(([, method, arg], timeout) => {
      const step = method.split('.').pop();
      calls.push(step);
      if (step === 'unloadScript') {
        assert.equal(timeout, 1500);
        assert.equal(arg, 'own');
      }
      if (step === stage) {
        if (stage === 'run') throw Error('reply lost');
        time = 4500;
      }
      if (step === 'loadDeclarativeScript' && stage === 'lost-window') live = false;
      return step === 'Introspect' ? '<node/>' : '3';
    }, () => time);
    await assert.rejects(ctx.runKWinScript('test.qml', 'own', name => name, () => live),
      stage === 'run' ? /reply lost/ : /setup expired/);
    const expected = ['Introspect'];
    if (stage !== 'Introspect') expected.push('loadDeclarativeScript', ...(stage === 'run' ? ['run'] : []), 'unloadScript');
    assert.deepEqual(calls, expected);
  }
});
