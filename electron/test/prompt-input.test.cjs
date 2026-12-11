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
    source.slice(source.indexOf('let pointerDown = false;'), source.indexOf('  new ResizeObserver(measurePrompt)')) + '\n}',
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
    window: { flowgate: { promptLayout: report =>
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
    view.fire(100); // Wayland supplied no animation frames.
    const first = view.reports[0];
    if (failure === 'refused') first.resolve(false);
    if (failure === 'rejected') first.reject(Error('transport'));
    await new Promise(setImmediate);
    view.measure();
    view.frame();
    assert.equal(view.reports.length, 1, 'No duplicate report on a normal refresh');
    assert.equal(view.ready(), false);
    view.fire(failure === 'no reply' ? 1500 : 100);
    view.fire(100);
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
  const body = source.slice(source.indexOf("  if (promptID && $('dismiss'))"), source.indexOf('  if (!promptID) {\n    const leases'));
  const { code } = transformSync('function refresh(){' + body + '}', { loader: 'ts' });
  const dismiss = { textContent: 'Decide later', dataset: {} };
  const pending = { textContent: '' };
  const state = { prompt: { nextGroups: 0, pendingGroups: 0 } };
  const ctx = vm.createContext({
    promptID: 'expired', e: { id: 'expired' }, state, keepPresentation: true,
    $: id => id === 'dismiss' ? dismiss : pending, awaiting: () => false,
  });
  vm.runInContext(code, ctx);
  ctx.refresh();
  assert.equal(dismiss.textContent, 'Decide later');
  assert.equal(pending.textContent, 'Pending requests (0)');
  state.prompt = { nextGroups: 2, pendingGroups: 2 };
  ctx.refresh();
  assert.equal(dismiss.dataset.nextRequest, 'true');
  assert.equal(dismiss.textContent, 'Next request (2)');
  assert.equal(pending.textContent, 'Pending requests (2)');
  state.prompt = { nextGroups: 0, pendingGroups: 0 };
  ctx.refresh();
  assert.equal(dismiss.dataset.nextRequest, 'false');
  assert.equal(dismiss.textContent, 'Close');
  assert.equal(ctx.e.id, 'expired');
});

test('KWin reused D-Bus IDs are skipped and cleanup touches only owned registration names', async () => {
  const source = fs.readFileSync(path.join(__dirname, '../src/kwin.ts'), 'utf8');
  const body = source.slice(source.indexOf('export const unloadKWinScript'), source.indexOf('export function mainActivationScript'));
  const { code } = transformSync(body.replaceAll('export ', ''), { loader: 'ts' });
  const invoked = [], unloaded = [], files = [];
  let id = 2;
  const ctx = vm.createContext({
    fs: { writeFile: async (_file, source) => files.push(source) },
    kwin: async ([path, method, arg]) => {
      if (method.endsWith('Introspect')) return '<node><node name="Script0"/><node name="Script2"/></node>';
      if (method.endsWith('loadDeclarativeScript')) return String(id++);
      if (method.endsWith('unloadScript')) { unloaded.push(arg); return 'true'; }
      assert.equal(method, 'org.kde.kwin.Script.run');
      invoked.push(path);
    },
  });
  vm.runInContext(code, ctx);
  const name = await ctx.runKWinScript('test.qml', 'own', key => 'signal ' + key);
  assert.equal(name, 'own-1');
  assert.deepEqual(invoked, ['/Scripting/Script3']);
  assert.deepEqual(files, ['signal own', 'signal own-1']);
  assert.deepEqual(unloaded, ['own']);
  await vm.runInContext('unloadKWinScript', ctx)(name);
  assert.deepEqual(unloaded, ['own', 'own-1']);
});
