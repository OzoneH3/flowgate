import fs from 'node:fs';
import { _electron } from 'playwright-core';
import assert from 'node:assert/strict';
import { Controller, server, generation } from './fixture.mjs';

assert.equal(process.cwd(), '/out');
assert.equal(process.env.WAYLAND_DISPLAY, 'private');
assert.equal(process.env.XDG_RUNTIME_DIR, '/out/run');
assert.equal(process.env.FLOWGATE_INSTALLED, '1');
assert(!fs.existsSync('/run/flowgate-api'));
const candidate = process.argv[2] !== 'legacy';
const short = process.argv[2] === 'short';
const scopePanel = short || process.argv[2] === 'scope';
const sessions = scopePanel || process.argv[2] === 'session';
const select = new Set(short ? ['scope-short'] : process.argv.slice(3));
const filtering = select.size > 0;
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
const iso = () => new Date().toISOString();
let caseName = 'launch';
function emit(x) {
  const entry = { case: caseName, time: iso(), ms: performance.now(), ...x };
  fs.appendFileSync('events.jsonl', JSON.stringify(entry) + '\n');
}
const errors = [];
function fault(error) {
  errors.push(String(error));
  emit({ kind: 'error', error: String(error) });
  console.error(error);
}
const control = new Controller(candidate, emit);
let writeHook;
const observer = '/out/run/obs',
  endpoint = '/out/run/ctl';
const stopControl = await server(
  endpoint,
  async (q) => {
    const reply = control.answer(q);
    if (
      writeHook &&
      ['block-group-once', 'decide', 'process-session-confirm'].includes(q.operation)
    )
      return await writeHook(q, reply);
    return reply;
  },
  fault,
);
const stopObserver = await server(
  observer,
  () => ({
    version: 1,
    generation,
    mode: 'host-monitor',
    server_time: iso(),
    read_only: true,
    activity: { sequence: 1, collected: iso(), complete: true, processes: {}, rows: [] },
  }),
  fault,
);
let app, main;
async function until(f, label, ms = 5500) {
  const end = performance.now() + ms;
  while (performance.now() < end) {
    const val = await f();
    if (val) return val;
    await sleep(30);
  }
  throw Error('Timeout ' + label);
}
function inspect(p) {
  p.on('pageerror', fault);
  p.on('crash', () => fault('renderer crash'));
}
async function start() {
  app = await _electron.launch({
    executablePath: '/gui/runtime/electron',
    chromiumSandbox: true,
    args: [
      '--ozone-platform=wayland',
      ...(short ? ['--force-device-scale-factor=2'] : []),
      '/gui/electron',
      '--observer',
      observer,
      '--control',
      endpoint,
    ],
    env: process.env,
    timeout: 14000,
  });
  app.on('window', inspect);
  app.process().stdout.on('data', (msg) => console.log('Electron:', String(msg).slice(0, 500)));
  app.process().stderr.on('data', (msg) => {
    for (const line of String(msg).split('\n'))
      if (line.includes('Error occurred in handler')) emit({ kind: 'ipc-warning', line });
    console.log('Electron stderr:', String(msg).slice(0, 500));
  });
  main = await until(
    () => app.windows().find((p) => p.url().includes('index.html')),
    'main window',
    10000,
  );
  await main.locator('#pendingCount').waitFor({ state: 'attached', timeout: 8000 });
  await until(() => control.reads, 'first control poll');
  await sleep(2200);
  // Record native transitions rather than treating every new card as a window.
  await app.evaluate(({ app, BrowserWindow }) => {
    globalThis.popupAudit = [];
    function observe(w) {
      for (const event of [
        'focus',
        'blur',
        'move',
        'resize',
        'show',
        'hide',
        'minimize',
        'restore',
        'closed',
      ]) {
        w.on(event, () =>
          globalThis.popupAudit.push({
            event,
            id: w.id,
            at: Date.now(),
            ...(w.isDestroyed() ? {} : { bounds: w.getBounds(), url: w.webContents.getURL() }),
          }),
        );
      }
      w.webContents.on('did-finish-load', () =>
        globalThis.popupAudit.push({
          event: 'load',
          id: w.id,
          at: Date.now(),
          url: w.webContents.getURL(),
        }),
      );
    }
    for (const w of BrowserWindow.getAllWindows()) {
      globalThis.popupAudit.push({
        event: 'present',
        id: w.id,
        at: Date.now(),
        url: w.webContents.getURL(),
      });
      observe(w);
    }
    app.on('browser-window-created', (_, w) => {
      globalThis.popupAudit.push({ event: 'created', id: w.id, at: Date.now() });
      observe(w);
    });
  });
  await drain();
  main.setDefaultTimeout(3000);
}
function popup() {
  return app.windows().find((p) => p.url().includes('prompt.html'));
}
function current(p) {
  return p?.url().includes('prompt.html') ? new URL(p.url()).searchParams.get('request') : null;
}
function scheduling() {
  const allowed = fs
    .readFileSync('/proc/self/status', 'utf8')
    .match(/^Cpus_allowed_list:\s*(\d+)$/m);
  if (!allowed) return;
  const cpu = 'cpu' + allowed[1];
  const line = fs
    .readFileSync('/proc/stat', 'utf8')
    .split('\n')
    .find((row) => row.startsWith(cpu + ' '));
  if (line) return { cpu, ticks: line.split(/\s+/).slice(1, 9).map(Number) };
}
async function card(id) {
  const start = performance.now();
  const p = await until(
    async () => {
      const page = popup();
      if (current(page) !== id) return;
      try {
        if (await page.locator('#blockForAWhile:enabled').isVisible()) return page;
      } catch {}
    },
    'waiting for card ' + id,
    12000,
  );
  const elapsed = performance.now() - start;
  emit({ kind: 'card-ready', id, elapsed_ms: elapsed, slow: elapsed >= 5500 });
  p.setDefaultTimeout(3000);
  return p;
}
async function snapshot(p, shot = '') {
  const state = await p.evaluate(() => {
    const buttons = [...document.querySelectorAll('button')]
      .filter((b) => b.offsetWidth && b.offsetHeight)
      .map((b) => {
        const { x, y, width, height } = b.getBoundingClientRect();
        return { id: b.id, label: b.innerText, enabled: !b.disabled, x, y, width, height };
      });
    const status = document.querySelector('#decisionScopeSummary');
    const box = status?.getBoundingClientRect();
    const clipped =
      box &&
      !!status.innerText &&
      (box.width < 1 ||
        box.height < 1 ||
        box.left < 0 ||
        box.top < 0 ||
        box.right > innerWidth + 1 ||
        box.bottom > innerHeight + 1 ||
        status.scrollHeight > status.clientHeight + 1 ||
        status.scrollWidth > status.clientWidth + 1);
    return {
      buttons,
      summaryClipped: clipped,
      focused: document.hasFocus(),
      element: document.activeElement?.id,
      title: document.querySelector('#promptPending')?.innerText,
      summary: document.querySelector('#decisionScopeSummary')?.innerText,
      duration: document.querySelector('#decisionDuration')?.value,
      size: [window.innerWidth, window.innerHeight],
    };
  });
  const w = await app.browserWindow(p);
  state.native = await w.evaluate((w) => ({
    id: w.id,
    visible: w.isVisible(),
    minimized: w.isMinimized(),
    bounds: w.getBounds(),
  }));
  state.id = current(p);
  state.kind = 'card';
  state.at = performance.now();
  emit(state);
  if (shot) {
    const bytes = await w.evaluate(async (w) =>
      (await w.webContents.capturePage()).toPNG().toString('base64'),
    );
    fs.writeFileSync(shot + '.png', Buffer.from(bytes, 'base64'));
  }
  return state;
}
async function drain() {
  const ev = await app.evaluate(() => globalThis.popupAudit.splice(0));
  for (const x of ev) emit({ kind: 'window', ...x });
  return ev;
}
function chooseBlock(state) {
  return (
    state.buttons.find((b) => /^Block \d+ once$/i.test(b.label.trim())) ||
    state.buttons.find((b) => b.id === 'blockForAWhile')
  );
}
async function action(p, b, kind = 'click') {
  const target = p.locator('#' + b.id);
  const i = control.writes.length;
  emit({ kind: 'action', button: b.id, method: kind, id: current(p) });
  const sent = performance.now();
  if (kind === 'keyboard') await target.press('Enter');
  else await target.click();
  const entry = await until(() => control.writes[i], kind + ' ' + b.id, 3000);
  emit({ kind: 'dispatch', elapsed_ms: entry.at - sent, action: b.id });
  return entry;
}
async function test(name, fn) {
  if (filtering && !select.has(name)) return;
  select.delete(name);
  caseName = name;
  const n = errors.length,
    firstWrite = control.writes.length,
    firstRule = control.rules.length;
  const start = performance.now();
  emit({ kind: 'start', scheduling: scheduling() });
  console.log('start', caseName);
  let result = 'PASS',
    reason = '';
  try {
    await fn();
    await sleep(600);
    assert.equal(errors.length, n, 'fixture or renderer error');
  } catch (e) {
    reason = String(e);
    result = 'FAIL';
    console.error(e);
    try {
      const p = popup();
      if (p) await snapshot(p, 'failure-' + name);
    } catch {}
  } finally {
    const changes = await drain();
    const row = {
      case: name,
      result,
      reason,
      duration_ms: Math.round(performance.now() - start),
      writes: control.writes.length - firstWrite,
      rules: control.rules.length - firstRule,
      unresolved: control.events.length,
      creates: changes.filter((x) => x.event === 'created').length,
      popup_focus: changes.filter((x) => x.event === 'focus' && x.url?.includes('prompt.html'))
        .length,
      loads: changes.filter((x) => x.event === 'load' && x.url?.includes('prompt.html')).length,
    };
    console.log(JSON.stringify(row));
    fs.appendFileSync('cases.jsonl', JSON.stringify(row) + '\n');
    emit({ kind: 'end', scheduling: scheduling(), ...row });
    caseName = 'reset';
    writeHook = null;
    control.partial = false;
    control.refuse = false;
    control.grouped = candidate;
    control.rules = [];
    control.resetSessions();
    control.replace([]);
    const c = control.reads;
    await until(() => control.reads > c, 'reset poll');
    await sleep(600);
    await drain();
  }
}
async function recording(fn) {
  let active = true;
  const dir = 'frames-' + caseName;
  fs.mkdirSync(dir);
  const poll = async () => {
    let n = 0;
    while (active) {
      const p = popup();
      try {
        if (current(p)) {
          const w = await app.browserWindow(p);
          const bytes = await w.evaluate(async (w) =>
            (await w.webContents.capturePage()).toPNG().toString('base64'),
          );
          if (bytes) {
            const name = dir + '/' + String(++n).padStart(4, '0') + '.png';
            fs.writeFileSync(name, Buffer.from(bytes, 'base64'));
            emit({ kind: 'frame', name });
          }
        }
      } catch (e) {
        emit({ kind: 'frame-gap', reason: String(e) });
      }
      await sleep(110);
    }
  };
  const task = poll();
  try {
    await fn();
  } finally {
    active = false;
    await task;
  }
}
async function captured() {
  // Optional synthetic backend fixture. Shift only the review clock and order,
  // keep every real group member, non-member, ID and daemon-issued token.
  const source = JSON.parse(fs.readFileSync('issued.json'));
  const all = source.events.toSorted((a, b) => a.first_seen.localeCompare(b.first_seen));
  const legit = all.filter((e) => e.block_group);
  const rest = all.filter((e) => !e.block_group);
  assert.equal(legit.length, 8);
  assert.equal(rest.length, 1);
  assert.equal(all[0], legit[0]);
  for (const [i, e] of all.entries()) {
    e.deadline = new Date(Date.now() + 60000).toISOString();
    e.first_seen = new Date(Date.now() - 10000 + i).toISOString();
  }
  control.grouped = true;
  control.replace(all, legit);
  control.offer.token = legit[0].block_group;
  for (const e of legit) {
    assert.equal(e.block_group, control.offer.token);
    assert.equal(e.block_group_count, legit.length);
    delete e.block_group;
    delete e.block_group_count;
  }
  const p = await ready(all[0].id);
  const b = chooseBlock(await snapshot(p, 'issued'));
  const d = await action(p, b);
  assert.deepEqual([...d.ids].sort(), ids(candidate ? legit : [all[0]]).sort());
  assert(control.events.includes(rest[0]));
  assert.equal(control.rules.length, 0);
}
async function unavailable(ownership) {
  const events = control.make(2, { group: caseName, ownership });
  control.replace(events);
  const p = await ready(events[0].id);
  const b = chooseBlock(await snapshot(p, caseName));
  assert.equal(b.label.trim(), 'Block once');
  const d = await action(p, b);
  assert.deepEqual(d.ids, [events[0].id]);
  assert.equal(d.scope, 'once');
}
async function contradictory() {
  const all = [...control.make(), ...control.make(1, { pid: 4243 })];
  control.replace(all, all);
  const p = await ready(all[0].id);
  const b = chooseBlock(await snapshot(p, caseName));
  assert.equal(b.label.trim(), 'Block once');
  const d = await action(p, b);
  assert.deepEqual(d.ids, [all[0].id]);
}
async function logicalAdvance() {
  const one = control.make(2, { group: 'left' });
  const [two] = control.make(1, { group: 'right', name: 'Other relay', destination: 22 });
  control.replace([...one, two], one);
  const p = await ready(one[0].id);
  const start = control.writes.length;
  const state = await snapshot(p);
  assert.equal(state.buttons.find((b) => b.id === 'dismiss').label.trim(), 'Next request');
  emit({ kind: 'action', method: 'next', id: one[0].id });
  await p.locator('#dismiss').click();
  await snapshot(await ready(two.id));
  assert.equal(control.events.length, 3);
  assert.equal(control.writes.length, start);
}
async function growingPress() {
  const initial = control.make(2, { group: caseName });
  const all = [...initial, ...control.make(1, { group: caseName })];
  const i = control.writes.length;
  control.replace(initial, initial);
  const p = await ready(initial[0].id);
  const b = chooseBlock(await snapshot(p, 'press-old'));
  assert.equal(b.label.trim(), 'Block 2 once');
  await p.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
  emit({ kind: 'action', method: 'changed-group', id: initial[0].id });
  await p.mouse.down();
  try {
    control.replace(all, all);
    await until(
      async () => /Block 3 once/.test(await p.locator('#' + b.id).innerText()),
      'new offer visible',
    );
    await snapshot(p, 'press-new');
  } finally {
    await p.mouse.up();
  }
  await sleep(900);
  assert.equal(control.writes.length, i, 'pointer release silently accepted a changed offer');
  assert.equal(control.events.length, 3);
}
// A retry storm while the next card is paced. Count presented cards and
// announced pending events independently of the size of the permitted offer.
async function storm() {
  const [first, ...attempts] = control.make(11, { group: caseName });
  const i = control.writes.length;
  control.replace([first]);
  const p = await ready(first.id);
  const b = chooseBlock(await snapshot(p));
  const entry = await action(p, b);
  for (const [j] of attempts.entries()) {
    await sleep(Math.max(0, entry.at + 50 * (j + 1) - performance.now()));
    const pending = attempts.slice(0, j + 1);
    control.replace(pending, pending);
  }
  const next = await ready(attempts[0].id, 850);
  const state = await snapshot(next, 'storm');
  assert.equal(control.events.length, 10);
  assert.equal(control.writes.length, i + 1, 'unintended silent write during retry storm');
  if (candidate) assert.equal(chooseBlock(state).label.trim(), 'Block 10 once');
  emit({
    kind: 'storm',
    title: state.title,
    button: chooseBlock(state).label,
    unresolved: control.events.length,
  });
  const d = await action(next, chooseBlock(state));
  assert.deepEqual([...d.ids].sort(), ids(candidate ? attempts : [attempts[0]]).sort());
  await sleep(1100);
  assert.equal(control.writes.length, i + 2, 'unwanted additional decision');
}
function issuedSession(actionName) {
  const request = {},
    reply = {};
  for (const n of [15, 16, 19, 21, 24])
    [request[n], reply[n]] = JSON.parse(
      fs.readFileSync('session-fixtures/' + actionName + n + '.json'),
    );
  const all = reply[15].events.filter((e) => e.state === 'awaiting-decision');
  const same = all.find((e) => e.id === request[19].id);
  assert.equal(all.length, 2);
  assert.equal(same?.process_session, 'process');
  assert.equal(same?.block_group_count, 2);
  const queued = [same, ...all.filter((e) => e !== same)];
  const now = Date.now();
  for (const [i, e] of queued.entries()) {
    e.first_seen = new Date(now - 1000 + i).toISOString();
    e.deadline = new Date(now + 60000).toISOString();
    assert.equal(e.block_group, same.block_group);
  }
  control.capture = {
    request,
    preview: reply[16].process_session_preview,
    confirmed: reply[19],
    listed: reply[21],
    revoked: reply[24],
  };
  control.replace(queued, queued);
  control.offer.token = same.block_group;
  return same;
}
async function sessionTest(
  mode,
  actionName = 'block',
  address = 'current',
  port = 'current',
  options = {},
) {
  control.resetSessions(true);
  control.sessionMode = mode;
  if (mode === 'expired') control.sessionTTL = 1300;
  const i = control.writes.length;
  let event;
  if (mode === 'captured') event = issuedSession(actionName);
  else {
    [event] = control.make(1, { group: caseName, ...options });
    event.flow.interface_index = 2;
    event.process_session = mode === 'unsupported' ? 'unsupported' : 'process';
    if (mode === 'unsupported') event.process_session_reason = 'Unavailable';
    control.replace([event]);
  }
  const p = await ready(event.id);
  const selector = p.locator('#decisionDuration');
  assert.equal(await selector.inputValue(), 'once');
  if (mode === 'unsupported') {
    const options = await selector.evaluate((s) =>
      [...s.options].filter((o) => !o.disabled).map((o) => o.value),
    );
    await snapshot(p, caseName);
    assert(!options.includes('session'));
    assert.equal(control.writes.length, i);
    return;
  }
  assert.equal(await selector.locator('[value="session"]').innerText(), 'Until this process exits');
  await selector.selectOption('session');
  await until(() => control.sessionPreviews.size, 'process session request');
  const disabled = async () =>
    (await p.locator('#allow').isDisabled()) && (await p.locator('#block').isDisabled());
  const valid = async () =>
    (await p.locator('#allow:enabled').isVisible()) &&
    (await p.locator('#block:enabled').isVisible());
  if (['overbroad', 'refused'].includes(mode)) {
    await sleep(900);
    await snapshot(p, caseName);
    assert(await disabled(), 'invalid or missing previews must disable both buttons');
    assert.equal(control.writes.length, i);
    return;
  }
  await until(valid, 'initial preview pair');
  assert.equal(await p.locator('#sessionAddress').inputValue(), 'current');
  assert.equal(await p.locator('#sessionPort').inputValue(), 'current');
  const firstPreview = [...control.sessionPreviews.values()][0];
  assert.deepEqual(firstPreview.q.session_match, { address: 'current', port: 'current' });
  if (mode === 'expired') {
    await sleep(Math.max(0, firstPreview.deadline - Date.now()) + 650);
    await snapshot(p, caseName);
    assert(await disabled(), 'expired preview must be explicitly refreshed');
    assert.equal(control.writes.length, i);
    const previous = control.sessionPreviews.size;
    control.sessionTTL = 30000;
    await p.locator('#refreshSessionChoice').click();
    await until(
      () => control.sessionPreviews.size >= previous + 2,
      'new preview pair after explicit refresh',
    );
    await until(valid, 'freshly reviewed scope');
    await snapshot(p, 'session-refreshed');
    assert.equal(control.writes.length, i);
    return;
  }
  const changed = address === 'any' || port === 'any';
  if (changed) {
    const inDetails = !(await p.locator('#sessionAddress').isVisible());
    if (scopePanel) assert(!inDetails, 'scope hidden behind Details');
    if (inDetails) await p.locator('#detailsToggle').click();
    for (const [field, value] of [
      ['Address', address],
      ['Port', port],
    ])
      if (value === 'any') {
        const prev = control.sessionPreviews.size;
        await p.locator('#session' + field).selectOption(value);
        await until(() => control.sessionPreviews.size >= prev + 2, 'revised process review');
        await until(valid, 'revised preview pair');
      }
    await sleep(500);
    await snapshot(p, caseName + (inDetails ? '-details' : '-panel'));
    if (inDetails) await p.locator('#detailsToggle').click();
  }
  await sleep(500);
  const state = await snapshot(p, caseName);
  assert(state.summary.includes('PID ' + event.attribution.owners[0].pid));
  assert.match(state.summary, address === 'any' ? /Any address/i : /This address/i);
  const role = event.flow.direction === 'incoming' ? 'local' : 'remote';
  const service = event.flow[role].split(':').at(-1);
  assert.match(
    state.summary,
    new RegExp(port === 'any' ? 'any ' + role + ' port' : role + ' port ' + service + '\\b', 'i'),
  );
  assert.match(state.summary, /pending and future/i);
  const b = state.buttons.find((b) => b.id === actionName);
  assert.match(b.label, /until exit/i);
  if (mode === 'disconnect') writeHook = () => null;
  const d = await action(p, b);
  assert.equal(d.operation, 'process-session-confirm');
  assert.equal(d.action, actionName);
  assert.deepEqual(d.match, { address, port });
  assert.equal(control.rules.length, 0);
  await sleep(900);
  if (mode === 'stale') {
    assert.equal(control.sessions.length, 0);
    assert.equal(control.events.length, 1);
    assert.equal(control.writes.length, i + 1, 'no replay after stale response');
    return;
  }
  assert.equal(control.events.length, 0);
  assert.equal(control.sessions.length, 1);
  const held = control.sessions[0];
  assert.equal(held.lifetime, 'process');
  assert.equal(held.pid, event.attribution.owners[0].pid);
  assert.equal(held.start, event.attribution.owners[0].start_ticks);
  await main.locator('#requestsTab').click();
  const row = main.locator('#sessionRows details[data-session="' + held.id + '"]');
  await row.locator('summary').click();
  assert.match(await row.innerText(), /Until this process exits/);
  await row.screenshot({ path: caseName + '-entry.png' });
  emit({ kind: 'action', method: 'revoke', id: held.id });
  await row.getByRole('button', { name: /End now/ }).click();
  await until(() => control.sessions.length === 0, 'revoke');
  await row.waitFor({ state: 'detached' });
  assert.equal(control.writes.length, i + 2);
  assert.equal(control.writes[i + 1].operation, 'process-session-revoke');
  assert.deepEqual(control.writes[i + 1].ids, [held.id]);
  await main.locator('#activityTab').click();
}
async function primary() {
  const events = control.make(8);
  control.replace(events, events);
  const n = candidate ? 1 : 8;
  const start = control.writes.length;
  for (let i = 0; i < n; ++i) {
    const p = await card(events[i].id);
    await sleep(520);
    const state = await snapshot(p, 'queued-' + i);
    const b = chooseBlock(state);
    const d = await action(p, b);
    assert.deepEqual([...d.ids].sort(), ids(candidate ? events : [events[i]]).sort());
    assert.equal(control.rules.length, 0);
    if (!candidate) assert.equal(d.scope, 'once');
  }
  assert.equal(control.events.length, 0);
  emit({ kind: 'settled', initial: events.length, writes: control.writes.length - start });
  await sleep(1000);
  const loads = await app.evaluate(
    () =>
      globalThis.popupAudit.filter((x) => x.event === 'load' && x.url?.includes('prompt.html'))
        .length,
  );
  assert.equal(loads, n, 'queued card count mismatch before independent retry');
  assert.equal(control.writes.length, start + n);
  const [fresh] = control.make();
  control.replace([fresh]);
  const p = await card(fresh.id);
  await sleep(350);
  const b = chooseBlock(await snapshot(p, 'fresh'));
  const d = await action(p, b);
  assert.deepEqual(d.ids, [fresh.id]);
  assert.equal(d.scope, 'once');
  assert.equal(control.rules.length, 0);
}
async function retry(delay) {
  const [first, again] = control.make(2, { group: 'retry-' + delay });
  control.replace([first]);
  const p = await card(first.id);
  const state = await snapshot(p);
  const i = control.writes.length;
  let timer, arrival;
  writeHook = (q, r) => {
    if (!timer)
      timer = setTimeout(() => {
        arrival = performance.now();
        control.replace([again]);
      }, delay);
    return r;
  };
  try {
    const entry = await action(p, chooseBlock(state));
    assert.deepEqual(entry.ids, [first.id]);
    assert.equal(entry.scope, 'once');
    const due = entry.at + delay;
    await sleep(Math.max(0, due - performance.now()));
    await until(() => arrival, 'new retry');
    const page = await card(again.id);
    const ready = performance.now();
    const next = await snapshot(page, 'retry-' + delay);
    assert.deepEqual(
      control.events.map((e) => e.id),
      [again.id],
      'a new request needs another decision',
    );
    assert.equal(control.writes.length, i + 1, 'unexpected automatic decision');
    assert.equal(control.rules.length, 0);
    emit({
      kind: 'retry',
      delay,
      elapsed_ms: arrival - entry.at,
      actionable_ms: ready - arrival,
      pending: control.events.length,
      label: chooseBlock(next)?.label,
    });
    const second = await action(page, chooseBlock(next));
    assert.deepEqual(second.ids, [again.id]);
    assert.equal(second.scope, 'once');
    assert.equal(control.events.length, 0);
    await sleep(600);
    assert.equal(control.writes.length, i + 2, 'unexpected third decision');
  } finally {
    clearTimeout(timer);
  }
}
function ids(list) {
  return list.map((e) => e.id);
}
async function ready(id, delay = 240) {
  const p = await card(id);
  await sleep(delay);
  assert.equal(current(p), id);
  return p;
}
async function size(n, legacy = false, override = {}) {
  const events = control.make(n, { group: 'size-' + n, ...override });
  control.replace(events, events);
  const p = await ready(events[0].id);
  const state = await snapshot(p, caseName);
  const b = chooseBlock(state);
  const canGroup = !legacy && candidate && n > 1;
  assert.equal(b.label.trim(), canGroup ? 'Block ' + n + ' once' : 'Block once');
  const i = control.writes.length;
  const d = await action(p, b);
  assert.deepEqual([...d.ids].sort(), ids(canGroup ? events : [events[0]]).sort());
  assert.equal(d.operation, canGroup ? 'block-group-once' : 'decide');
  assert.equal(control.rules.length, 0);
  assert.equal(control.events.length, canGroup ? 0 : n - 1);
  if (!canGroup && n > 1) await snapshot(await ready(events[1].id));
  else await sleep(900);
  assert.equal(control.writes.length, i + 1);
}
async function interleave() {
  const group = 'same-presentation';
  const [one] = control.make(1, { group });
  const variants = [
    { destination: 29 },
    { port: 53 },
    { uid: 1001 },
    { pid: 5448 },
    { start: '1025' },
    { revision: 'rev-2' },
    { scope: 'local' },
    { rule: 'ask-alt' },
    { direction: 'incoming' },
    { protocol: 'tcp' },
    { ipv6: true },
    { ownership: 'wine' },
    { ownership: 'wine', prefix: '/sandbox/prefix-B' },
    { ownership: 'shared' },
    { ownership: 'unidentified' },
  ];
  const all = [one],
    legit = [one],
    other = [];
  for (const [i, v] of variants.entries()) {
    const [e] = control.make(1, { group, ...v });
    all.push(e);
    other.push(e);
    if (i < 7) {
      const [x] = control.make(1, { group });
      all.push(x);
      legit.push(x);
    }
  }
  emit({ kind: 'matrix', variants, other: ids(other), eligible: ids(legit) });
  control.replace(all, legit);
  const p = await ready(one.id);
  const b = chooseBlock(await snapshot(p, 'interleaved'));
  const d = await action(p, b);
  const expected = candidate ? legit : [one];
  assert.deepEqual([...d.ids].sort(), ids(expected).sort());
  assert.deepEqual(ids(control.events), ids(all.filter((x) => !expected.includes(x))));
  assert.equal(control.rules.length, 0);
  await sleep(900);
  emit({ kind: 'after', pending: ids(control.events), presented: current(popup()) });
}
async function singleDecision(actionName, scope) {
  const events = control.make(2, { group: caseName });
  control.replace(events, scope === 'once' ? events : []);
  const p = await ready(events[0].id);
  if (sessions && scope !== 'once') {
    await p.locator('#decisionDuration').selectOption(scope === 'for-a-while' ? '60' : 'remember');
    await sleep(600);
  } else if (scope === 'for-a-while') {
    await p.getByLabel('Temporary duration').selectOption('60');
    await sleep(250);
  }
  const state = await snapshot(p, caseName);
  const b = state.buttons.find(
    (b) => b.id === actionName + (scope === 'persistent' ? '' : 'ForAWhile'),
  );
  assert(b?.enabled, 'expected enabled ' + actionName + ' ' + scope);
  const d = await action(p, b, scope === 'once' ? 'keyboard' : 'click');
  assert.deepEqual(d.ids, [events[0].id]);
  assert.equal(d.action, actionName);
  assert.equal(d.scope, scope);
  if (scope === 'for-a-while') assert.equal(d.duration, 60);
  if (sessions && scope === 'for-a-while') assert.match(state.summary, /any address and port/i);
  assert.equal(control.rules.length, scope === 'persistent' ? 1 : 0);
  await sleep(600);
}
async function race(mode) {
  const events = control.make(2, { group: caseName });
  const [newer] = control.make(1, { group: caseName + '-next', destination: 20 });
  const i = control.writes.length;
  control.replace([...events, newer], events);
  const p = await ready(events[0].id);
  const b = chooseBlock(await snapshot(p));
  const rect = { x: b.x + b.width / 2, y: b.y + b.height / 2 };
  emit({ kind: 'action', button: b.id, method: mode, id: current(p) });
  if (mode === 'change-during-press') {
    await p.mouse.move(rect.x, rect.y);
    await p.mouse.down();
    const seen = control.reads;
    control.replace([newer]);
    await until(() => control.reads > seen, 'remote controller change');
    await sleep(900);
    await p.mouse.up();
    await sleep(1050);
    assert.equal(control.writes.length, i, 'pointer release wrote to a replacement');
    assert.deepEqual(ids(control.events), [newer.id]);
    return;
  }
  if (mode === 'repeat-enter') {
    await p.locator('#' + b.id).focus();
    await p.keyboard.down('Enter');
    await until(() => control.writes.length > i, 'initial Enter');
    for (let n = 0; n < 18; n++) {
      await sleep(80);
      await p.keyboard.down('Enter');
    }
    await p.keyboard.up('Enter');
  } else {
    await p.mouse.dblclick(rect.x, rect.y, { delay: 30 });
  }
  const d = await until(() => control.writes[i], mode);
  await sleep(1400);
  assert.equal(control.writes.length, i + 1, 'repeated input advanced to a second decision');
  assert.deepEqual([...d.ids].sort(), ids(candidate ? events : [events[0]]).sort());
  assert(control.events.includes(newer));
  emit({ kind: 'after', presented: current(popup()), pending: ids(control.events) });
}
async function splitResponse(mode) {
  const events = control.make(8, { group: caseName });
  const [newer] = control.make(1, { group: caseName });
  control.replace(events, events);
  const p = await ready(events[0].id);
  const i = control.writes.length;
  const b = chooseBlock(await snapshot(p));
  control.partial = mode === 'partial';
  control.refuse = mode === 'stale';
  writeHook = async (q, r) => {
    if (mode === 'disconnect') return null;
    if (mode === 'arrival') control.replace([...control.events, newer]);
    await sleep(300);
    return r;
  };
  const d = await action(p, b);
  assert.deepEqual([...d.ids].sort(), ids(candidate ? events : [events[0]]).sort());
  await sleep(2000);
  assert.equal(control.writes.length, i + 1, 'automatic retry');
  assert.equal(control.rules.length, 0);
  if (mode === 'arrival') assert(control.events.includes(newer));
  if (mode === 'stale') assert.deepEqual(ids(control.events), ids(events));
  if (mode === 'partial') assert.deepEqual(ids(control.events), [events.at(-1).id]);
  emit({ kind: 'after', presented: current(popup()), pending: ids(control.events) });
}
async function dismiss(mode) {
  const [e] = control.make(1, { group: caseName });
  control.replace([e]);
  const p = await ready(e.id);
  const i = control.writes.length;
  await snapshot(p);
  emit({ kind: 'action', method: mode, id: e.id });
  if (mode === 'native-close') {
    const w = await app.browserWindow(p);
    await w.evaluate((w) => w.close());
  } else await p.locator('#' + mode).click();
  await sleep(1150);
  assert.equal(control.writes.length, i);
  assert.deepEqual(ids(control.events), [e.id]);
  await main.locator('#requestsTab').click();
  await main.locator('#requestRows tr[data-id="' + e.id + '"]').click();
  await main.locator('#openSelectedPrompt').click();
  await sleep(800);
  const next = await ready(e.id);
  const b = chooseBlock(await snapshot(next, 'reopen-' + mode));
  const d = await action(next, b);
  assert.deepEqual(d.ids, [e.id]);
  assert.equal(d.scope, 'once');
  await main.locator('#activityTab').click();
}
async function expired() {
  const [e] = control.make(1, { lifetime: 3000, group: caseName });
  control.replace([e]);
  const i = control.writes.length;
  const p = await ready(e.id);
  await snapshot(p);
  const elapsed = Date.parse(e.deadline) - Date.now();
  await sleep(Math.max(0, elapsed) + 500);
  if (current(p) === e.id) {
    const state = await snapshot(p, 'expired');
    assert(
      !state.buttons.some(
        (b) => ['blockForAWhile', 'allowForAWhile', 'allow', 'block'].includes(b.id) && b.enabled,
      ),
      'expired decision still enabled',
    );
  }
  control.replace([]);
  assert.equal(control.writes.length, i);
}
try {
  await start();
  await test('queued', () => recording(primary));
  if (fs.existsSync('issued.json')) await test('issued', captured);
  await test('advance', logicalAdvance);
  for (const ownership of ['shared', 'unidentified'])
    await test(ownership, () => unavailable(ownership));
  if (candidate) await test('contradictory', contradictory);
  if (candidate) await test('changed-group', growingPress);
  await test('storm', storm);
  for (const n of [1, 2, 8, 9, 16, 32, 64, 128, 256]) await test('size-' + n, () => size(n));
  await test('cross-version', () => {
    control.grouped = !candidate;
    return size(8, true);
  });
  await test('incoming-udp-v6', () => size(8, false, { direction: 'incoming', ipv6: true }));
  await test('incoming-tcp', () => size(8, false, { direction: 'incoming', protocol: 'tcp' }));
  await test('outgoing-tcp-v6', () => size(8, false, { protocol: 'tcp', ipv6: true }));
  await test('interleaved', interleave);
  await test('allow-once', () => singleDecision('allow', 'once'));
  for (const action of ['allow', 'block']) {
    for (const scope of ['persistent', 'for-a-while'])
      await test(action + '-' + scope, () => singleDecision(action, scope));
  }
  for (const mode of ['dismiss', 'closePrompt', 'native-close'])
    await test(mode, () => dismiss(mode));
  for (const mode of ['repeat-enter', 'double-click', 'change-during-press'])
    await test(mode, () => race(mode));
  await test('expired', expired);
  for (const mode of ['arrival', 'disconnect', 'stale', ...(candidate ? ['partial'] : [])])
    await test(mode, () => splitResponse(mode));
  if (scopePanel) {
    const { scopeCases } = await import('./scope.mjs');
    await scopeCases({ control, ready, test, snapshot, emit, recording, until, action, sleep, short });
  }
  if (sessions) {
    if (fs.existsSync('session-fixtures'))
      for (const action of ['allow', 'block'])
        await test('session-issued-' + action, () => sessionTest('captured', action));
    await test('session-block', () => sessionTest('ok'));
    await test('session-allow-incoming', () =>
      sessionTest('ok', 'allow', 'current', 'current', {
        direction: 'incoming',
        protocol: 'tcp',
        ipv6: true,
      }));
    await test('session-any', () => sessionTest('ok', 'block', 'any', 'any'));
    await test('session-any-address', () => sessionTest('ok', 'block', 'any'));
    await test('session-any-port', () => sessionTest('ok', 'allow', 'current', 'any'));
    for (const mode of ['unsupported', 'stale', 'overbroad', 'expired', 'refused', 'disconnect'])
      await test('session-' + mode, () => sessionTest(mode));
  }
  for (const ms of [50, 250, 1000, 5000, 15000, 30000]) await test('retry-' + ms, () => retry(ms));
} finally {
  if (app) await app.close().catch(() => {});
  stopObserver();
  stopControl();
}
assert(!select.size, 'Unknown or unavailable case: ' + [...select].join(', '));
const cases = fs
  .readFileSync('cases.jsonl', 'utf8')
  .trim()
  .split('\n')
  .map((s) => JSON.parse(s));
if (cases.some((x) => x.result !== 'PASS') || errors.length) process.exitCode = 1;
console.log('done');
