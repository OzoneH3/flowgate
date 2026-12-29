import { _electron } from 'playwright-core';
import fs from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';
import os from 'node:os';
assert.equal(os.hostname(), 'fg16-ui');
const log = (event, data = {}) =>
  console.log(JSON.stringify({ event, t: Date.now() / 1000, ...data }));
const app = await _electron.launch({
  executablePath: '/gui/runtime/electron',
  chromiumSandbox: true,
  args: [
    '--ozone-platform=wayland',
    '--disable-gpu',
    '/gui/electron',
    '--show',
    '--observer',
    '/bridge/observer',
    '--control',
    '/bridge/control',
  ],
});
let stopping = false;
const fault = (event, detail = {}) => {
  log(event, detail);
  process.exitCode = 2;
  fs.writeFileSync('fault', event);
};
app.on('close', () => {
  log('exit', { stopping });
  if (!stopping) process.exitCode = 2;
});
app.on('window', (w) => {
  log('window');
  w.on('crash', () => fault('crash'));
  w.on('pageerror', (err) => fault('pageerror', { message: err.message }));
});
await app.evaluate(({ app }) => {
  globalThis.fgDeskEvents = [];
  for (const name of [
    'browser-window-focus',
    'browser-window-blur',
    'browser-window-created',
  ])
    app.on(name, (_, w) =>
      globalThis.fgDeskEvents.push({ kind: name, id: w.id, at: Date.now() }),
    );
});
log('launched');
await app.firstWindow({ timeout: 10000 });
await delay(2000);
const perPort = new Map();
const main = app.windows().find((w) => w.url().endsWith('index.html'));
assert(main);
let last = '',
  clicked = new Set(),
  control = '',
  next = 0,
  tick = 0;
log('ready', {
  url: main.url(),
  text: (await main.locator('body').innerText()).slice(0, 200),
});
fs.writeFileSync('ready', '');
try {
  while (
    !fs.existsSync('stop') &&
    Date.now() < Date.parse(process.env.END_UTC)
  ) {
    const state = fs.existsSync('mode')
      ? fs.readFileSync('mode', 'utf8').trim()
      : 'visible';
    if (state !== control && ['tray', 'visible', 'minimized'].includes(state)) {
      const info = await app.evaluate(({ BrowserWindow }, target) => {
        const w = BrowserWindow.getAllWindows().find((w) =>
          w.webContents.getURL().endsWith('index.html'),
        );
        if (target === 'tray') w.close();
        else {
          w.show();
          if (target === 'minimized') w.minimize();
          else w.restore();
        }
        return w.getBounds();
      }, state);
      log('requested', { state, info });
      control = state;
    }
    if (Date.now() > next) {
      const met = await app.evaluate(({ app, BrowserWindow }) => ({
        activation: globalThis.fgDeskEvents.splice(0),
        processes: app
          .getAppMetrics()
          .map(({ type, pid, cpu, memory }) => ({
            type,
            pid,
            cpu: cpu.cumulativeCPUUsage,
            rss: memory.workingSetSize,
          })),
        windows: BrowserWindow.getAllWindows().map((w) => ({
          id: w.id,
          main: w.webContents.getURL().endsWith('index.html'),
          visible: w.isVisible(),
          min: w.isMinimized(),
          focused: w.isFocused(),
        })),
      }));
      const start = performance.now();
      const counts = await main.evaluate(() => ({
        rows: document.querySelectorAll('tr').length,
        retained: document.querySelectorAll('[data-retained]').length,
        activity: document.querySelectorAll('tbody tr').length,
        heap: performance.memory?.usedJSHeapSize,
      }));
      log('sample', {
        ...met,
        ...counts,
        roundtrip: performance.now() - start,
        state,
      });
      next = Date.now() + 5000;
    }
    const task = fs.existsSync('target')
      ? fs.readFileSync('target', 'utf8').trim()
      : '';
    for (const w of app
      .windows()
      .filter((w) => w.url().includes('/prompt.html'))) {
      const input = w.locator('#blockForAWhile');
      if (!(await input.isVisible().catch(() => false))) continue;
      const url = w.url(),
        id = new URL(url).searchParams.get('request');
      const text = await w
        .locator('body')
        .innerText({ timeout: 800 })
        .catch(() => '');
      const label = (
        await input.innerText({ timeout: 500 }).catch(() => '')
      ).trim();
      if (last !== id + ' ' + label) {
        log('card', {
          id,
          label,
          text: text.slice(0, 1200),
          button: await input.evaluate((b) => b.outerHTML).catch(() => null),
        });
        last = id + ' ' + label;
      }
      if (
        !task ||
        clicked.has(id) ||
        !id ||
        !(await input.isEnabled().catch(() => false))
      )
        continue;
      const [port, kind] = task.split(' ');
      if (!/^4[5-9]\d{3}$/.test(port) || !text.includes(port)) continue;
      if (kind === 'group' && !/\b8\b/.test(label)) continue;
      if (kind === 'single' && label !== 'Block once') continue;
      if (!perPort.has(port)) {
        perPort.set(port, { start: Date.now(), clicks: 0 });
        continue;
      }
      const test = perPort.get(port);
      if (
        Date.now() - test.start < 900 ||
        test.clicks >= (kind === 'group' ? 1 : 8)
      )
        continue;
      if (tick < 4)
        await w
          .screenshot({ path: 'popup-' + tick + '.png', timeout: 1200 })
          .catch(() => {});
      if (w.url() !== url) continue;
      test.clicks++;
      clicked.add(id);
      tick++;
      log('click', { id, label, port, tick });
      await input
        .click({ timeout: 1500 })
        .catch((err) =>
          fault('clickError', { error: String(err).slice(0, 190) }),
        );
      await delay(350);
    }
    await delay(task ? 140 : 650);
  }
} finally {
  stopping = true;
  await app.close();
}
