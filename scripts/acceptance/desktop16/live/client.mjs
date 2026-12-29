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
  if (!stopping) fault('earlyExit');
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
      if (state === 'tray') assert(fs.existsSync('registered'), 'tray item missing');
      const info = await app.evaluate(({ BrowserWindow }, target) => {
        const w = BrowserWindow.getAllWindows().find((w) =>
          w.webContents.getURL().endsWith('index.html'),
        );
        if (target === 'tray') {
          if (w.isMinimized()) w.restore();
          w.close();
        } else if (target === 'minimized') {
          if (!w.isVisible()) w.showInactive();
          w.minimize();
        } else {
          w.show();
          w.restore();
        }
        return w.getBounds();
      }, state);
      log('requested', { state, info });
      control = state;
    }
    if (Date.now() > next) {
      const met = await app.evaluate(({ app, BrowserWindow }) => ({
        activation: globalThis.fgDeskEvents.splice(0),
        processes: app.getAppMetrics().map(({ type, pid, cpu, memory }) => ({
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
      const record = fs.readFileSync('kwin.log', 'utf8').trimEnd().split('\n')
        .reverse().find(line => line.includes('POPUP_AUDIT {') && line.includes('"title":"FlowGate"'));
      if (record) {
        const obs = JSON.parse(record.slice(record.indexOf('{')));
        for (const w of met.windows.filter(w => w.main)) {
          w.electronMin = w.min;
          w.compositor = obs;
          w.min = w.visible && obs.minimized;
        }
      }
      const start = performance.now();
      const counts = await main.evaluate(() => ({
        rows: document.querySelectorAll('tr').length,
        retained: document.querySelectorAll('[data-retained]').length,
        activity: document.querySelectorAll('#rows tr').length,
        inventory: document.querySelectorAll('#sessionRows details').length,
        pending: document.querySelector('#pendingCount')?.textContent,
        footer: document
          .querySelector('#footerSummary')
          ?.textContent?.slice(0, 200),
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

    if (/^end 4[5-8]\d{3}$/.test(task) && !clicked.has(task)) {
      const key = task.split(' ')[1];
      await main.locator('#requestsTab').click({ timeout: 3000 });
      const box = main.locator('#sessionRows details').filter({ hasText: key });
      await box.locator('summary').click({ timeout: 3500 });
      assert.equal(await box.count(), 1);
      assert.match(await box.innerText(), /player/);
      await main.screenshot({ path: 'end-' + key + '.png' });
      await main.evaluate(() => {
        const feedback = document.getElementById('feedback');
        if (!feedback || feedback.textContent === 'Process permission ended')
          throw new Error('Need fresh feedback for End now');
        window.__testEndNow = [];
        new MutationObserver(() => {
          window.__testEndNow.push({ at: Date.now(), text: feedback.textContent });
        }).observe(feedback, { characterData: true, childList: true, subtree: true });
      });
      log('end-start', { port: key });
      await box
        .getByRole('button', { name: /End now/ })
        .click({ timeout: 2500 });
      clicked.add(task);
      log('end-click', { port: key });
      await box.waitFor({ state: 'detached', timeout: 6500 });
      log('end-gone', { port: key });
      await main.waitForFunction(
        () => window.__testEndNow.some(e => e.text === 'Process permission ended'),
        undefined, { timeout: 3500 },
      );
      const ack = await main.evaluate(() =>
        window.__testEndNow.find(e => e.text === 'Process permission ended'),
      );
      log('end-ack', { port: key, ...ack });
      await main.locator('#activityTab').click({ timeout: 3000 });
    }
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
      const [port, kind, action, scope] = task.split(' ');
      if (!/^4[5-9]\d{3}$/.test(port) || !text.includes(port)) continue;
      if (kind === 'split') {
        if (tick >= 2 || label !== 'Block ' + (8 - tick) + ' once') continue;
        await delay(800);
        assert.equal(await input.innerText(), label);
        await w.locator('#blockChoices').click({ timeout: 2500 });
        const one = w.locator('#blockOne'), all = w.locator('#blockMatching');
        assert.equal(await one.innerText(), 'Block once');
        assert.equal(await all.innerText(), label);
        await w.screenshot({ path: 'split-' + tick + '.png' });
        await delay(400);
        assert.equal(w.url(),url);
        const choice = tick ? all : one;
        const chosen = await choice.innerText();
        await choice.click({ timeout: 2000 });
        log('split-click', { id, label, chosen, port });
        clicked.add(id);
        tick++;
        continue;
      }
      if (kind === 'gesture' && !perPort.has(port)) {
        if (label !== 'Block 2 once') continue;
        perPort.set(port, { start: Date.now(), clicks: 0 });
        await delay(650);
        assert.equal(await input.innerText(), label);
        assert.equal(w.url(), url);
        await input.hover({ timeout: 2500 });
        await w.mouse.down();
        log('held', { port, id, label });
        fs.writeFileSync('pressed', port);
        await w.waitForFunction(
          () => document.querySelector('#blockForAWhile')?.innerText === 'Block 8 once',
          null,
          { timeout: 5500 },
        );
        await delay(650);
        assert.equal(w.url(), url);
        await w.mouse.up();
        log('released', { port, id, label: await input.innerText() });
        fs.writeFileSync('released', port);
        for (let i = 0; i < 80 && !fs.existsSync('guarded'); i++) await delay(100);
        assert(fs.existsSync('guarded'));
        assert.equal(w.url(), url);
        assert.equal(await input.innerText(), 'Block 8 once');
        clicked.add(id);
        await input.dblclick({ delay: 30, timeout: 2500 });
        log('double-click', { port, id });
        continue;
      }
      if (kind === 'reconnect') {
        // Dedicated guest actor, no other pending request on this destination.
        if (!text.includes('player') || !/^Block(?: \d+)? once$/.test(label))
          continue;
        if (!perPort.has(port)) perPort.set(port, { clicks: 0 });
        const test = perPort.get(port);
        assert(test.clicks < 16);
        await delay(800);
        if (w.isClosed() || w.url() !== url) continue;
        if (label !== (await input.innerText()).trim()) continue;
        if (!(await input.isEnabled())) continue;
        clicked.add(id);
        test.clicks++;
        log('explicit', { port, id, label, tick: test.clicks });
        await input.click({ timeout: 1800 });
        await delay(220);
        continue;
      }
      if (kind === 'session') {
        if (
          perPort.has(port) ||
          !text.includes('player') ||
          !text.includes('10.79.0.2')
        )
          continue;
        assert.match(action, /^(allow|block)$/);
        assert.match(scope, /^(current|any)-(current|any)$/);
        perPort.set(port, { start: Date.now(), clicks: 0 });
        await delay(700);
        const duration = w.locator('#decisionDuration');
        assert.equal(await duration.inputValue(), 'once');
        const option = duration.locator('option[value=session]');
        assert.match(await option.innerText(), /this process exits/i);
        await duration.selectOption('session', { timeout: 2400 });
        const [addr, service] = scope.split('-');
        for (const [field, value] of [
          ['Address', addr],
          ['Port', service],
        ]) {
          const pick = w.locator('#session' + field);
          assert.equal(await pick.inputValue(), 'current');
          if (value === 'any') {
            if (!(await pick.isVisible()))
              await w.locator('#detailsToggle').click({ timeout: 2000 });
            await pick.selectOption(value, { timeout: 2000 });
          }
        }
        const button = w.locator('#' + action);
        await w.waitForFunction(
          (a) => {
            const b = document.querySelector('#' + a);
            return b && !b.disabled && !b.hidden;
          },
          action,
          { timeout: 4000 },
        );
        const summary = await w.locator('#decisionScopeSummary').innerText();
        assert.match(summary, /pending and future/i);
        assert.match(
          summary,
          addr === 'any' ? /any address/i : /this address/i,
        );
        assert.match(
          summary,
          service === 'any'
            ? /any remote port/i
            : new RegExp('remote port ' + port, 'i'),
        );
        assert.equal(w.url(), url);
        assert.ok(
          (await button.innerText())
            .toLowerCase()
            .includes(action + ' until exit'),
        );
        if (tick < 15) await w.screenshot({ path: 'session-' + port + '.png' });
        log('review', {
          port,
          id,
          action,
          scope,
          summary,
          description: await button.getAttribute('title'),
          matches: await w.locator('#requestMatches').textContent(),
        });
        assert.equal(w.url(), url);
        clicked.add(id);
        tick++;
        await button.click({ timeout: 2200 });
        log('session-click', { id, port, action, scope, tick });
        continue;
      }
      if (kind !== 'single' && kind !== 'group') continue;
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
