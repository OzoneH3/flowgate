import { grants, sessions, sessionReply } from './sessions.mjs';
import { visual, compact } from './visual.mjs';
import { visualReply } from './presentation.mjs';
import { churn } from './churn.mjs';
import { _electron } from 'playwright-core';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { fixture, identifiers } from './fixture.mjs';
assert.equal(os.hostname(), 'fixture');
assert.equal(process.cwd(), '/work');
const [mode, w, h, scale] = process.argv.slice(2);
const state = { kind: 'rank', count: 100, tick: 0, sequence: 0, serial: 0 };
if (mode === 'sessions') Object.assign(state, { grants: grants(), revocations: [] });
const report = { mode, requested: [+w, +h, +scale], observations: [], errors: [], operations: {} };
const save = () => {
  fs.writeFileSync('report.tmp', JSON.stringify(report, null, 1));
  fs.renameSync('report.tmp', 'report.json');
};
const point = (type, details) => {
  report.observations.push({ type, utc: new Date().toISOString(), ...details });
  save();
};
let app,
  page,
  seen = -1,
  sent;
const servers = [];
for (const [path, ro] of [
  ['/work/control', false],
  ['/work/monitor', true],
]) {
  const server = net.createServer((s) => {
    let b = '';
    s.on('error', () => {});
    s.on('data', (d) => {
      b += d;
      if (!b.includes('\n')) return;
      const q = JSON.parse(b),
        key = (ro ? 'observe:' : 'control:') + q.operation;
      report.operations[key] = (report.operations[key] || 0) + 1;
      const r = fixture(q, ro, state),
        serial = state.serial;
      if (mode === 'sessions') Object.assign(r, sessionReply(r, q, state));
      if (mode === 'visual' || mode === 'compact') Object.assign(r, visualReply(r, q, state));
      const send = () => {
        if (r.activity) {
          seen = serial;
          if (state.kind === 'interrupt') {
            s.destroy();
            return;
          }
          sent = {
            at: r.activity.collected,
            due: Date.now(),
            sequence: r.activity.sequence,
            count: r.activity.rows.length,
          };
        }
        s.end(JSON.stringify(r) + '\n');
      };
      if (r.activity && state.kind === 'delayed') setTimeout(send, 300);
      else send();
    });
  });
  await new Promise((resolve) => server.listen(path, resolve));
  servers.push(server);
}
const settle = async (p) =>
  p.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r()))));
const row = (id) => page.locator('#rows tr[data-id="' + id + '"]');
const screenshot = (label, p = page) => p.screenshot({ path: label + '.png' });
async function advance(kind, tick, count = state.count) {
  Object.assign(state, { kind, tick, count });
  state.serial++;
  for (let i = 0; i < 500 && seen !== state.serial; i++) await delay(12);
  assert.equal(seen, state.serial, 'observer stopped polling');
  const receipt = sent;
  if (kind === 'interrupt')
    await page.waitForFunction(() =>
      document.querySelector('#activitySummary').innerText.includes('unavailable'),
    );
  else
    await page.waitForFunction(
      (at) => document.querySelector('#activitySummary').title.includes(at),
      receipt.at,
    );
  await settle(page);
  return receipt;
}
try {
  app = await _electron.launch({
    executablePath: '/package/runtime/electron',
    chromiumSandbox: true,
    args: [
      '--disable-gpu',
      '--ozone-platform=wayland',
      '--force-device-scale-factor=' + +scale / 100,
      '/package/electron',
      '--show',
      '--observer',
      '/work/monitor',
      '--control',
      '/work/control',
      '--width',
      w,
      '--height',
      h,
    ],
    env: process.env,
  });
  for (let i = 0; i < 200; i++) {
    page = app.windows().find((p) => p.url() === 'flowgate://app/index.html');
    if (page) break;
    await delay(50);
  }
  if (!page)
    console.log(
      'windows',
      app.windows().map((w) => w.url()),
      'closed',
      app.process().exitCode,
    );
  assert(page, 'no dashboard');
  page.on('pageerror', (err) => report.errors.push(String(err)));
  page.setDefaultTimeout(5200);
  await page.waitForFunction(() => document.querySelector('#rows')?.textContent.includes('Citadel'));
  await settle(page);
  report.display = await app.evaluate(({ screen, BrowserWindow, app }) => {
    const d = screen.getPrimaryDisplay(),
      win = BrowserWindow.getAllWindows().find((w) => w.webContents.getURL().endsWith('index.html'));
    return {
      screen: d.size,
      available: d.workAreaSize,
      factor: d.scaleFactor,
      bounds: win.getBounds(),
      content: win.getContentBounds(),
      electron: process.versions.electron,
      version: app.getVersion(),
    };
  });
  console.log('display', report.display);
  if (mode === 'churn' || mode === 'film')
    await churn({ page, advance, row, screenshot, point, settle, state, film: mode === 'film' });
  if (mode === 'visual') await visual({ page, app, row, state, screenshot, point, settle });
  if (mode === 'compact') await compact({ page, app, state, screenshot, point, settle });
  if (mode === 'sessions') await sessions({ page, row, state, point, settle, screenshot, advance });
  if (mode === 'pilot') {
    console.log(
      await page.evaluate(() =>
        [...document.querySelectorAll('#rows tr')].map((r) => [r.dataset.id, r.getAttribute('aria-level')]),
      ),
    );
    await row(identifiers.game).locator('.row-name-text').click();
    await page.keyboard.press('ArrowRight');
    await row(identifiers.proc).waitFor();
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('ArrowRight');
    console.log('socket?', await row(identifiers.focus).count());
    await advance('rank', 1);
    await screenshot('dashboard');
  }
  const kwin = fs.readFileSync('kwin.log', 'utf8');
  const confirmed = [...kwin.matchAll(/FLOWGATE_PROMPT_CONFIRMED (\{.*\})/g)].map(([, s]) => {
    const { area, geometry } = JSON.parse(s);
    return { area, geometry };
  });
  report.compositor = { held: kwin.includes('FLOWGATE_PROMPT_HELD'), confirmed };
  assert(!/Found no render device|going to quit KWin/.test(kwin), 'KWin renderer unavailable');
  report.finished = true;
} catch (e) {
  report.error = String(e);
  console.error(e);
  if (page) {
    await screenshot('error').catch(() => {});
    console.error(await page.evaluate(() => document.body.innerText.slice(0, 480)).catch(() => ''));
  }
  process.exitCode = 1;
} finally {
  save();
  await app?.close().catch(() => {});
  servers.forEach((s) => s.close());
}
