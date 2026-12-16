// Verify that a live queue warning stays above the panes and clears in place.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { _electron } from 'playwright-core';
import { resizeDashboard, waylandDashboard } from './wayland-window.mjs';

const root = path.resolve(import.meta.dirname, '../..');
const run = fs.mkdtempSync(path.join(root, '.workspace/queue-health-'));
const endpoint = path.join(run, 'api');
let queueState = 'pressure';
const server = net.createServer((socket) => socket.once('data', () => {
  const now = new Date().toISOString();
  socket.end(JSON.stringify({
    version: 1, generation: 'fixture', server_time: now,
    mode: 'daemon-monitor', capabilities: ['explicit-administrator-v1'],
    permissions: {
      role: 'administrator', observation_scope: 'machine', policy_scope: 'machine',
      can_manage_rules: false, can_decide: false,
    },
    read_only: false,
    enforcement: { state: 'active', profile: 'both' },
    queue_health: {
      state: queueState, sampled_at: now,
      counter_units: { deadline_rejections: 'packets', netlink_overflow_notifications: 'notifications' },
      sessions: [{
        generation: 'a'.repeat(32), queue: 101, direction: 'both', started_at: now,
        last_issue_at: now, counters: { deadline_rejections: '3', netlink_overflow_notifications: '2' },
        recent_counters: queueState === 'pressure' ? { deadline_rejections: '1' } : {},
        gauges: { attribution_packets: 0, retained_packets: queueState === 'pressure' ? 1 : 0 }, saturated: false,
      }],
    },
    events: [], rules: [],
  }) + '\n');
}));
await new Promise((resolve) => server.listen(endpoint, resolve));
let app;
try {
  app = await _electron.launch({
    chromiumSandbox: true,
    args: ['--ozone-platform=wayland', path.join(root, 'electron'),
      '--observer', endpoint, '--control', endpoint],
    env: { ...process.env, XDG_CACHE_HOME: path.join(run, 'cache') },
  });
  const page = await waylandDashboard(app);
  await resizeDashboard(app, page, 1280, 656);
  const badge = page.locator('.toolbar > #queueHealth');
  const udp = page.locator('#extendedBadge');
  await badge.waitFor({ state: 'visible', timeout: 10000 });
  assert.equal(await badge.textContent(), 'Queue deadline elapsed');
  const tip = await badge.getAttribute('title');
  assert.match(tip, /Packet decision deadline elapsed: 1 packet/);
  assert.match(tip, /Last issue:/);
  assert.match(tip, /Open queue diagnostics/);
  assert.doesNotMatch(tip, /overflow notifications/);
  await page.waitForFunction(() => document.getElementById('extendedBadge')?.textContent === 'UDP measurement: Unavailable');
  const udpBounds = await udp.boundingBox();
  assert.ok((await badge.boundingBox()).x >= udpBounds.x + udpBounds.width);
  await resizeDashboard(app, page, 800, 550);
  await page.waitForFunction(() => document.getElementById('extendedBadge')?.textContent.startsWith('UDP bytes'));
  assert.ok(await badge.evaluate((el) => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight),
    'the complete warning must fit at the minimum dashboard width');
  const search = await page.locator('#search').boundingBox();
  assert.ok(search.width >= 60 && search.x + search.width <= 800);
  const tabs = page.locator('.tabs');
  const tabsTop = (await tabs.boundingBox()).y;
  await badge.click();
  const diagnostics = page.getByRole('dialog', { name: 'Queue diagnostics' });
  await diagnostics.waitFor({ state: 'visible' });
  const text = await diagnostics.textContent();
  assert.match(text, /Queue 101 · both/);
  assert.match(text, /Last issue:/);
  assert.match(text, /About the last 30 seconds\s*Packet decision deadline elapsed: 1 packet/);
  assert.match(text, /Packet decision deadline elapsed: 3 packets/);
  assert.match(text, /Netlink overflow notifications: 2 notifications/);
  assert.match(text, /Recorded totals since this queue started/);
  const captured = diagnostics.locator('.queue-diagnostics-details');
  const snapshot = await captured.textContent();
  queueState = 'ready';
  await badge.waitFor({ state: 'hidden', timeout: 10000 });
  await diagnostics.getByRole('status').getByText('No queue rejections or I/O issues', { exact: false }).waitFor();
  assert.equal(await captured.textContent(), snapshot, 'the captured warning stays readable after recovery');
  await diagnostics.getByRole('button', { name: 'Close' }).click();
  await diagnostics.waitFor({ state: 'hidden' });
  assert.equal((await tabs.boundingBox()).y, tabsTop);
  // The dialog dispatches close after it becomes hidden.
  await page.waitForFunction(() => document.activeElement?.id === 'extendedBadge', null, { timeout: 3000 });
  // At high zoom the snapshot scrolls. Its title, live status and Close button
  // must remain visible while the user reads the last counters.
  const window = await app.browserWindow(page);
  await window.evaluate((w) => w.webContents.setZoomFactor(1.5));
  await page.waitForFunction(() => innerWidth < 550);
  queueState = 'pressure';
  await badge.waitFor({ state: 'visible', timeout: 10000 });
  const zoomTop = (await tabs.boundingBox()).y;
  await badge.click();
  const region = diagnostics.getByRole('region', { name: 'Queue snapshot' });
  const zoomSnapshot = await region.textContent();
  assert.equal(await region.evaluate((el) => el.scrollTop), 0);
  await region.press('End');
  await page.waitForFunction(() => document.querySelector('.queue-diagnostics-details').scrollTop > 0);
  queueState = 'ready';
  await badge.waitFor({ state: 'hidden', timeout: 10000 });
  assert.equal((await tabs.boundingBox()).y, zoomTop);
  assert(await diagnostics.evaluate((el) => el.scrollHeight <= el.clientHeight && el.scrollWidth <= el.clientWidth));
  assert.equal(await region.textContent(), zoomSnapshot);
  await page.keyboard.press('Escape');
  await diagnostics.waitFor({ state: 'hidden' });
  await window.evaluate((w) => w.webContents.setZoomFactor(1));
  console.log('PASS queue diagnostics open after UDP and remain readable after recovery on Wayland', run);
} finally {
  if (app) await app.evaluate(({ app }) => app.exit()).catch(() => {});
  server.close();
}
