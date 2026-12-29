// Run after npm run build on an isolated Wayland desktop with room for a 1200 x 940 window.
// Two synthetic Wine prefixes and seven desktop programs turn over 308 of 360 sockets per poll.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { _electron } from 'playwright-core';
import { resizeDashboard, waylandDashboard } from './wayland-window.mjs';

const root = path.resolve(import.meta.dirname, '../..');
const uid = 49001;
const appID = 'app:fixture-0|r1|uid:49001';
const processID = 'process:fixture-0|r1|uid:49001:p0';
const socketID = 'socket-0-17-0';
const rank = [8, 6, 9, 4, 8, 2, 7, 9, 3, 7];

function inventory(sequence, tick, state, collected) {
  const processes = {}, rows = [];
  const current = rank[tick % rank.length];
  for (let i = 0; i < 9; i++) {
    if (state === 'missing-app' && i === 0) continue;
    const relaunched = i === 0 && state === 'relaunch';
    const id = relaunched ? 'successor' : 'p' + i, wine = i < 2;
    const name = wine ? 'Simulation' + i + '.exe' : 'Desktop ' + i;
    const executable = '/fixture/apps/' + name;
    processes[id] = {
      id, pid: 4200 + i, uid, start_ticks: String(relaunched ? 50100 : 20200 + i), executable,
      application: {
        key: 'fixture-' + i, name, revision: 'r1', executable,
        kind: wine ? 'wine' : 'native',
        ...(wine ? { prefix: '/fixture/prefix-' + i, runtime: '/fixture/wine/bin/wineserver' } : {}),
      },
    };
    const rate = i === 0 ? current : i >= current ? i + 1 : i;
    for (let j = 0; j < 40; j++) {
      const epoch = relaunched ? 50 : j < (i === 0 ? 20 : 4) ? 0 : tick;
      const n = i * 40 + j + epoch * 500;
      const key = 'socket-' + i + '-' + j + '-' + epoch;
      if (key === socketID && (state === 'missing-socket' || state === 'closed')) continue;
      const bps = rate * 2100 + j * 2 + tick * 3;
      rows.push({
        id: key,
        owners: [key === socketID && state === 'reused' ? 'p1' : id],
        ownership_category: 'visible-holder', state: 'Established', direction: 'outgoing',
        socket: {
          protocol: 'tcp', cookie: (110000 + n).toString(16).padStart(16, '0'), inode: 100000 + n,
          local: '192.0.2.6:' + (12000 + n), remote: '198.51.100.' + (j % 15 + 1) + ':443', uid, state: 1,
        },
        traffic: {
          available: true, state: 'measured', definition: 'tcp-transport-payload', source: 'tcp-transport-payload',
          uploaded: 780040 + tick * 1300, downloaded: 1653912 + tick * 3500,
          upload_bps: Math.round(bps / 5), download_bps: bps,
        },
      });
    }
  }
  const complete = !state.startsWith('missing');
  return { sequence, collected, complete, processes, rows,
    issues: complete ? [] : ['Activity truncated at 3 MiB snapshot budget'] };
}

async function test(zoom) {
  const run = fs.mkdtempSync(path.join(root, '.workspace/churn-'));
  const api = path.join(run, 'a'), observer = path.join(run, 'o');
  let tick = 0, sequence = 0, state = 'live', next;
  const unexpected = [];
  function serve(readOnly) {
    return net.createServer(socket => {
      let line = '';
      socket.on('error', () => socket.destroy());
      socket.on('data', data => {
        line += data;
        if (!line.includes('\n')) return;
        const { operation } = JSON.parse(line);
        if (operation !== 'list') unexpected.push(operation);
        const now = new Date().toISOString();
        if (readOnly && state === 'interrupted') return socket.destroy();
        socket.end(JSON.stringify({
          version: 1, generation: 'fixture', peer_uid: uid, server_time: now,
          mode: readOnly ? 'host-monitor' : 'daemon-monitor', read_only: readOnly,
          permissions: { role: 'administrator', observation_scope: 'machine', policy_scope: 'machine',
            can_manage_rules: !readOnly, can_decide: false, can_view_measurements: true },
          capabilities: ['explicit-administrator-v1'], rules: [], events: [],
          activity: readOnly ? inventory(++sequence, tick, state, now) : undefined,
        }) + '\n');
        if (readOnly) next?.(now);
      });
    });
  }
  const control = serve(false), monitor = serve(true);
  let desktop;
  try {
    await Promise.all([new Promise(r => control.listen(api, r)), new Promise(r => monitor.listen(observer, r))]);
    desktop = await _electron.launch({
      chromiumSandbox: true,
      args: ['--ozone-platform=wayland', path.join(root, 'electron'), '--show', '--observer', observer, '--control', api],
      env: { ...process.env, XDG_CONFIG_HOME: path.join(run, 'config'), XDG_CACHE_HOME: path.join(run, 'cache') },
    });
    const page = await waylandDashboard(desktop);
    page.setDefaultTimeout(7000);
    await resizeDashboard(desktop, page, zoom === 1 ? 1200 : 1175, zoom === 1 ? 940 : 875);
    if (zoom !== 1) {
      await (await desktop.browserWindow(page)).evaluate((w, value) => w.webContents.setZoomFactor(value), zoom);
      await page.waitForFunction(() => innerWidth === 940 && innerHeight === 700);
    }
    const row = id => page.locator('#rows tr[data-id="' + id + '"]');
    const select = id => row(id).locator('.row-name-text').click();
    const selection = () => page.evaluate(() => document.querySelector('#rows [aria-selected=true]')?.dataset.id);
    async function record(stage) {
      if (process.env.FLOWGATE_CAPTURE_DIR) {
        await page.screenshot({path: path.join(process.env.FLOWGATE_CAPTURE_DIR, 'activity-' + zoom + '-' + stage + '.png')});
      }
    }
    const socket = row(socketID);
    const position = () => socket.evaluate(r => [r.getBoundingClientRect().top, r.closest('table').parentElement.scrollTop]);
    async function advance(stage = 'live') {
      tick++;
      state = stage;
      const collected = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(Error('Observer stopped polling')), 5000);
        next = now => { clearTimeout(timer); next = undefined; resolve(now); };
      });
      await page.waitForFunction(at => document.getElementById('activitySummary').title.includes(at), collected);
      const ids = await page.locator('#rows tr[data-id]').evaluateAll(rs => rs.map(r => r.dataset.id));
      assert.equal(new Set(ids).size, ids.length, 'duplicate Activity row');
    }
    await row(appID).waitFor();
    await page.locator('#headers .col-download_bps button').click();
    await select(appID);
    await page.keyboard.press('ArrowRight');
    await page.mouse.move(320, 35);
    const app = await row(appID).elementHandle(), processRow = await row(processID).elementHandle();
    const initial = await app.evaluate(r => r.getBoundingClientRect().top);
    const rates = new Set();
    for (let i = 0; i < rank.length; i++) {
      if (i) await advance();
      assert(await processRow.evaluate(r => r.isConnected));
      assert(await app.evaluate(r => r.isConnected && document.activeElement.id === 'tree'));
      assert.equal(await selection(), appID);
      assert.equal(await app.evaluate(r => r.getBoundingClientRect().top), initial);
      rates.add(await row(appID).locator('.rate-value').first().innerText());
    }
    assert.equal(rates.size, rank.length, 'rates still update while ordering is held');
    const header = page.locator('#headers .col-download_bps');
    assert.equal(await header.getAttribute('aria-sort'), 'other');
    await page.locator('#search').focus();
    await page.mouse.move(10, 4);
    await advance();
    assert.equal(await header.getAttribute('aria-sort'), 'descending');
    const y = await app.evaluate(r => r.getBoundingClientRect().top);
    await advance();
    assert.notEqual(await app.evaluate(r => r.getBoundingClientRect().top), y);
    await page.locator('#tree').focus();
    await advance('missing-app');
    assert.equal(await row(appID).getAttribute('aria-disabled'), 'true');
    await advance();
    assert.equal(await selection(), appID);
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('ArrowRight');
    await select(socketID);
    await socket.evaluate(r => r.scrollIntoView({ block: 'center' }));
    const anchor = await position();
    assert(anchor[1] > 0);
    await record('live');
    await advance();
    assert.deepEqual(await position(), anchor);
    await advance('missing-socket');
    assert.deepEqual(await position(), anchor);
    assert.match(await socket.innerText(), /Not observed/);
    assert.match(await page.locator('#activitySummary').innerText(), /359\/359 sockets/);
    assert.equal(await socket.getAttribute('aria-disabled'), 'true');
    assert.equal(await socket.locator('button, [tabindex], a, .rate-value, .rule-status').count(), 0);
    const box = await socket.boundingBox();
    await page.mouse.click(box.x + 65, box.y + 14);
    assert.equal(await selection(), socketID, 'an unavailable selection stays marked');
    const sibling = await socket.evaluate(r => r.previousElementSibling.dataset.id);
    await select(sibling);
    await socket.locator('.row-name-text').click();
    assert.equal(await selection(), sibling);
    await page.keyboard.press('ArrowDown');
    assert(![socketID, sibling, undefined].includes(await selection()));
    await advance();
    await select(socketID);
    await advance('reused');
    assert.equal(await selection(), 'overview', 'same socket ID cannot select another owner');
    await advance();
    await select(socketID);
    await advance('closed');
    const closedAt = Date.now();
    assert.match(await socket.innerText(), /No longer listed/);
    await record('retained');
    await socket.waitFor({ state: 'detached', timeout: 13000 });
    const elapsed = Date.now() - closedAt;
    assert(elapsed >= 9400, 'retained row vanished early at ' + elapsed);
    assert.equal(await selection(), processID, 'fall back to the same process');
    await record('process');
    await advance('relaunch');
    await row(processID).waitFor({ state: 'detached', timeout: 13000 });
    assert.equal(await selection(), appID, 'same PID with a new start time is not the selected process');
    await record('application');
    await advance('missing-app');
    await row(appID).waitFor({ state: 'detached', timeout: 13000 });
    assert.equal(await selection(), 'overview');
    console.log('PASS retained for', elapsed, 'ms, process, application and overview fallback');
    await advance();
    await page.locator('#expand').click();
    assert.equal(await socket.count(), 1);
    assert.equal(await socket.getAttribute('aria-disabled'), null);
    state = 'interrupted';
    await page.waitForFunction(() => document.getElementById('activitySummary').innerText.includes('unavailable'));
    assert.equal(await page.locator('#rows tr').count(), 0);
    await advance();
    await row(appID).waitFor();
    assert.deepEqual(unexpected, []);
    console.log('PASS Activity churn at zoom', zoom, 'with', sequence, 'observations');
  } finally {
    await desktop?.close();
    control.close();
    monitor.close();
  }
}
for (const zoom of [1, 1.25]) await test(zoom);
