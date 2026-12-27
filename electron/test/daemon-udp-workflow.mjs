// Opt-in only. Use a disposable checkout, built Electron dependencies and an
// isolated Wayland session. The fixture owner starts daemon-udp-isolated.py
// with --hold --traffic and controls the private namespace, BPF and cleanup.
// FLOWGATE_UDP_UI_ENDPOINT points to the fixture primary socket. Its .monitor
// sibling must also be present. Supply the verified daemon SHA-256 through
// FLOWGATE_UDP_UI_SHA256 and FLOWGATE_UDP_UI_EXPECT=active or failed.
// Active measurement requires FLOWGATE_UDP_UI_RECEIVER pointing at the
// fixture's receiver.json. Run node electron/test/daemon-udp-workflow.mjs.
// daemon-udp-display.mjs is a separate synthetic display test.
import { _electron } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import assert from 'node:assert/strict';
import { endpoints, owned } from './daemon-udp-fixture.cjs';
const root = path.resolve(import.meta.dirname, '../..');
const endpoint = process.env.FLOWGATE_UDP_UI_ENDPOINT;
const expected = process.env.FLOWGATE_UDP_UI_EXPECT || 'active';
const synthetic = process.env.FLOWGATE_UDP_UI_SYNTHETIC === '1';
// Fixture-owner receiver counts {states:[{family,cookies,uploaded,downloaded}],at}.
// Fixture PIDs are namespace-local, so identity is matched by socket cookie only.
const receiverFile = process.env.FLOWGATE_UDP_UI_RECEIVER;
const receiverStates = () => {
  owned(workspace, receiverFile, 'isFile');
  return JSON.parse(fs.readFileSync(receiverFile, 'utf8')).states;
};
// Only attach inside this checkout. Reject aliases, socket substitutions and a
// mismatched supplied daemon before allowing the UI to request measurement.
const workspace = path.join(root, '.workspace');
assert(['active', 'failed'].includes(expected));
endpoints(workspace, endpoint);
if (receiverFile) owned(workspace, receiverFile, 'isFile');
const daemonHash = process.env.FLOWGATE_UDP_UI_SHA256;
if (!synthetic) {
  assert.match(daemonHash || '', /^[a-f0-9]{64}$/, 'Supply the expected isolated daemon SHA-256');
  if (expected === 'active') assert(receiverFile, 'Supply the isolated receiver count file');
}
const run = fs.mkdtempSync(path.join(root, '.workspace/daemon-udp-ui-'));
const prefs = path.join(root, 'build/desktop-session/electron-preferences.json'),
  old = fs.existsSync(prefs) ? fs.readFileSync(prefs) : null;
let app, page;
const surfaces = [];
const mainURL = 'flowgate://app/index.html';
const isIdle = (url) => {
  if (!url.startsWith('flowgate://app/prompt.html?')) return false;
  const args = new URL(url).searchParams;
  return args.get('request') === '__idle__' && args.get('generation') === '__idle__';
};
const wait = async (fn) => {
  const deadline = performance.now() + 30000;
  while (performance.now() < deadline) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw Error('Timeout ' + fn);
};
const api = (readonly = false) =>
  new Promise((resolve, reject) => {
    const s = net.createConnection(endpoint + (readonly ? '.monitor' : ''));
    let b = '';
    s.setTimeout(4000, () => s.destroy(Error('timeout')));
    s.on('error', reject);
    s.on('end', () => reject(Error('Fixture closed without a complete response')));
    s.on('connect', () => s.write('{"version":1,"operation":"list"}\n'));
    s.on('data', (d) => {
      b += d;
      if (b.includes('\n')) {
        s.destroy();
        try {
          resolve(JSON.parse(b));
        } catch (error) {
          reject(error);
        }
      }
    });
  });
// An idle permission shell is preloaded at startup. Window order, focus and
// title are not reliable identifiers for the Activity page.
async function dashboard(readonly = false) {
  const desktop = await launch(readonly);
  app = desktop;
  await wait(
    () =>
      desktop.windows().some((w) => w.url() === mainURL) &&
      desktop.windows().some((w) => isIdle(w.url())),
  );
  const pages = desktop.windows().filter((w) => w.url() === mainURL);
  assert.equal(pages.length, 1);
  const main = pages[0];
  await main.waitForFunction(
    () =>
      !document.hidden &&
      document.querySelector('#extendedBadge[aria-description]') &&
      typeof window.flowgate?.extendedState === 'function',
  );
  const facts = await desktop.evaluate(({ app, BrowserWindow }) => ({
    platform: app.commandLine.getSwitchValue('ozone-platform'),
    windows: BrowserWindow.getAllWindows().map((w) => ({
      url: w.webContents.getURL(),
      visible: w.isVisible(),
      minimized: w.isMinimized(),
      focused: w.isFocused(),
      sandbox: w.webContents.getLastWebPreferences().sandbox,
    })),
  }));
  assert.equal(facts.platform, 'wayland');
  const idle = facts.windows.filter((w) => isIdle(w.url));
  assert.equal(idle.length, 1);
  assert(!idle[0].focused && idle[0].sandbox, JSON.stringify(facts));
  assert(facts.windows.some((w) => w.url === mainURL && w.visible && w.sandbox));
  surfaces.push({ readonly, ...facts });
  fs.writeFileSync(path.join(run, 'surfaces.json'), JSON.stringify(surfaces, null, 2));
  return main;
}
async function launch(readonly = false) {
  endpoints(workspace, endpoint);
  const a = await _electron.launch({
    chromiumSandbox: true,
    args: [
      '--ozone-platform=wayland',
      path.join(root, 'electron'),
      '--show',
      '--observer',
      endpoint + '.monitor',
      '--control',
      endpoint + (readonly ? '.monitor' : ''),
    ],
    cwd: root,
    env: {
      ...process.env,
      XDG_CACHE_HOME: path.join(run, 'cache'),
      TMPDIR: run,
    },
  });
  a.process().stderr?.on('data', (b) => fs.appendFileSync(path.join(run, 'electron.log'), b));
  a.on('close', () =>
    fs.appendFileSync(
      path.join(run, 'lifecycle.log'),
      'Electron closed ' + new Date().toISOString() + '\n',
    ),
  );
  return a;
}
try {
  fs.mkdirSync(path.dirname(prefs), { recursive: true, mode: 0o700 });
  fs.writeFileSync(prefs, '{}');
  const original = await api();
  assert.equal(original.enforcement.state, 'stopped');
  assert.equal(original.traffic_monitor.state, 'disabled');
  assert.equal(original.mode, 'daemon-monitor');
  assert.equal(original.permissions.can_control_traffic, true);
  assert.equal(original.permissions.can_decide, false);
  assert(original.traffic_monitor.available, JSON.stringify(original.traffic_monitor));
  const observer = await api(true);
  assert.equal(observer.generation, original.generation);
  assert.equal(observer.read_only, true);
  assert.equal(observer.permissions.can_control_traffic, false);
  if (synthetic) {
    assert.equal(original.generation, 'synthetic-daemon');
  } else {
    assert.equal(original.build.executable_sha256, daemonHash);
    assert.equal(observer.build.executable_sha256, daemonHash);
  }
  page = await dashboard();
  page.on('crash', () => fs.appendFileSync(path.join(run, 'lifecycle.log'), 'renderer crash\n'));
  await page.setViewportSize({ width: 1280, height: 896 });
  const snap = () => page.evaluate(() => window.flowgate.snapshot());
  await wait(async () => !!(await snap()).control.trafficMonitor);
  if (synthetic)
    await page
      .locator('.brand')
      .evaluate((el) => (el.textContent = 'FlowGate · SYNTHETIC UDP DISPLAY'));
  const monitoring = async (open) => {
    if ((await page.locator('#monitoringMenu').evaluate((e) => e.open)) !== open)
      await page.click('#extendedBadge');
    await wait(
      async () => (await page.locator('#monitoringMenu').evaluate((e) => e.open)) === open,
    );
  };
  const enable = async () => {
    await monitoring(true);
    await page.click('#extendedEnable');
    await page.locator('#confirmation').waitFor({ state: 'visible' });
    assert.equal(await page.locator('#confirmTitle').textContent(), 'Start UDP measurement');
    await page.click('#confirmYes');
  };
  const transitions = [];
  async function checkState(expectedState) {
    await wait(async () => (await snap()).control.trafficMonitor?.state === expectedState);
    const ui = (await snap()).control;
    const authoritative = await api();
    assert.equal(ui.generation, original.generation);
    assert.equal(authoritative.generation, original.generation);
    assert.equal(authoritative.enforcement.state, 'stopped');
    assert.equal(authoritative.traffic_monitor.state, expectedState);
    assert.equal(ui.trafficMonitor.generation, authoritative.traffic_monitor.generation);
    transitions.push({
      state: expectedState,
      generation: ui.trafficMonitor.generation,
      enforcement: authoritative.enforcement.state,
    });
    return ui.trafficMonitor;
  }
  await enable();
  const first = await checkState(expected);
  let fixtureIds = [];
  const beforeStop = new Map();
  const graph = async (id) => {
    const view = await page.evaluate((id) => window.flowgate.graph({ id, seconds: 300 }), id);
    return view.points.filter((p) => p.source === 'udp');
  };
  // The Details preset exposes these totals. Resolve them by header.
  const renderedTotals = [];
  const totals = (id) =>
    page.evaluate((id) => {
      const tr = [...document.querySelectorAll('#rows tr')].find((r) => r.dataset.id === id);
      if (!tr) return null;
      const cells = ['downloaded', 'uploaded'].map(
        (k) => tr.cells[document.querySelector('#headers .col-' + k).cellIndex],
      );
      return cells.every((c) => c.getClientRects().length) ? cells.map((c) => c.textContent) : null;
    }, id);
  const rendered = async (id, available) => {
    const row = (await snap()).observation.activity.rows.find(
      (r) => r.id === id && r.socket.protocol === 'udp',
    );
    if (!row || row.traffic.available !== available) return false;
    const displayed = await totals(id);
    if (!displayed) return false;
    const matches = ['downloaded', 'uploaded'].every(
      (key, index) =>
        displayed[index] ===
        (available ? row.traffic[key] + ' B' + (row.traffic.partial ? ' *' : '') : '—'),
    );
    if (matches)
      renderedTotals.push({
        id,
        available,
        displayed,
        uploaded: row.traffic.uploaded,
        downloaded: row.traffic.downloaded,
      });
    return matches;
  };
  if (expected === 'active') {
    await wait(async () =>
      (await snap()).observation.activity?.rows.some(
        (r) =>
          r.socket.protocol === 'udp' &&
          r.traffic.available &&
          (r.traffic.uploaded > 0 || r.traffic.downloaded > 0),
      ),
    );
    await monitoring(false);
    await page.selectOption('#columnPreset', 'details');
    await page.click('#settingsMenu > summary');
    await page.selectOption('#displayUnits', 'B');
    await page.click('#settingsMenu > summary');
    // The select backing the chart source is hidden. Use the exposed menu.
    const menu = page.locator('#trafficGraph .pane-menu');
    await menu.locator('summary').click();
    const item = menu.getByRole('menuitemradio', { name: 'UDP API-reported bytes' });
    await item.click();
    await menu.locator('summary').click();
    assert.equal(await item.getAttribute('aria-checked'), 'true');
    await menu.locator('summary').click();
    await wait(async () => (await page.locator('#activitySource').inputValue()) === 'udp');
    await page.click('#expand');
    if (receiverFile) {
      // Receiver counts are cumulative since fixture start; the collector counts from attachment.
      // Within one collector generation, receiver minus displayed bytes must therefore stay
      // constant per socket: require two such samples with traffic in between. receiver.json
      // updates slightly before Activity, so lagging samples are kept but cannot match.
      let match;
      const seen = new Map();
      await wait(async () => {
        const states = receiverStates(),
          rows = (await snap()).observation.activity.rows,
          found = [],
          offsets = [],
          totals = [];
        for (const s of states)
          for (const [i, cookie] of s.cookies.entries()) {
            const r = rows.find(
              (r) => r.socket.protocol === 'udp' && r.socket.cookie === String(cookie),
            );
            if (
              !r?.traffic.available ||
              r.traffic.definition !== 'udp-api-reported' ||
              r.traffic.uploaded === undefined ||
              r.traffic.downloaded === undefined
            )
              return false;
            found.push(r);
            offsets.push(
              s.uploaded[i] - r.traffic.uploaded,
              s.downloaded[i] - r.traffic.downloaded,
            );
            totals.push(s.uploaded[i], s.downloaded[i]);
          }
        assert.deepEqual(states.map((s) => s.family).sort(), ['4', '6']);
        assert.equal(new Set(found.map((r) => r.id)).size, 6);
        if (offsets.some((o) => o < 0)) return false;
        const sample = { states, offsets, totals, rows: found };
        const key = offsets.join(','),
          earlier = seen.get(key);
        if (
          earlier &&
          found.every(
            (r, i) =>
              r.id === earlier.rows[i].id &&
              totals[2 * i] + totals[2 * i + 1] > earlier.totals[2 * i] + earlier.totals[2 * i + 1],
          )
        ) {
          match = { first: earlier, second: sample };
          return true;
        }
        if (!earlier) seen.set(key, sample);
        return false;
      });
      match.rows = match.second.rows;
      fixtureIds = match.rows.map((r) => r.id);
      fs.writeFileSync(path.join(run, 'receiver-match.json'), JSON.stringify(match, null, 2));
    } else
      fixtureIds = (await snap()).observation.activity.rows
        .filter((r) => r.socket.protocol === 'udp' && r.traffic.available)
        .map((r) => r.id);
    assert(fixtureIds.length);
    for (const id of fixtureIds) {
      await wait(() => rendered(id, true));
      await wait(async () =>
        (await graph(id)).some((p) => Number.isFinite(p.up) && Number.isFinite(p.down)),
      );
    }
    const selector = await page.evaluate(
      (id) => '#rows tr[data-id="' + CSS.escape(id) + '"]',
      fixtureIds[0],
    );
    await page.locator(selector + ' td.name').click();
    await wait(async () => (await page.locator(selector).getAttribute('aria-selected')) === 'true');
    await wait(async () =>
      (await page.locator('#trafficGraph canvas').getAttribute('aria-label'))?.startsWith(
        'UDP API-reported bytes',
      ),
    );
    await page.screenshot({ path: path.join(run, 'consolidated-udp.png') });
    await page.setViewportSize({ width: 860, height: 600 });
    await page.screenshot({ path: path.join(run, 'consolidated-udp-narrow.png') });
    await page.setViewportSize({ width: 1480, height: 896 });
    await page.mouse.move(10, 10);
    await page.waitForFunction(() => {
      const area = document.querySelector('#tree').parentElement.getBoundingClientRect();
      return ['downloaded', 'uploaded'].every((key) => {
        const cell = document.querySelector('#headers .col-' + key).getBoundingClientRect();
        return cell.width > 0 && cell.left >= area.left && cell.right <= area.right;
      });
    });
    await page.screenshot({ path: path.join(run, 'udp-totals.png') });
  } else {
    assert(first.reason_code);
    assert.equal((await api()).traffic_monitor.reason_code, first.reason_code);
    await monitoring(true);
    await wait(async () =>
      (await page.locator('#extendedStatus').innerText()).includes(first.reason_code),
    );
    fs.writeFileSync(path.join(run, 'attachment-blocker.json'), JSON.stringify(first, null, 2));
    await page.screenshot({ path: path.join(run, 'attachment-blocker.png') });
    await page.setViewportSize({ width: 860, height: 600 });
    await page.screenshot({ path: path.join(run, 'attachment-blocker-narrow.png') });
    await page.setViewportSize({ width: 1280, height: 896 });
  }
  for (const id of fixtureIds) beforeStop.set(id, await graph(id));
  await monitoring(true);
  await wait(() => page.locator('#extendedStop').isEnabled());
  await page.click('#extendedStop');
  await page.locator('#confirmation').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#confirmTitle').textContent(), 'Stop UDP measurement');
  assert.match(
    await page.locator('#confirmText').textContent(),
    /live UDP rates will become unavailable/,
  );
  await page.click('#confirmNo');
  assert.equal((await checkState(expected)).generation, first.generation);
  await monitoring(true);
  await page.click('#extendedStop');
  await page.click('#confirmYes');
  await checkState('disabled');
  await wait(async () => {
    const rows = (await snap()).observation.activity?.rows || [];
    return (
      rows.some((r) => r.socket.protocol === 'tcp' && r.traffic.available) &&
      rows.some((r) => r.socket.protocol === 'udp') &&
      rows.filter((r) => r.socket.protocol === 'udp').every((r) => !r.traffic.available)
    );
  });
  // After Stop, require a visible unknown value and a break in the measured trace.
  for (const id of fixtureIds) {
    await monitoring(false);
    await wait(() => rendered(id, false));
    await wait(async () => {
      const last = (await graph(id)).at(-1);
      return last?.breakBefore && last.up === undefined && last.down === undefined;
    });
  }
  if (expected === 'active') {
    await page.screenshot({ path: path.join(run, 'udp-stopped.png') });
    await enable();
    const restarted = await checkState('active');
    assert(first.generation && restarted.generation);
    assert.notEqual(restarted.generation, first.generation);
    // The restarted collector must resume on the same live sockets without a rate spike.
    const restart = {};
    for (const id of fixtureIds) {
      await wait(() => rendered(id, true));
      // Graph history can trim old samples, so use the last observed timestamp.
      const stopAt = Math.max(...beforeStop.get(id).map((p) => p.at)),
        old = beforeStop
          .get(id)
          .filter((p) => p.up !== undefined)
          .map((p) => p.up + p.down);
      // A final old-generation sample may land between the snapshot and Stop, so locate
      // the gap itself and require restarted samples after it.
      let after, gap, resumed;
      try {
        await wait(async () => {
          after = (await graph(id)).filter((p) => p.at > stopAt);
          gap = after.findIndex((p) => p.up === undefined && p.down === undefined);
          resumed = gap < 0 ? [] : after.slice(gap).filter((p) => p.up !== undefined);
          return resumed.length >= 2;
        });
      } finally {
        restart[id] = { stopAt, after };
        fs.writeFileSync(path.join(run, 'restart-graph.json'), JSON.stringify(restart, null, 2));
      }
      assert(after[gap].breakBefore, 'UDP gap point does not break the trace');
      const peak = Math.max(...resumed.map((p) => p.up + p.down));
      assert(peak <= 4 * Math.max(0, ...old) + 65536, `Restart rate spike ${peak} vs ${old}`);
      restart[id] = {
        priorPeak: Math.max(0, ...old),
        restartedPeak: peak,
        gapPoints: after.slice(gap).findIndex((p) => p.up !== undefined),
        after,
      };
    }
    fs.writeFileSync(path.join(run, 'restart-graph.json'), JSON.stringify(restart, null, 2));
  }
  const before = await api();
  assert.equal(before.generation, original.generation);
  assert.equal(before.traffic_monitor.state, expected === 'active' ? 'active' : 'disabled');
  assert.equal(before.traffic_monitor.generation, transitions.at(-1).generation);
  await app.evaluate(({ app }) => app.exit());
  await app.close().catch(() => {});
  app = undefined;
  const after = await api();
  assert.equal(after.generation, before.generation);
  assert.equal(after.traffic_monitor.generation, before.traffic_monitor.generation);
  assert.equal(after.traffic_monitor.state, before.traffic_monitor.state);
  assert.equal(after.enforcement.state, 'stopped');
  const ro = await dashboard(true);
  await wait(() =>
    ro.evaluate(async (wanted) => {
      const status = await window.flowgate.extendedState();
      return status.mode === 'daemon' && status.state === wanted;
    }, after.traffic_monitor.state),
  );
  const state = await ro.evaluate(() => window.flowgate.extendedState());
  assert.equal(state.state, after.traffic_monitor.state);
  assert.equal(state.canControl, false);
  assert.equal(state.canEnable, false);
  assert.equal(state.canStop, false);
  await ro.click('#extendedBadge');
  await wait(async () =>
    (await ro.locator('#extendedStatus').innerText()).includes('Collector control: read-only'),
  );
  for (const [id, op] of [
    ['extendedEnable', 'enable'],
    ['extendedStop', 'stop'],
  ]) {
    const button = ro.locator('#' + id);
    assert((await button.isVisible()) && (await button.isDisabled()));
    await assert.rejects(
      ro.evaluate((action) => window.flowgate.extended(action), op),
      /unavailable, unauthorized or pending/,
    );
  }
  const afterDenial = await api();
  assert.equal(afterDenial.generation, before.generation);
  assert.equal(afterDenial.enforcement.state, 'stopped');
  assert.equal(afterDenial.traffic_monitor.generation, before.traffic_monitor.generation);
  assert.equal(afterDenial.traffic_monitor.state, before.traffic_monitor.state);
  await ro.screenshot({ path: path.join(run, 'read-only.png') });
  fs.writeFileSync(
    path.join(run, 'result.json'),
    JSON.stringify(
      {
        expected,
        synthetic,
        daemonGeneration: after.generation,
        build: after.build,
        first,
        fixtureIds,
        surfaces,
        renderedTotals,
        transitions,
        collector: after.traffic_monitor,
        readOnly: state,
        independentDaemonSurvived: true,
      },
      null,
      2,
    ),
  );
  console.log(
    `PASS ${synthetic ? 'synthetic replies on sandboxed Wayland' : 'sandboxed Wayland with an isolated daemon'} · ${expected} path, Stop, TCP continuity, read-only denial and daemon survival. ${run}`,
  );
} catch (e) {
  console.error('Original failure', e);
  const current = app?.windows().find((w) => w.url() === mainURL);
  if (current) {
    await current.screenshot({ path: path.join(run, 'failure.png') }).catch(() => {});
    console.error(
      await current
        .locator('body')
        .innerText()
        .catch(() => 'No Activity document'),
    );
  }
  throw e;
} finally {
  if (app) {
    await app.evaluate(({ app }) => app.exit()).catch(() => {});
    await app.close().catch(() => {});
  }
  if (old) fs.writeFileSync(prefs, old);
  else fs.rmSync(prefs, { force: true });
}
