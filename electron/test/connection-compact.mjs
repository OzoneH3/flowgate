// Labelled synthetic presentation/state checks. Not native receiver/enforcement evidence.
import { _electron } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import assert from 'node:assert/strict';
import { resizeDashboard, waylandDashboard } from './wayland-window.mjs';
const root = path.resolve(import.meta.dirname, '../..');
const run = fs.mkdtempSync(path.join(root, '.workspace/connection-compact-'));
const client = process.env.APP_PATH || path.join(run, 'electron');
if (!process.env.APP_PATH) {
  fs.cpSync(path.join(root, 'electron/dist'), path.join(client, 'dist'), { recursive: true });
  fs.copyFileSync(path.join(root, 'electron/package.json'), path.join(client, 'package.json'));
}
const endpoint = path.join(run, 'api');
let direction = 'incoming',
  disconnected = false,
  resolved = false,
  mutations = 0;
const appIdentity = {
  key: 'fixture',
  kind: 'native',
  revision: 'r',
  name: 'SYNTHETIC dedicated app',
  executable: '/synthetic/fixture',
  display_name: 'SYNTHETIC dedicated app',
};
const deadline = new Date(Date.now() + 120000).toISOString();
const firstSeen = new Date().toISOString();
const remote = (id) => (id === 'first' ? '2001:db8::2' : '2001:db8::3');
const event = (id) => ({
  id,
  state: resolved ? 'expired' : 'awaiting-decision',
  ask_rule: { id: 'application-ask', version: 1 },
  reason: 'SYNTHETIC presentation fixture',
  deadline,
  first_seen: firstSeen,
  flow: {
    direction,
    protocol: 'udp',
    local: '[2001:db8::1]:44001',
    remote: `[${remote(id)}]:50000`,
    network_scope: {
      state: 'known',
      zone: direction === 'incoming' ? 'local' : 'internet',
      revision: 'r',
      source: 'synthetic',
      reason: 'SYNTHETIC configured zone',
    },
  },
  attribution: {
    status: 'directly-associated',
    visibility_complete: true,
    application: appIdentity,
    permission_target: {
      kind: 'application',
      label: appIdentity.name,
      once: 'This UDP flow.',
      remember: 'This application',
      key_basis: 'verified executable',
    },
    owners: [
      {
        pid: 44,
        uid: 1000,
        application: appIdentity,
        start_ticks: '7',
        executable: appIdentity.executable,
      },
    ],
  },
  remembered_filter: {
    application: appIdentity.key,
    revision: appIdentity.revision,
    uid: 1000,
    direction,
    protocol: 'udp',
    remote_address: remote(id),
    ...(direction === 'incoming' ? { local_port: 44001 } : { remote_port: 50000 }),
  },
  decision_effects: {
    once_scope: 'This app version, account and UDP flow.',
    once_window_seconds: 47,
    allow_once: direction === 'outgoing' ? 'discard_future_only' : 'recheck',
    block_once: direction === 'incoming' ? 'discard_may_reprompt' : 'discard',
    allow_remember: 'recheck',
    block_remember: 'discard',
  },
  scope_previews: {
    once: 'This UDP flow.',
    application: 'This application for one hour.',
    persistent: 'This application. Any network.',
  },
});
const server = net.createServer((s) =>
  s.once('data', (raw) => {
    if (disconnected) {
      s.destroy();
      return;
    }
    const req = JSON.parse(raw);
    if (req.operation === 'decision-preview') {
      const current = event(req.id);
      s.end(
        JSON.stringify({
          version: 1,
          generation: 'synthetic',
          server_time: new Date().toISOString(),
          mode: 'isolated-lab',
          read_only: false,
          decision_preview: {
            ...req,
            event_id: req.id,
            token: 'preview-' + req.action,
            expires_at: new Date(Date.now() + 30000).toISOString(),
            connection_network: current.flow.network_scope,
            scope_preview: current.scope_previews[req.scope],
            summary: 'This application. Any network.',
            rule: {
              id: 'preview',
              version: 1,
              action: req.action,
              created: firstSeen,
              expires: '0001-01-01T00:00:00Z',
              filter: {
                ...current.remembered_filter,
                protocol: req.remember.protocol ? 'udp' : '*',
                remote_address: req.remember.address ? remote(req.id) : '*',
                local_port: req.remember.port && direction === 'incoming' ? 44001 : 0,
                remote_port: req.remember.port && direction === 'outgoing' ? 50000 : 0,
              },
            },
          },
        }) + '\n',
      );
      return;
    }
    if (!['list', 'policy-view'].includes(req.operation)) mutations++;
    s.end(
      JSON.stringify({
        version: 1,
        generation: 'synthetic',
        mode: 'isolated-lab',
        capabilities: ['decision-remember-fields-v1', 'network-zone-policy-v1'],
        network_zones: {
          model: 'configured-prefix-v1',
          revision: 'r',
          local_prefixes: [],
          internet_prefixes: [],
          reason: 'Synthetic',
        },
        read_only: false,
        server_time: new Date().toISOString(),
        permissions: {
          role: 'administrator',
          policy_scope: 'machine',
          observation_scope: 'machine',
          can_manage_rules: true,
          can_manage_machine_rules: true,
          can_decide: true,
        },
        queue_health: {
          state: 'pressure',
          sampled_at: new Date().toISOString(),
          counter_units: { retained_deadline_rejections: 'packets' },
          sessions: [
            {
              generation: 'a'.repeat(32),
              queue: 101,
              direction: 'both',
              started_at: firstSeen,
              last_issue_at: firstSeen,
              counters: { retained_deadline_rejections: '2' },
              recent_counters: { retained_deadline_rejections: '2' },
              gauges: {},
              saturated: false,
            },
          ],
        },
        events: [event('first'), event('second')],
        rules: [],
        activity: {
          sequence: 1,
          collected: new Date().toISOString(),
          complete: true,
          processes: {},
          rows: [],
        },
      }) + '\n',
    );
  }),
);
await new Promise((r) => server.listen(endpoint, r));
let app, page;
try {
  app = await _electron.launch({
    chromiumSandbox: true,
    args: ['--ozone-platform=wayland', client, '--observer', endpoint, '--control', endpoint],
    env: {
      ...process.env,
      XDG_CONFIG_HOME: path.join(run, 'config'),
      FLOWGATE_INSTALLED: '0',
      XDG_CACHE_HOME: path.join(run, 'cache'),
    },
  });
  page = process.env.BASELINE ? await app.firstWindow() : await waylandDashboard(app);
  if (!process.env.BASELINE) await resizeDashboard(app, page, 800, 550);
  await page.click('#requestsTab');
  await page.locator('#requestRows tr').first().waitFor();
  await page.locator('#requestRows tr').first().click();
  let prompt;
  if (process.env.BASELINE) {
    const opened = app.waitForEvent('window');
    await page.locator('.open-prompt').click();
    prompt = await opened;
  } else {
    for (let i = 0; i < 100 && !prompt; i++) {
      prompt = app
        .windows()
        .find((w) => w.url() && new URL(w.url()).searchParams.get('request') === 'first');
      if (!prompt) await new Promise((r) => setTimeout(r, 50));
    }
    assert(prompt, 'Automatic independent prompt appeared');
  }
  await prompt.locator(process.env.BASELINE ? '#allow' : '#allowForAWhile').waitFor();
  if (!process.env.BASELINE) {
    await prompt.waitForFunction(() => document.getElementById('allowForAWhile')?.disabled === false);
  }
  const placement = await app.evaluate(({ BrowserWindow, screen }) => ({
    workArea: screen.getPrimaryDisplay().workArea,
    prompt: BrowserWindow.getAllWindows()
      .filter((w) => w.webContents.getURL().includes('?request='))
      .map((w) => ({ bounds: w.getBounds(), parent: !!w.getParentWindow() })),
  }));
  fs.writeFileSync(path.join(run, 'placement.json'), JSON.stringify(placement, null, 2));

  await prompt.screenshot({ path: path.join(run, 'incoming.png') });
  if (process.env.BASELINE) {
    console.log('BASELINE', run);
  } else {
    prompt.setDefaultTimeout(7500);
    const details = prompt.locator('#requestDetails');
    const rule = prompt.locator('details[data-section="rule"]');
    const scope = prompt.locator('#rememberPanel input[data-field="address"]');
    const enabled = () =>
      prompt.waitForFunction(() => document.querySelector('#decisionActions button:not([hidden]):enabled'));
    const disabled = () =>
      prompt.waitForFunction(() =>
        ['allow', 'block', 'allowForAWhile', 'blockForAWhile'].every(
          (id) => document.getElementById(id)?.disabled,
        ),
      );
    await enabled();
    assert.equal(await page.locator('#queueHealth').innerText(), 'Held packets expired');
    const pane = page.locator('.request-list .table-scroll');
    assert(
      await pane.evaluate((el) => el.scrollWidth <= el.clientWidth),
      'the compact queue needs horizontal scrolling',
    );
    assert.equal(await page.locator('#requestRows tr').count(), 2);
    await page.locator('#requestRows tr').last().click({ trial: true });
    assert.equal(await page.locator('#block').innerText(), 'Block once');
    assert(await prompt.locator('#block').isHidden());
    assert.equal(await prompt.locator('#blockForAWhile').innerText(), 'Block once');
    for (const window of [page, prompt]) {
      assert(await window.locator('#udpOnceNote').isHidden());
      assert.match(await window.locator('#decisionWarning').innerText(), /held packets only/);
      await window.locator('#detailsToggle').click();
      const once = await window.locator('#udpOnceNote').innerText();
      assert.match(once, /47 s .*may proceed after checks/);
      assert.match(once, /Held packets only.*may prompt again/);
    }
    await page.screenshot({ path: path.join(run, 'dashboard.png') });
    await prompt.locator('#requestApplication').focus();
    await prompt.keyboard.press('Enter');
    await prompt.keyboard.press('Enter');
    assert.equal(mutations, 0);
    assert.match(await details.innerText(), /Local Network/);
    const duration = prompt.locator('#decisionDuration');
    await duration.selectOption('remember');
    assert.equal(await prompt.locator('#block').innerText(), 'Block always');
    assert(await rule.evaluate(el => el.open));
    assert(await scope.isChecked());
    await scope.uncheck();
    await scope.check();
    await enabled();
    assert(await scope.isChecked());
    assert.match(await prompt.locator('#scopePreview').innerText(), /Any network/);
    await scope.focus();
    await new Promise((r) => setTimeout(r, 1100));
    assert(await scope.evaluate((n) => document.activeElement === n));
    assert(await rule.evaluate((n) => n.open));
    resolved = true;
    await disabled();
    assert(await rule.evaluate((n) => n.open));
    resolved = false;
    direction = 'outgoing';
    await enabled();
    assert.equal(await duration.inputValue(), 'once');
    if (await prompt.locator('#requestMore').isHidden()) await prompt.locator('#detailsToggle').click();
    assert.match(await details.textContent(), /This program → remote peer/);
    assert.match(
      await prompt.locator('#udpOnceNote').innerText(),
      /47 s .*Future sends only.*must retry/,
    );
    await prompt.screenshot({ path: path.join(run, 'outgoing.png') });
    await prompt.setViewportSize({ width: 480, height: 500 });
    for (const id of ['allowForAWhile', 'blockForAWhile', 'decisionDuration']) {
      await prompt.locator('#' + id).click({ trial: true });
    }
    await duration.selectOption('remember');
    await enabled();
    for (const id of ['allow', 'block']) await prompt.locator('#' + id).click({ trial: true });
    await prompt.screenshot({ path: path.join(run, 'narrow.png') });
    disconnected = true;
    await disabled();
    assert.match(await prompt.locator('#requestDetails').innerText(), /SYNTHETIC dedicated app/);
    await prompt.keyboard.press('Escape').catch((error) => {
      if (!prompt.isClosed()) throw error;
    });
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(mutations, 0);
    console.log('PASS synthetic focus/expiry/disconnect/no Enter decisions', run);
  }
} catch (error) {
  console.log('FAIL', run);
  if (page) await page.screenshot({ path: path.join(run, 'failure.png') });
  throw error;
} finally {
  if (app) await app.close();
  server.close();
}
