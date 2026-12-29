// Run node test/process-session-wayland.mjs after an Electron build in a private Wayland desktop.
// Set FLOWGATE_SESSION_SCALE to 125 for increased popup scale and a compact dashboard.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { _electron } from 'playwright-core';
import { waylandDashboard } from './wayland-window.mjs';

const root = path.resolve(import.meta.dirname, '../..');
const run = await fs.mkdtemp(path.join(root, '.workspace/sess-'));
const client = path.join(run, 'electron'), api = path.join(run, 'api'), obs = path.join(run, 'obs');
const scale = Number(process.env.FLOWGATE_SESSION_SCALE || 100);
const preferences = path.join(run, 'build/desktop-session');
await fs.mkdir(preferences, { recursive: true });
await fs.writeFile(path.join(preferences, 'electron-preferences.json'), JSON.stringify({
  width: scale > 100 ? 900 : 1200, height: scale > 100 ? 640 : 900, ui: { promptScale: scale },
}));
await fs.cp(path.join(root, 'electron/dist'), path.join(client, 'dist'), { recursive: true });
await fs.copyFile(path.join(root, 'electron/package.json'), path.join(client, 'package.json'));
console.log('Native process permission fixture', run, 'scale', scale);
const hex = n => n.toString(16).padStart(32, '0');
const application = { key: 'synthetic', name: 'Synthetic client', kind: 'native', revision: 'r1', executable: '/fixture/client' };
const owner = { id: 'p', pid: 4281, uid: 49001, start_ticks: '101', application, executable: application.executable };
let events = [], permissions = [], generation = 'first', revision = 'network-1', sequence = 0, token = 0;
const submitted = [], revoked = [], previews = new Map(), delayed = [], extra = [];
let offline = false, fault = '', validity = 30000;
function request(n, outgoing = true) {
  const once = 'Only this held connection.';
  const direction = outgoing ? 'outgoing' : 'incoming', protocol = outgoing ? 'tcp' : 'udp';
  const network_scope = { state: 'known', zone: 'internet', revision, source: 'fixture', reason: 'Synthetic' };
  const id = hex(n);
  return {
    id, state: 'awaiting-decision', process_session: 'process',
    deadline: new Date(Date.now() + 180000).toISOString(), first_seen: new Date().toISOString(),
    flow: { direction, protocol, local: '192.0.2.1:50123', remote: '198.51.100.27:443', network_scope },
    attribution: { status: 'directly-associated', visibility_complete: true, owners: [owner], application,
      permission_target: { kind: 'application', label: application.name, once, remember: 'This application',
        key_basis: 'verified executable' } },
    scope_previews: { once, application: 'This application for one hour.', persistent: 'This application.' },
  };
}

function answer(q, observer) {
  const now = new Date().toISOString();
  const base = { version: 1, generation, server_time: now, mode: observer ? 'host-monitor' : 'isolated-lab', read_only: observer };
  if (q.operation === 'list') {
    if (observer) return { ...base, activity: {
      sequence: ++sequence, collected: now, complete: true, processes: { p: owner },
      rows: [{ id: 'socket', owners: ['p'], state: 'Established', direction: 'outgoing',
        socket: { protocol: 'tcp', local: '192.0.2.1:50123', remote: '198.51.100.27:443', uid: owner.uid, state: 1 },
        traffic: { available: false, reason: 'Synthetic' } }],
    }};
    return { ...base, process_session_capability: 'process-session-v1', process_sessions: permissions,
      permissions: { role: 'administrator', policy_scope: 'machine', observation_scope: 'machine',
        can_manage_rules: true, can_manage_machine_rules: true, can_decide: true },
      capabilities: ['decision-for-a-while-v1', 'decision-for-a-while-durations-v1', 'decision-remember-fields-v1'],
      for_a_while_durations: [15, 60, 3600], events, rules: [] };
  }
  assert.equal(q.generation, generation);
  if (q.operation === 'process-session-revoke') {
    revoked.push(q);
    assert.deepEqual(q, { version: 1, generation, operation: 'process-session-revoke', id: permissions[0].id });
    if (fault === 'lost-revoke') return;
    permissions = [];
    return { ...base, revoked_session_id: q.id };
  }
  if (q.operation === 'process-session-preview') {
    const event = events.find(e => e.id === q.id);
    assert(event);
    const { direction, protocol } = event.flow;
    const permission = {
      id: hex(100 + ++token), event_id: q.id, action: q.action, direction, protocol, application: application.key,
      application_name: application.name, executable: application.executable, revision: application.revision,
      kind: application.kind, pid: owner.pid, start: owner.start_ticks, uid: owner.uid,
      local_address: '192.0.2.1', remote_address: q.session_match.address === 'any' ? '*' : '198.51.100.27',
      service_port: q.session_match.port === 'any' ? 0 : direction === 'outgoing' ? 443 : 50123,
      network_zone: 'internet', network_revision: revision, interface_index: 3, rule: 'default-ask',
      lifetime: 'process',
    };
    if (fault === 'wrong-target' && q.action === 'allow') permission.pid++;
    // Use the full daemon description (newSession) for real-world wrapping.
    const remote = permission.remote_address === '*' ? 'any remote address' : 'remote ' + permission.remote_address;
    const service = permission.service_port ? 'service port ' + permission.service_port : 'any service port';
    permission.description = [
      q.action, direction, protocol, 'for PID', permission.pid, 'until this process exits, local',
      permission.local_address + ',', remote + ',', service + ',', permission.network_zone,
      'network on interface ' + permission.interface_index + '.',
      'Covers matching pending and new requests under the same Ask policy. Configured rules take precedence.',
      'Ends on identity loss, policy or network reset, revocation or daemon restart.',
    ].join(' ');
    const preview = { permission, token: hex(token).padStart(64, '0'), matching: 1,
      expires_at: new Date(Date.now() + validity).toISOString() };
    previews.set(preview.token, { request: q, permission });
    return { ...base, process_session_preview: preview };
  }
  if (q.operation === 'process-session-confirm') {
    const { request, permission } = previews.get(q.preview_token);
    assert.deepEqual(q, { ...request, operation: 'process-session-confirm', preview_token: q.preview_token });
    submitted.push(q);
    if (fault === 'policy') return { ...base, error: 'Policy changed. Review again.', error_code: 'stale_decision' };
    permissions = [permission];
    events = [];
    return { ...base, process_session: permission,
      settled: [{ id: q.id, state: q.action === 'allow' ? 'allowed' : 'blocked', rule: 'session:' + permission.id }] };
  }
  extra.push(q.operation);
  return { ...base, error: 'Unexpected operation' };
}

async function listen(endpoint) {
  const server = net.createServer(socket => {
    let line = '';
    socket.on('error', () => socket.destroy());
    socket.on('data', data => {
      line += data;
      if (!line.includes('\n')) return;
      if (offline && endpoint === api) return socket.destroy();
      const q = JSON.parse(line);
      const response = answer(q, endpoint === obs);
      if (!response) return socket.destroy();
      const send = () => socket.end(JSON.stringify(response) + '\n');
      if (fault === 'delay' && response.process_session_preview) delayed.push(send);
      else send();
    });
  });
  await new Promise(resolve => server.listen(endpoint, resolve));
  return server;
}
const servers = [await listen(api), await listen(obs)];
let app, main, popup, initial;
const placements = [];
const wait = async (condition, label) => {
  const until = Date.now() + 9000;
  while (Date.now() < until) {
    if (await condition()) return;
    await sleep(50);
  }
  throw Error('Timed out waiting for ' + label);
};
async function capture(page, name) {
  // Native capturePage returns the last composited frame.
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const win = await app.browserWindow(page);
  const bytes = await win.evaluate(async w => (await w.capturePage()).toPNG().toString('base64'));
  await fs.writeFile(path.join(run, name + '.png'), Buffer.from(bytes, 'base64'));
  await win.dispose();
}
async function offer(n, outgoing = true) {
  events = [request(n, outgoing)];
  await wait(() => {
    popup = app.windows().find(p => p.url() && new URL(p.url()).searchParams.get('request') === hex(n));
    return popup;
  }, 'popup ' + n);
  popup.setDefaultTimeout(8000);
  await popup.locator('#decisionDuration option[value="session"]').waitFor({ state: 'attached' });
  const duration = popup.locator('#decisionDuration');
  if (n === 1) {
    for (const choice of ['once', '60', '3600']) {
      await duration.selectOption(choice);
      await popup.locator('#allowForAWhile').waitFor();
      assert.equal(await duration.inputValue(), choice);
      assert(await popup.locator('#sessionFields').isHidden());
      await checkPlacement(choice);
      if (choice !== '3600') await capture(popup, choice === 'once' ? 'once' : 'temporary');
    }
  }
  await duration.selectOption('session');
}
async function ready(page = popup) {
  await page.waitForFunction(() => ['allow', 'block'].every(id => {
    const button = document.getElementById(id);
    return button && !button.disabled;
  }));
  const summary = page.locator('#decisionScopeSummary');
  assert(await summary.isVisible());
  assert(await summary.evaluate(el => el.scrollWidth <= el.clientWidth + 1 && el.scrollHeight <= el.clientHeight + 1),
    'complete scope summary must fit before submission');
  const duration = page.locator('#decisionDuration');
  assert(await duration.isVisible());
  assert.equal(await duration.evaluate(s => s.selectedOptions[0].textContent), 'Until this process exits');
  for (const id of ['allow', 'block']) {
    const button = page.locator('#' + id);
    assert(await button.isVisible());
    assert.match(await button.innerText(), /until exit/i);
    assert(await button.evaluate(el => el.scrollWidth <= el.clientWidth + 1 && el.scrollHeight <= el.clientHeight + 1),
      'session action labels must fit');
  }
  console.log('Scope', await summary.innerText());
}
async function checkPlacement(stage) {
  const result = await popup.evaluate(() => {
    const positions = ['allow', 'block'].map(id => {
      const visible = [id, id + 'ForAWhile'].map(key => document.getElementById(key))
        .filter(el => el?.getClientRects().length);
      if (visible.length !== 1) throw Error('Expected one visible ' + id + ' button');
      const r = visible[0].getBoundingClientRect();
      return [r.left, r.top, r.right, r.bottom];
    });
    for (const id of ['decisionDuration', 'decisionScopeSummary']) {
      const r = document.getElementById(id).getBoundingClientRect();
      positions.push([r.left, r.top, r.right, r.bottom]);
    }
    return { width: innerWidth, height: innerHeight, positions };
  });
  for (const [left, top, right, bottom] of result.positions)
    assert(left >= 0 && top >= 0 && right > left && bottom > top && right <= result.width + 1 && bottom <= result.height + 1, JSON.stringify(result));
  initial ??= result;
  assert.equal(result.width, 560 * scale / 100);
  assert.deepEqual(result, initial, 'Stable permission window and button positions at ' + stage);
  placements.push({ stage, ...result });
}

const selectorTops = () => popup.locator('#popupScope #sessionFields select').evaluateAll(fields =>
  fields.map(field => Math.round(field.getBoundingClientRect().top)));

async function checkScope(direction, address = 'current', port = 'current') {
  assert(await popup.locator('#requestMore').isHidden(), 'Scope editing must not require Details');
  const scope = popup.locator('#popupScope #sessionFields');
  assert(await scope.isVisible(), 'Both selectors must be on the main popup');
  assert.equal(await popup.locator('#requestMore #sessionFields').count(), 0);
  const outgoing = direction === 'outgoing';
  const labels = await scope.innerText();
  assert.match(labels, outgoing ? /Outgoing TCP/i : /Incoming UDP/i);
  assert.match(labels, outgoing ? /Remote port/i : /Local port/i);
  assert.match(labels, /4281/);
  assert.match(labels, /Internet/i);
  for (const [name, value] of [['Address', address], ['Port', port]]) {
    const select = scope.locator('select#session' + name);
    assert(await select.isVisible() && await select.isEnabled());
    assert.equal(await select.inputValue(), value);
    const current = name === 'Address' ? '198.51.100.27' : outgoing ? '443' : '50123';
    assert((await select.locator('option[value="current"]').textContent()).includes(current));
    assert(await select.evaluate(el => {
      const r = el.getBoundingClientRect();
      return r.top >= 0 && r.left >= 0 && r.right <= innerWidth && r.bottom <= innerHeight &&
        document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) === el;
    }), 'Unobstructed ' + name + ' selector on the primary popup');
  }
  await checkPlacement([direction, address, port].join(' / '));
}
try {
  app = await _electron.launch({
    chromiumSandbox: true, args: ['--ozone-platform=wayland', client, '--show', '--observer', obs, '--control', api],
    env: { ...process.env, XDG_CONFIG_HOME: path.join(run, 'config'), XDG_CACHE_HOME: path.join(run, 'cache'),
      FLOWGATE_INSTALLED: '0' },
  });
  main = await waylandDashboard(app);
  // Keep the host identity out of fixture screenshots.
  await app.evaluate(({ ipcMain }) => {
    ipcMain.removeHandler('host:identity');
    ipcMain.handle('host:identity', () => 'desktop@workstation');
  });
  await main.reload();
  main.setDefaultTimeout(8000);
  await main.waitForFunction(() => document.getElementById('rows')?.textContent.includes('desktop@workstation'));
  await main.locator('#requestsTab').click();
  const listing = main.locator('#sessionRows details');
  validity = 1800;
  await offer(1);
  await ready();
  assert.match(await popup.locator('#decisionScopeSummary').innerText(), /4281.*443/);
  await checkScope('outgoing');
  const reviewedPosition = await selectorTops();
  console.log('Initial', initial, 'selector positions', reviewedPosition);
  const allow = popup.locator('#allow');
  const first = await allow.boundingBox();
  await popup.mouse.move(first.x + 14, first.y + 10);
  await popup.mouse.down();
  await popup.waitForFunction(() => document.getElementById('allow').disabled &&
    !document.getElementById('refreshSessionChoice').hidden);
  await popup.mouse.up();
  assert.match(await popup.locator('#decisionScopeSummary').innerText(), /review expired/i);
  await checkPlacement('expired preview');
  assert.deepEqual(await selectorTops(), reviewedPosition, 'expiry does not shift scope controls');
  await capture(popup, 'expired-review');
  assert.equal(submitted.length, 0, 'expired review cannot submit a press begun before expiry');
  validity = 30000;
  await popup.locator('#refreshSessionChoice').click();
  await ready();
  await checkScope('outgoing');
  const timer = await popup.locator('#promptCountdown').innerText();
  assert.match(timer, /Review.*[0-9]+ s/);
  await popup.waitForFunction(initial => {
    const current = document.getElementById('promptCountdown').innerText;
    return current.includes('Review') && Number(current.match(/[0-9]+/)?.[0]) < initial;
  }, Number(timer.match(/[0-9]+/)[0]));
  const outgoing = await popup.locator('#sessionDescription').textContent();
  assert.match(outgoing, /Outgoing TCP.*198[.]51[.]100[.]27.*443/);
  assert.doesNotMatch(outgoing, /(?:allow|block) outgoing/i);
  await capture(popup, 'allow-review');
  const service = popup.locator('#sessionPort');
  const previousReviews = new Set(previews.keys());
  await service.press('End');
  await ready();
  await checkScope('outgoing', 'current', 'any');
  assert.match(await popup.locator('#sessionDescription').textContent(), /Any remote port/);
  await capture(popup, 'outgoing-any-port');
  await service.press('Home');
  await ready();
  await checkScope('outgoing');
  assert.equal(submitted.length, 0);
  await popup.locator('#allow').click();
  await listing.waitFor();
  assert.equal(submitted.length, 1);
  assert.equal(submitted[0].action, 'allow');
  assert(!previousReviews.has(submitted[0].preview_token),
    'returning to the original port must require a fresh review');
  assert.deepEqual(submitted[0].session_match, { address: 'current', port: 'current' });
  await capture(main, 'inventory-summary');
  await listing.locator('summary').click();
  assert.match(await listing.innerText(), /Allow.*Synthetic client.*Remote 198.51.100.27.*remote port 443/);
  await listing.locator('button').scrollIntoViewIfNeeded();
  await capture(main, 'inventory');
  await main.locator('#activityTab').click();
  await main.locator('#rows tr[data-id^="app:synthetic"] .row-name-text').click();
  await main.locator('#appSessionRows details summary').click();
  await main.locator('#appSessionRows button').scrollIntoViewIfNeeded();
  await capture(main, 'inspector');
  await main.locator('#requestsTab').click();
  await listing.locator('button').press('Enter');
  await listing.waitFor({ state: 'detached' });
  await main.waitForFunction(() => /permission ended/i.test(document.getElementById('feedback').innerText));
  assert.equal(revoked.length, 1);
  await capture(main, 'revoked');

  await offer(2, false);
  await ready();
  await checkScope('incoming');
  assert.match(await popup.locator('#sessionDescription').textContent(), /local port 50123/);
  await capture(popup, 'incoming-current');
  await popup.locator('#sessionAddress').selectOption('any');
  await ready();
  await checkScope('incoming', 'any');
  assert.match(await popup.locator('#sessionDescription').textContent(), /Any remote address.*local port 50123/);
  await capture(popup, 'incoming-any-address');
  const editingPosition = await selectorTops();
  fault = 'delay';
  await popup.locator('#sessionPort').selectOption('any');
  await wait(() => delayed.length === 2, 'delayed preview pair');
  assert.deepEqual(await selectorTops(), editingPosition, 'checking a new scope keeps controls in place');
  const block = popup.locator('#block');
  assert(await block.isDisabled());
  const rect = await block.boundingBox();
  await popup.mouse.click(rect.x + 12, rect.y + 8);
  fault = '';
  for (const send of delayed.splice(0)) send();
  await ready();
  assert.equal(submitted.length, 1);
  assert.match(await popup.locator('#decisionScopeSummary').innerText(), /any .*any /i);
  await checkScope('incoming', 'any', 'any');
  await popup.locator('#detailsToggle').click();
  await popup.locator('#requestMore #sessionDescription').waitFor();
  await checkPlacement('Details open');
  const incoming = await popup.locator('#sessionDescription').innerText();
  assert.match(incoming, /Incoming UDP.*Any remote address.*Any local port/);
  assert.doesNotMatch(incoming, /(?:allow|block) incoming/i);
  await capture(popup, 'scope-details');
  await popup.locator('#detailsToggle').click();
  await ready();
  await checkScope('incoming', 'any', 'any');
  await capture(popup, 'block-review');
  await block.click();
  await listing.waitFor();
  assert.equal(submitted.length, 2);
  assert.equal(submitted[1].action, 'block');
  assert.deepEqual(submitted[1].session_match, { address: 'any', port: 'any' });
  assert.match(await listing.innerText(), /Block.*Incoming UDP.*Any remote address.*Any local port/);
  permissions = []; // Process exit removes it from the next list.
  await listing.waitFor({ state: 'detached' });
  assert.equal(revoked.length, 1);

  const previous = token;
  fault = 'wrong-target';
  await offer(3);
  await wait(() => token >= previous + 2, 'invalid preview pair');
  await popup.waitForFunction(() => /changed|expired/i.test(document.getElementById('decisionScopeSummary').innerText));
  assert(await popup.locator('#allow').isDisabled());
  assert(await popup.locator('#block').isDisabled());
  await checkPlacement('invalid preview');
  await capture(popup, 'preview-rejected');
  fault = 'policy';
  await popup.locator('#detailsToggle').click();
  await popup.locator('#sessionRefresh').click();
  await ready();
  await popup.locator('#detailsToggle').click();
  await popup.locator('#allow').click();
  await wait(() => submitted.length === 3, 'policy rejection');
  assert.equal(permissions.length, 0);
  await popup.waitForFunction(() => document.body.innerText.includes('Policy changed'));
  assert(await popup.locator('#allow').isDisabled());
  await checkPlacement('policy rejection');
  await capture(popup, 'policy-rejected');
  offline = true;
  await main.waitForFunction(() => !document.querySelector('#sessionRows details') &&
    document.getElementById('controlStatus').innerText.toLowerCase().includes('disconnect'));
  generation = 'second';
  revision = 'network-2';
  events = [];
  offline = false;
  fault = '';
  await offer(4);
  await ready();
  await checkScope('outgoing');
  assert.equal(submitted.length, 3);
  await main.locator('#requestRows tr[data-id="' + hex(4) + '"]').click();
  fault = 'delay';
  await main.locator('#decisionDuration').selectOption('session');
  await wait(() => delayed.length === 2, 'delayed preview pair in Pending');
  const control = main.locator('#allow');
  assert(await control.isDisabled());
  // A late insert below the pressed button used to move it up by a row.
  assert.equal(await main.locator('#createRule').count(), 1);
  const bounds = await control.boundingBox();
  await main.mouse.move(bounds.x + 16, bounds.y + 10);
  await main.mouse.down();
  fault = '';
  for (const send of delayed.splice(0)) send();
  await ready(main);
  assert(await main.locator('#sessionFields').isHidden());
  assert.equal(await main.locator('#requestMore #sessionFields').count(), 1);
  assert(await control.isEnabled());
  assert.deepEqual(await control.boundingBox(), bounds, 'Pending button stayed under the pointer');
  await main.mouse.up();
  await sleep(180);
  assert.equal(submitted.length, 3, 'a disabled press cannot submit when enabled before release');
  await capture(main, 'pending-review');
  await main.locator('#block').click();
  await listing.waitFor();
  assert.equal(submitted.at(-1).generation, generation);
  assert.equal(submitted.at(-1).id, hex(4));
  assert.equal(submitted.length, 4);
  fault = 'lost-revoke';
  await listing.locator('summary').click();
  await listing.locator('button').click();
  await main.waitForFunction(() => /unknown|unconfirmed/i.test(document.getElementById('feedback').innerText));
  await listing.waitFor();
  await capture(main, 'revoke-unconfirmed');
  assert.match(await listing.innerText(), /Active.*Block.*Synthetic client/);
  assert.equal(revoked.length, 2, 'lost revocation response never retried automatically');
  offline = true;
  await listing.waitFor({ state: 'detached' });
  assert.equal(revoked.length, 2);
  assert.deepEqual(extra, []);
  console.log('PASS direct process scope, stable placement, Allow and Block, rejection, revoke, exit and reconnect', run);
} catch (error) {
  for (const [name, page] of [['pending', main], ['popup', popup]]) {
    if (!page || page.isClosed()) continue;
    console.log(name, await page.evaluate(() => document.body.innerText.slice(0, 1300)).catch(String));
    await capture(page, name + '-error').catch(() => {});
  }
  throw error;
} finally {
  await fs.writeFile(path.join(run, 'evidence.json'), JSON.stringify({ scale, placements, submitted, revoked, extra }, null, 2));
  await app?.close();
  for (const s of servers) s.close();
}
