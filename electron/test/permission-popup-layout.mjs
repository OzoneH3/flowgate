// After npm run build, run node test/permission-popup-layout.mjs on a display
// with at least 800 × 900 available. All requests use a private fixture socket.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { _electron } from 'playwright-core';

const electronDir = path.resolve(import.meta.dirname, '..');
const workspace = path.resolve(electronDir, '../.workspace');
await fs.mkdir(workspace, { recursive: true });
const run = await fs.mkdtemp(path.join(workspace, 'popup-layout-'));
const client = path.join(run, 'electron');
await fs.mkdir(client);
await fs.cp(path.join(electronDir, 'dist'), path.join(client, 'dist'), { recursive: true });
await fs.copyFile(path.join(electronDir, 'package.json'), path.join(client, 'package.json'));
const endpoint = path.join(run, 'api');
const observer = path.join(run, 'obs');
const config = path.join(run, 'config');
const polish = process.env.FLOWGATE_TEST_POPUP_POLISH;
const grouped = polish === 'grouped' || polish === 'split' ? await import('./permission-grouped.mjs') : undefined;
if (grouped) await grouped.configure(run);
const kwin = (...args) => execFileSync('qdbus6', ['org.kde.KWin', ...args], { encoding: 'utf8', timeout: 2000 }).trim();
// On KWin a gap in the script numbers can make loadScript return the
// number of a script already on D-Bus. Never run another script's path.
// Keep our registrations until this check finishes, then release only ours.
async function withKWinScript(script, name, check) {
  const paths = new Set(kwin().split('\n').filter(path => /^\/Scripting\/Script\d+$/.test(path)));
  const registered = [];
  try {
    for (let i = 0; i <= paths.size; i++) {
      const key = i ? name + '-' + i : name;
      const id = kwin('/Scripting', 'org.kde.kwin.Scripting.loadScript', script, key);
      assert.match(id, /^\d+$/);
      registered.push(key);
      const target = '/Scripting/Script' + id;
      if (paths.has(target)) continue;
      kwin(target, 'org.kde.kwin.Script.run');
      return await check();
    }
    assert.fail('KWin did not create an independent fixture script');
  } finally {
    for (const key of registered.reverse()) kwin('/Scripting', 'org.kde.kwin.Scripting.unloadScript', key);
  }
}
await fs.mkdir(path.join(config, 'flowgate'), { recursive: true });
// Exercise the original base layout with window-specific user overrides.
if (!polish)
  for (const slot of ['theme.css', 'popup-theme.css'])
    await fs.writeFile(path.join(config, 'flowgate', slot), '');
await fs.writeFile(path.join(config, 'flowgate', 'style.css'), ':root { --fixture-user-style: desktop; }');
await fs.writeFile(
  path.join(config, 'flowgate', 'desktop-layout.css'),
  ':root { --fixture-user-style: main; --desktop-toolbar-height: 47px; --desktop-sidebar-width: 300px; }',
);
await fs.writeFile(
  path.join(config, 'flowgate', 'pane.css'),
  ':root { --fixture-user-style: pane; } .detached-heading { height: 44px; min-height: 44px; }',
);
await fs.writeFile(
  path.join(config, 'flowgate', 'permission-popup.css'),
  ':root { --fixture-user-style: permission; }',
);
const zone = {
  state: 'known',
  zone: 'internet',
  revision: 'zones',
  source: 'fixture',
  reason: 'Test network',
};
const generation = 'fixture';
const start = Date.now();
const once = 'Only this held connection.';
const decisions = [];
const deletions = [];
let changeBeforeDelete = true;
const reviewedRules = new Map();
let nextReview = 0;
const delayedPreviews = [];
let reviewLifetime = 30000;
let delayRenewal = false;
let fullReviewSlots = false;
let savedRules = [];
function request(id, name, direction, seconds = 180) {
  const application = {
    name,
    key: id,
    kind: 'native',
    revision: 'rev',
    executable: '/fixture/' + id,
  };
  return {
    id,
    state: 'awaiting-decision',
    deadline: new Date(Date.now() + seconds * 1000).toISOString(),
    first_seen: new Date(start + (direction === 'outgoing' ? 0 : 1)).toISOString(),
    flow: {
      direction,
      protocol: 'tcp',
      local: '[2001:db8::1]:50123',
      remote: '[2001:db8::2]:443',
      network_scope: zone,
    },
    attribution: {
      status: 'directly-associated',
      visibility_complete: true,
      application,
      owners: [
        {
          pid: 4281,
          uid: 1000,
          start_ticks: '101',
          executable: application.executable,
          application,
        },
      ],
      permission_target: {
        kind: 'application',
        label: name,
        once,
        remember: 'This application',
        key_basis: 'verified executable',
      },
    },
    remembered_filter: {
      application: id,
      revision: 'rev',
      direction,
      uid: 1000,
      protocol: 'tcp',
      remote_address: '2001:db8::2',
      ...(direction === 'incoming' ? { local_port: 50123 } : { remote_port: 443 }),
    },
    scope_previews: {
      once,
      application: 'This application for one hour.',
      persistent: 'This application.',
      'for-a-while': 'This process instance.',
    },
  };
}
const first = request('atlas-sync', 'Atlas Sync', 'outgoing');
const second = request('long-client', 'Archive' + 'Synchronization'.repeat(10), 'incoming');
let events = polish ? [] : [first, second];
if (polish) {
  second.request_group = 'client-repeats';
  second.flow.remote = '[2001:db8:31ab:42cd:53ef:6400:7511:8622]:65432';
  second.remembered_filter.remote_address = '2001:db8:31ab:42cd:53ef:6400:7511:8622';
}
let timeoutSeconds = 30;
let timeoutRevision = 1;
const timeoutEdits = [];
const cardOperations = [];
const scoped = ['scoped', 'scoped-layout', 'scoped-recording'].includes(polish)
  ? (await import('./permission-scoped-temporary.mjs')).fixture({
      generation, request, publish: list => { events = list; },
    })
  : undefined;
function reply(q) {
  const now = new Date().toISOString();
  const r = { version: 1, generation, server_time: now, mode: 'isolated-lab', read_only: false };
  if (scoped && q.operation === 'list') Object.assign(r, scoped.list());
  if (grouped && q.operation === 'list') r.block_group_capability = 'grouped-block-once-v1';
  if (polish === 'runtime-ownership' && q.operation === 'list') {
    r.process_session_capability = 'process-session-v1';
    r.process_sessions = [];
  }
  if (q.operation === 'application-rule-delete') {
    assert.equal(q.generation, generation);
    const { application, uid, rules } = q.application_rule_delete;
    assert.equal(application, first.remembered_filter.application);
    assert.equal(uid, first.remembered_filter.uid);
    assert.deepEqual(rules, savedRules.slice(0, 2).map(({ id, version }) => ({ id, version })));
    if (changeBeforeDelete) {
      // Another client changes the second rule between confirmation and commit.
      changeBeforeDelete = false;
      savedRules[1].version++;
      return { ...r, error_code: 'version_conflict', error: 'Second rule changed' };
    }
    deletions.push(...rules.map(({ id }) => id));
    savedRules = savedRules.filter((rule) => !deletions.includes(rule.id));
    return { ...r, deleted_rules: rules };
  }
  if (q.operation === 'decision-timeout-status' || q.operation === 'decision-timeout-configure') {
    if (q.operation === 'decision-timeout-configure') {
      assert.equal(q.generation, generation);
      assert.equal(q.decision_timeout.expected_revision, String(timeoutRevision));
      timeoutEdits.push(q.decision_timeout.seconds);
      timeoutSeconds = q.decision_timeout.seconds;
      timeoutRevision++;
    }
    return { ...r, decision_timeout: { seconds: timeoutSeconds, revision: String(timeoutRevision) } };
  }
  if (q.operation === 'request-rule-save') {
    assert.equal(q.id, first.id);
    assert.equal(first.state, 'expired');
    const saved_rule = reviewedRules.get(q.preview_token);
    assert.equal(saved_rule.action, 'allow');
    events = [];
    return { ...r, saved_rule };
  }
  if (q.operation === 'decide') {
    decisions.push(q);
    if (polish === 'refusal' && decisions.length === 1)
      return { ...r, error_code: 'impact_changed', error: 'Matching requests changed' };
    const event = events.find((e) => e.id === q.id);
    events = events.filter((e) => e.id !== q.id);
    return {
      ...r,
      decision: { ...event, state: q.action === 'allow' ? 'allowed' : 'blocked' },
      ...(q.preview_token ? { saved_rule: reviewedRules.get(q.preview_token) } : {}),
    };
  }
  if (q.operation === 'decision-preview' || q.operation === 'request-rule-preview') {
    if (fullReviewSlots || (polish === 'burst' && nextReview >= 16))
      return { ...r, error_code: 'capacity', error: 'Decision preview capacity reached; wait for expiry' };
    const e = events.find((e) => e.id === q.id);
    if (!e) return { ...r, error: 'Request no longer pending' };
    const result = {
      ...r,
      decision_preview: {
        ...q,
        event_id: e.id,
        token: 'review-' + q.id + '-' + q.action + '-' + (++nextReview),
        expires_at: new Date(Date.now() + reviewLifetime).toISOString(),
        connection_network: e.flow.network_scope,
        scope_preview: e.scope_previews[q.scope],
        summary: q.action + ' this application.',
        rule: {
          id: 'review',
          version: 1,
          schema: q.network_zone && q.network_zone !== 'any' ? 4 : 2,
          executable: e.attribution.application.executable,
          action: q.action,
          created: now,
          expires: q.duration_seconds
            ? new Date(Date.now() + 1000 * q.duration_seconds).toISOString()
            : '0001-01-01T00:00:00Z',
          filter: {
            ...e.remembered_filter,
            ...(q.network_zone && q.network_zone !== 'any' ? { network_zone: q.network_zone } : {}),
            protocol: q.remember?.protocol ? e.flow.protocol : '*',
            remote_address: q.remember?.address ? e.remembered_filter.remote_address : '*',
            remote_port: q.remember?.port && e.flow.direction === 'outgoing' ? e.remembered_filter.remote_port : 0,
            local_port: q.remember?.port && e.flow.direction === 'incoming' ? e.remembered_filter.local_port : 0,
          },
        },
      },
    };
    if (q.operation === 'request-rule-preview') {
      assert.equal(e.state, 'expired');
      reviewedRules.set(result.decision_preview.token, result.decision_preview.rule);
      return { ...r, request_rule_preview: { ...result.decision_preview, replaces: null } };
    }
    if (q.review_impact) {
      const f = result.decision_preview.rule.filter;
      result.decision_preview.matching_pending = events.filter(other =>
        other.state === 'awaiting-decision' && Date.parse(other.deadline) > Date.now() &&
        other.attribution.application?.key === f.application && other.flow.direction === f.direction &&
        (f.protocol === '*' || other.flow.protocol === f.protocol) &&
        (f.remote_address === '*' || other.remembered_filter.remote_address === f.remote_address) &&
        (!f.remote_port || f.remote_port === other.remembered_filter.remote_port) &&
        (!f.local_port || f.local_port === other.remembered_filter.local_port) &&
        (!f.network_zone || other.flow.network_scope.zone === f.network_zone)).length;
    }
    reviewedRules.set(result.decision_preview.token, result.decision_preview.rule);
    return result;
  }
  return {
    ...r,
    capabilities: [
      'decision-remember-fields-v1',
      ...(polish ? ['decision-impact-v1', 'decision-zone-remember-v1'] : []),
      'decision-for-a-while-v1',
      'decision-for-a-while-durations-v1',
      'request-application-rule-v1',
      'request-for-a-while-v1',
      'network-zone-policy-v1',
      'decision-timeout-settings-v1',
      'conditional-rule-delete-v1',
      'application-rule-delete-v1',
    ],
    for_a_while_durations: polish === 'compact' ? [15, 60, 300, 600, 1800, 3600] : [15, 60, 3600],
    network_zones: {
      model: 'configured-prefix-v1',
      revision: 'zones',
      local_prefixes: [],
      internet_prefixes: [],
      reason: 'Synthetic',
    },
    permissions: {
      role: 'administrator',
      policy_scope: 'machine',
      observation_scope: 'machine',
      can_manage_rules: true,
      can_manage_machine_rules: true,
      can_decide: true,
    },
    events,
    rules: savedRules,
    activity: { sequence: 1, collected: now, complete: true, processes: {}, rows: [] },
  };
}
let finishLastDecision;
const heldLists = [];
let holdAfterAnswer = false;
let disconnected = false;
let closingAfterChecks = false;
async function listen(pathname, respond) {
  const server = net.createServer((socket) => {
    let input = '';
    let operation;
    socket.once('error', error => {
      // app.close() can interrupt the last read-only poll. Never tolerate
      // a lost decision, a partial request or any failure during the test.
      const poll = !input || operation === 'list' || operation === 'policy-view';
      const reset = (error.code === 'ECONNRESET' && error.syscall === 'read') ||
        (error.code === 'EPIPE' && error.syscall === 'write');
      if (!closingAfterChecks || !poll || !reset) throw error;
      console.log('Fixture socket closed during shutdown', operation || 'before request', error.code);
    });
    socket.setEncoding('utf8').on('data', (chunk) => {
      input += chunk;
      if (!input.includes('\n')) return;
      const query = JSON.parse(input);
      operation = query.operation;
      if (scoped && pathname === endpoint && scoped.respond(query, socket)) return;
      if (grouped && query.operation === 'block-group-once')
        return grouped.receive(query, result => socket.end(JSON.stringify({
          version: 1, generation, server_time: new Date().toISOString(), mode: 'isolated-lab',
          read_only: false, block_group_result: result,
        }) + '\n'));
      if (disconnected && pathname === endpoint) return socket.destroy();
      if (['decide', 'decide-pair', 'request-for-a-while', 'request-rule-save', 'request-rule-preview', 'decision-preview'].includes(query.operation))
        cardOperations.push([query.operation, query.id, query.action]);
      const finish = () => socket.end(JSON.stringify(respond(query)) + '\n');
      if (polish && query.operation === 'decision-preview' &&
          (query.duration_seconds === 600 || (delayRenewal && (polish === 'retry' || query.duration_seconds === 300))))
        delayedPreviews.push(finish);
      else if (holdAfterAnswer && decisions.length && query.operation === 'list') heldLists.push(finish);
      else if (query.operation === 'decide' && query.id === 'last-client') finishLastDecision = finish;
      else finish();
    });
  });
  await new Promise((resolve, reject) => server.once('error', reject).listen(pathname, resolve));
  return server;
}
const server = await listen(endpoint, reply);
const observerServer = await listen(observer, () => {
  const now = new Date().toISOString();
  const process = { ...first.attribution.owners[0], id: 'atlas-process' };
  return {
    version: 1,
    generation,
    server_time: now,
    mode: 'host-monitor',
    read_only: true,
    activity: {
      sequence: 1,
      collected: now,
      complete: true,
      processes: { [process.id]: process },
      rows: [{
        id: 'atlas-socket',
        owners: [process.id],
        ownership_category: 'visible-holder',
        state: 'Established',
        socket: { protocol: 'tcp', local: first.flow.local, remote: first.flow.remote, uid: process.uid, state: 1 },
        traffic: { available: false, reason: 'Synthetic observation' },
      }],
    },
  };
});

async function chooseDuration(page, value, details = false) {
  const selector = page.locator('#decisionDuration');
  await page.waitForFunction(() => document.getElementById('decisionDuration')?.disabled === false);
  await selector.selectOption(value);
  assert.equal(await selector.inputValue(), value);
  const popup = new URL(page.url()).pathname === '/prompt.html';
  if (popup) {
    const active = value === 'remember' ? 'rememberPanel' : value === 'session' ? 'sessionFields' : 'fixedScope';
    await page.locator('#popupScope #' + active).waitFor();
    assert.equal(await page.locator('#requestMore #rememberPanel, #requestMore #sessionFields').count(), 0);
    if (active === 'fixedScope') {
      assert.match(await page.locator('#fixedScope').innerText(), value === 'once' ? /This request/i : /This process/i);
      assert.equal(await page.locator('#popupScope :is(input, select, button):enabled:visible').count(), 0);
    }
  }
  if (details && await page.locator('#requestMore').isHidden())
    await page.locator('#detailsToggle').click();
  if (value === 'remember' && details)
    await page.locator(popup ? '#popupScope #rememberPanel' : '#requestMore #rememberPanel').waitFor();
}
let app;
try {
  app = await _electron.launch({
    chromiumSandbox: true,
    args: [
      ...(process.env.WAYLAND_DISPLAY ? ['--ozone-platform=wayland'] : []),
      client, '--observer', observer, '--control', endpoint,
    ],
    env: {
      ...process.env,
      XDG_CONFIG_HOME: config,
      XDG_CACHE_HOME: path.join(run, 'cache'),
      FLOWGATE_INSTALLED: '0',
    },
  });
  async function requestWindow(id) {
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      const page = app
        .windows()
        .find((p) => p.url() && new URL(p.url()).searchParams.get('request') === id);
      if (page) return page;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw Error('No permission window for ' + id + ': ' + app.windows().map((p) => p.url()));
  }
  if (scoped) {
    await scoped.verify({ app, requestWindow, mode: polish });
    assert.deepEqual(decisions, [], 'no ordinary decision was submitted');
    assert.deepEqual(savedRules, [], 'temporary decisions never save a rule');
  } else if (grouped) {
    await grouped.verify({ app, requestWindow, request, decisions, generation, split: polish === 'split',
      publish: batch => { events = batch; } });
  } else if (polish === 'runtime-ownership') {
    const reason = 'Requires a single verified process without broker or shared ownership';
    const windows = (protocol, name, prefix) => {
      const e = request(protocol, name, 'outgoing');
      e.flow.protocol = e.remembered_filter.protocol = protocol;
      const application = { ...e.attribution.application, kind: 'wine', prefix, executable: prefix + '/' + name };
      const broker = { ...e.attribution.owners[0], executable: '/fixture/broker',
        application: { kind: 'wine-unresolved', key: 'broker', revision: 'rb', executable: '/fixture/broker' } };
      e.attribution = {
        status: 'corroborated-runtime-table', visibility_complete: true, application,
        owners: protocol === 'tcp' ? [broker] : [broker, { ...broker, application, executable: application.executable, pid: 4283 }],
        runtime_table: { broker_pid: broker.pid, broker_start_ticks: broker.start_ticks, uid: broker.uid,
          runtime: '11.0', method: 'two snapshots', prefix, socket_cookie: '42',
          windows_handle_holders: [{ image: application.executable, pid: 32, creation_time: '133900000000000001' }] },
      };
      e.process_session = 'unsupported';
      e.process_session_reason = reason;
      delete e.scope_previews['for-a-while'];
      return e;
    };
    const tcp = windows('tcp', 'Alpha.exe', '/fixture/one');
    const udp = windows('udp', 'Beta.exe', '/fixture/two');
    events = [tcp, udp];
    const p = await requestWindow(tcp.id);
    p.setDefaultTimeout(6000);
    for (const [e, scope] of [[tcp, 'this TCP connection'], [udp, 'this flow']]) {
      await p.waitForFunction(id => document.getElementById('requestDetails')?.dataset.eventId === id, e.id);
      assert.equal(await p.locator('#decisionDuration').inputValue(), 'once');
      assert.equal(await p.locator('#decisionScopeSummary').innerText(), 'Once · ' + scope + ' · Process duration unavailable');
      assert.match(await p.locator('#fixedScope').innerText(), /Windows PID 32/);
      assert.equal(await p.locator('#decisionDuration option[value="session"]:disabled').count(), 1);
      assert.equal(await p.locator('#processSessionReason').textContent(), reason);
      await chooseDuration(p, 'remember');
      assert.doesNotMatch(await p.locator('#decisionScopeSummary').innerText(), /Once ·/);
      if (e === tcp) await p.locator('#dismiss').click();
    }
    assert.deepEqual(decisions, []);
    assert.equal(savedRules.length, 0);
    console.log('PASS Windows PID, Once scope, unavailable process duration and safe transition to another prefix');
  } else if (polish === 'wine') {
    const reported = (id, name, prefix) => {
      const e = request(id, name, 'outgoing');
      const application = { ...e.attribution.application, kind: 'wine', prefix, executable: prefix + '/' + name };
      e.attribution = {
        status: 'unidentified', visibility_complete: false, owners: [],
        reason_code: 'runtime_identity_unverified',
        reported_wine: { application, uid: 1000, existing_consent_only: true },
      };
      e.permission = 'Wine reported this running program, but FlowGate could not verify the loaded executable.';
      e.scope_previews = {
        once: e.permission,
        'wine-always': 'Allow future launches for this version and Wine prefix.',
        'wine-retries': 'Allow retries for five minutes.',
      };
      delete e.remembered_filter;
      return e;
    };
    const a = reported('wine-a', 'View.exe', '/fixture/a');
    const b = reported('wine-b', 'Helper.exe', '/fixture/b');
    events = [a, b];
    const p = await requestWindow(a.id);
    p.setDefaultTimeout(4500);
    await p.waitForFunction(() => document.getElementById('block')?.disabled === false);

    const scope = p.getByRole('combobox', { name: 'Allow scope' });
    const block = p.getByRole('button', { name: /Block once$/ });
    const size = () => p.evaluate(() => [innerWidth, innerHeight]);
    const initial = await size();
    assert.equal(await scope.inputValue(), 'once');
    await scope.selectOption('wine-always');
    assert.equal(await p.getByRole('button', { name: /Block always/ }).count(), 0);
    await p.getByText('Allow scope only · Block applies once').waitFor();
    await block.click();
    await p.waitForFunction(id => document.getElementById('requestDetails')?.dataset.eventId === id, b.id);
    assert.deepEqual(decisions.map(q => [q.id, q.action, q.scope]), [[a.id, 'block', 'once']]);
    await scope.selectOption('wine-retries');
    await p.getByRole('button', { name: 'Allow for 5 minutes' }).waitFor();
    assert.deepEqual(await size(), initial);
    await p.waitForFunction(() => document.getElementById('block')?.disabled === false);
    await block.press('Enter');
    for (let i = 0; i < 100 && decisions.length < 2; i++) await new Promise(resolve => setTimeout(resolve, 25));
    assert.deepEqual(decisions.map(q => [q.id, q.action, q.scope]), [
      [a.id, 'block', 'once'], [b.id, 'block', 'once'],
    ]);
    assert.equal(savedRules.length, 0);
    console.log('PASS reported Wine Allow scope never changes Block once', initial);
  } else if (polish === 'filters') {
    events = [first, second];
    const p = await requestWindow(first.id);
    p.setDefaultTimeout(7500);
    const ready = () => p.waitForFunction(() => document.getElementById('allow')?.disabled === false);
    const field = name => p.locator('#rememberPanel input[data-field=' + name + ']');
    const network = p.locator('#decisionZone');
    const expiry = p.locator('#rememberDuration');
    const capture = async name => {
      await p.mouse.move(1, 1);
      if (process.env.FLOWGATE_CAPTURE_DIR) await p.screenshot({path: path.join(process.env.FLOWGATE_CAPTURE_DIR, name + '.png')});
    };
    const inspect = async (id, port) => {
      await p.waitForFunction(id => document.getElementById('requestDetails')?.dataset.eventId === id, id);
      await p.waitForFunction(() => document.getElementById('allowForAWhile')?.disabled === false);
      assert.equal(await p.locator('#decisionDuration').inputValue(), 'once');
      assert(await p.locator('#requestMore').isHidden());
      await chooseDuration(p, 'remember');
      await ready();
      assert(await p.locator('#requestMore').isHidden(), 'editing scope must not open Details');
      assert.equal(await p.locator('#rememberPanel .remember-field:has(input:not([data-field=application])):visible').count(), 4);
      assert.equal(await p.locator('#rememberPanel select:visible').count(), 2);
      assert.equal(await field('port').getAttribute('aria-label'), port);
      assert.equal(await network.inputValue(), 'internet');
      assert.equal(await expiry.inputValue(), '0');
      for (const name of ['port','address','protocol']) assert(await field(name).isChecked());
      assert(!await field('process').isChecked());
    };
    await inspect(first.id, 'Remote port 443');
    const button = await p.locator('#allow').boundingBox();
    const original = await field('port').elementHandle();
    await capture('outgoing');
    await network.selectOption('any');
    await field('process').check();
    assert(await network.isDisabled());
    await field('process').uncheck();
    await network.selectOption('internet');
    assert(await field('process').isDisabled());
    for (const name of ['port', 'protocol', 'address']) await field(name).uncheck();
    await field('port').focus();
    await p.keyboard.press('Space');
    await p.locator('#rememberPanel label:has(input[data-field=address])').click();
    await field('protocol').check();
    await expiry.selectOption('300');
    await ready();
    assert(await field('address').isChecked());
    assert(await field('port').isChecked());
    assert.equal(await p.locator('#allow').innerText(), 'Allow rule · 5 min');
    const reviewed = [...reviewedRules.values()].at(-1).filter;
    assert.equal(reviewed.protocol, 'tcp');
    assert.equal(reviewed.remote_address, first.remembered_filter.remote_address);
    assert.equal(reviewed.remote_port, 443);
    assert.equal(reviewed.network_zone, 'internet');
    await capture('selected');
    assert(await p.locator('#requestMore').isHidden());
    await p.locator('#detailsToggle').click();
    assert(await p.locator('#requestMore').isVisible());
    assert(await p.locator('#popupScope #rememberPanel').isVisible());
    assert.equal(await network.inputValue(), 'internet');
    await p.locator('#detailsToggle').click();
    assert(await original.evaluate(el => el.checked && el === document.querySelector('#rememberPanel input[data-field=port]')));
    assert.deepEqual(await p.locator('#allow').boundingBox(), button);
    await p.locator('#dismiss').click();
    await inspect(second.id, 'Local port 50123');
    await field('port').check();
    await ready();
    assert.equal([...reviewedRules.values()].at(-1).filter.local_port, 50123);
    assert.deepEqual(await p.locator('#allow').boundingBox(), button);
    await capture('incoming');
    assert.deepEqual(decisions, []);
    console.log('PASS direct rule filters, mouse, keyboard, scope previews, Details round trip and request reset');
  } else if (polish === 'expiry') {
    const retry = request('retry', 'Live retry', 'outgoing');
    retry.first_seen = new Date(start + 2).toISOString();
    first.request_group = retry.request_group = 'same';
    const short = request('expired-before-opening', 'Expired', 'incoming', -2);
    const last = request('answer', 'Last live request', 'incoming');
    last.first_seen = new Date(start + 3).toISOString();
    events = [short, first, second, retry, last];
    const p = await requestWindow(first.id);
    const seen = [];
    p.on('framenavigated', frame => {
      if (frame === p.mainFrame()) seen.push(new URL(frame.url()).searchParams.get('request'));
    });
    const ready = id => p.waitForFunction(id =>
      document.querySelector('#requestDetails')?.dataset.eventId === id &&
      document.querySelector('#allowForAWhile')?.disabled === false, id);
    await ready(first.id);
    await p.locator('#allowForAWhile').hover();
    await p.mouse.down();
    first.state = 'expired';
    first.deadline = new Date(Date.now() - 1).toISOString();
    first.request_rule = {available:true, process_state:'running', until:new Date(Date.now()+60000).toISOString()};
    await p.waitForFunction(() => document.querySelector('#allowForAWhile')?.disabled === true);
    await p.waitForTimeout(800);
    assert.deepEqual(seen, [], 'no automatic switch under a held mouse');
    await p.mouse.up();
    await ready(second.id);
    assert.deepEqual(decisions, []);
    events = events.filter(e => e.id !== second.id);
    await ready(retry.id);
    assert.deepEqual(decisions, []);
    holdAfterAnswer = true;
    await p.locator('#allowForAWhile').click();
    for (let i=0; i<200 && !heldLists.length; i++) await p.waitForTimeout(10);
    assert(heldLists.length, 'post-answer list requested');
    await p.waitForTimeout(800);
    assert.deepEqual(seen, [second.id, retry.id], 'the old queue cannot select another prompt');
    holdAfterAnswer = false;
    for (const finish of heldLists.splice(0)) finish();
    await ready(last.id);
    assert.deepEqual(seen, [second.id, retry.id, last.id]);
    assert.deepEqual(decisions.map(q => q.id), [retry.id]);
    console.log('PASS expiry, held input, external removal, same-group retry and delayed post-answer list');
  } else if (polish === 'latency') {
    const queue = [first, second, ...Array.from({ length: 6 }, (_, i) =>
      request('timed-' + i, 'Timed application ' + i, i % 2 ? 'incoming' : 'outgoing'))];
    queue.forEach((card, i) => { card.first_seen = new Date(start + i).toISOString(); });
    const main = await app.firstWindow();
    await main.waitForTimeout(1000);
    const ready = async id => {
      const p = await requestWindow(id);
      await p.waitForFunction(id =>
        document.getElementById('requestDetails')?.dataset.eventId === id &&
        document.getElementById('allowForAWhile')?.disabled === false, id);
      return p;
    };
    const arrival = Date.now();
    events = [...queue];
    const p = await ready(first.id);
    console.log('Warm arrival to enabled buttons (ms)', Date.now() - arrival);
    await p.evaluate(() => {
      const allow = document.querySelector('#allowForAWhile');
      const stats = window.audit = { labels: [allow.textContent], replacements: 0, rewrites: 0 };
      const observer = new MutationObserver(records => {
        for (const r of records) if (r.target.id === 'allowForAWhile') stats.rewrites++;
        const button = document.querySelector('#allowForAWhile');
        if (button !== allow) stats.replacements++;
        if (button && stats.labels.at(-1) !== button.textContent) stats.labels.push(button.textContent);
      });
      observer.observe(document.querySelector('footer'), { subtree: true, childList: true });
      window.finishAudit = () => { observer.disconnect(); return stats; };
    });
    for (let n = 1; n <= 3; n++) {
      first.attribution.application.display_name = 'Delayed desktop name ' + n;
      const extra = structuredClone(first);
      extra.id = 'extra-' + n;
      extra.first_seen = new Date(start + 100 + n).toISOString();
      extra.flow.local = '[2001:db8::1]:' + (50500 + n);
      events.push(extra);
      await p.waitForFunction(count =>
        document.querySelector('#promptPending').textContent === 'Pending requests (' + count + ')', queue.length + n);
    }
    assert.doesNotMatch(await p.locator('#requestApplication').innerText(), /Delayed desktop name/);
    const stats = await p.evaluate(() => window.finishAudit());
    console.log('Same request', JSON.stringify(stats));
    const timings = { next: [], once: [] };
    for (let i = 1; i < queue.length; i++) {
      const next = i <= 3;
      const button = p.locator(next ? '#dismiss' : '#allowForAWhile');
      const box = await button.boundingBox();
      const at = Date.now();
      await p.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
      await ready(queue[i].id);
      timings[next ? 'next' : 'once'].push(Date.now() - at);
      assert.deepEqual(decisions.map(q => q.id), queue.slice(3, Math.max(i, 3)).map(x => x.id));
    }
    console.log('Click to next enabled buttons (ms)', JSON.stringify(timings));
    assert.deepEqual(stats.labels, ['Allow once']);
    assert.equal(stats.replacements, 0);
    assert.equal(stats.rewrites, 0);
  } else if (polish === 'capacity') {
    fullReviewSlots = true;
    events = [first];
    const prompt = await requestWindow(first.id);
    prompt.setDefaultTimeout(5000);
    await prompt.waitForFunction(() => document.getElementById('allowForAWhile')?.disabled === false);
    await chooseDuration(prompt, 'remember');
    await prompt.waitForFunction(() => document.getElementById('ruleWarning')?.textContent.includes('review busy'));
    const allow = prompt.locator('#allow');
    assert(await allow.isEnabled());
    assert(await prompt.locator('#allowForAWhile').isHidden());
    fullReviewSlots = false;
    await allow.click();
    await prompt.waitForFunction(() => document.getElementById('promptReviewJump')?.textContent.includes('1 match'));
    assert.match(await prompt.locator('#decisionWarning').innerText(), /click Allow always to confirm/);
    await prompt.mouse.down({ clickCount: 2 });
    await prompt.mouse.up({ clickCount: 2 });
    await prompt.waitForTimeout(100);
    assert.equal(decisions.length, 0);
    await allow.click();
    for (let i=0; i<100 && !decisions.length; ++i) await prompt.waitForTimeout(20);
    assert.deepEqual(decisions.map(q => [q.id, q.action, q.scope]), [[first.id, 'allow', 'persistent']]);
    console.log('PASS full preview slots recover via fresh review and explicit confirmation');
  } else if (polish === 'retained' || polish === 'revoked') {
    events = [first];
    const prompt = await requestWindow(first.id);
    prompt.setDefaultTimeout(5000);
    const save = prompt.locator('#retainedReview button.allow');
    const review = prompt.locator('#reviewRetained');
    const shot = async name => {
      if (process.env.FLOWGATE_CAPTURE_DIR) await prompt.screenshot({path: path.join(process.env.FLOWGATE_CAPTURE_DIR, name + '.png')});
    };
    await chooseDuration(prompt, 'remember', true);
    await prompt.locator('#decisionZone').selectOption('any');
    await prompt.locator('#rememberDuration').selectOption('300');
    await prompt.waitForFunction(() => document.getElementById('allow')?.disabled === false);
    await prompt.locator('#allow').hover();
    await prompt.mouse.down();
    first.state = 'expired';
    first.revalidation = {code:'connection_ended', reason:'Socket ended', checked_at: new Date().toISOString()};
    first.request_rule = {available:true, process_state:'running', until:new Date(Date.now()+60000).toISOString()};
    await review.waitFor();
    await prompt.mouse.up();
    assert(await prompt.locator('#allow').isDisabled());
    assert(await prompt.locator('#allowForAWhile').isDisabled());
    assert(await prompt.locator('#futureApplicationRule').isHidden());
    assert(!cardOperations.some(([op]) => op === 'request-rule-preview'));
    await prompt.mouse.move(1,1);
    await shot('ended');
    await review.click();
    await save.waitFor().catch(async err => {console.error(await prompt.locator('body').innerText()); throw err;});
    assert.equal(await prompt.evaluate(() => document.activeElement?.textContent), 'Cancel');
    assert.match(await prompt.locator('#retainedReview').innerText(), /matching pending and future/);
    await prompt.mouse.move(1,1);
    await shot('retained');
    await prompt.keyboard.press('Escape');
    await prompt.locator('#retainedReview').waitFor({state:'detached'});
    assert(!cardOperations.some(([op]) => op === 'request-rule-save'));
    await review.click();
    await save.waitFor();
    if (polish === 'revoked') {
      first.attribution.visibility_complete = false;
      await prompt.locator('#retainedReview').waitFor({state:'detached'});
      assert(await review.isHidden());
      first.attribution.visibility_complete = true;
      events.push(second);
      await requestWindow(second.id);
      assert(!cardOperations.some(([op]) => op === 'request-rule-save'));
      assert.deepEqual(decisions, []);
      console.log('PASS revoked identity closes explicit review and retires the expired popup');
    } else {
      await save.click();
      for (let i=0; i<100 && !cardOperations.some(([op]) => op === 'request-rule-save'); i++)
        await prompt.waitForTimeout(20);
      assert.equal(cardOperations.filter(([op]) => op === 'request-rule-save').length,1);
      assert.deepEqual(decisions, []);
      console.log('PASS expired press locked, cancelled retained review, separately confirmed rule, no Decide');
    }
  } else if (polish === 'retry') {
    delayRenewal = true;
    events = [first, second];
    const prompt = await requestWindow(first.id);
    prompt.setDefaultTimeout(5000);
    await prompt.waitForFunction(() => document.getElementById('allowForAWhile')?.disabled === false);
    await chooseDuration(prompt, 'remember');
    for (let n = 0; delayedPreviews.length < 2 && n < 100; ++n) await prompt.waitForTimeout(20);
    assert.equal(delayedPreviews.length, 2);
    const allow = prompt.locator('#allow');
    assert(await allow.isDisabled());
    await allow.hover();
    await prompt.mouse.down();
    delayRenewal = false;
    for (const finish of delayedPreviews.splice(0)) finish();
    await prompt.waitForFunction(() => document.getElementById('allow')?.disabled === false);
    await prompt.mouse.up();
    assert.equal(decisions.length, 0, 'a disabled press cannot approve on release');
    // Same physical position, a fresh press. Chromium can continue the click
    // count even though the previous press could never approve anything.
    await prompt.mouse.down({ clickCount: 2 });
    await prompt.mouse.up({ clickCount: 2 });
    for (let i = 0; i < 80 && !decisions.length; ++i) await prompt.waitForTimeout(20);
    assert.deepEqual(decisions.map(q => [q.id, q.action, q.scope]), [[first.id, 'allow', 'persistent']]);
    const next = await requestWindow(second.id);
    await next.waitForFunction(() => document.getElementById('allowForAWhile')?.disabled === false);
    const once = next.locator('#allowForAWhile');
    await once.hover();
    await next.mouse.down({ clickCount: 3 });
    await next.mouse.up({ clickCount: 3 });
    await next.waitForTimeout(100);
    assert.equal(decisions.length, 1, 'a multi-click cannot carry over to another card');
    await once.click();
    for (let i = 0; i < 80 && decisions.length < 2; ++i) await next.waitForTimeout(20);
    assert.deepEqual(decisions.map(q => [q.id, q.scope]), [[first.id, 'persistent'], [second.id, 'once']]);
    console.log('PASS disabled press, fresh retry, cross-card multi-click and Allow once');
  } else if (polish === 'refusal') {
    events = [first];
    const prompt = await requestWindow(first.id);
    prompt.setDefaultTimeout(6000);
    await chooseDuration(prompt, 'remember');
    const allow = prompt.locator('#allow');
    await allow.click();
    await prompt.waitForFunction(() => document.querySelector('#decisionWarning')?.textContent.includes('confirm again') &&
      document.querySelector('#allow')?.disabled === false);
    await prompt.waitForTimeout(1000);
    assert.equal(decisions.length, 1, 'a refusal refreshes the preview without re-submitting');
    await allow.click();
    for (let i = 0; i < 100 && decisions.length < 2; ++i) await prompt.waitForTimeout(20);
    assert.equal(decisions.length, 2);
    assert.notEqual(decisions[0].preview_token, decisions[1].preview_token);
    assert(decisions.every(d => d.id === first.id && d.action === 'allow'));
    console.log('PASS changed impact requires explicit confirmation on a fresh token');
  } else if (polish === 'burst') {
    first.request_group = 'burst';
    events = [first];
    const prompt = await requestWindow(first.id);
    prompt.setDefaultTimeout(6000);
    await chooseDuration(prompt, 'remember');
    const allow = prompt.locator('#allow');
    const ready = count => prompt.waitForFunction(n =>
      document.querySelector('#promptReviewJump')?.textContent.includes(n + ' matches') &&
      !document.querySelector('#allow')?.disabled, count);
    await prompt.waitForFunction(() => document.querySelector('#allow')?.disabled === false);
    await prompt.evaluate(() => {
      const firstAction = document.querySelector('#allow');
      window.churn = new Set();
      const check = () => {
        if (document.querySelector('#allow') !== firstAction) window.churn.add('replaced');
        if (document.querySelector('#decisionDuration')?.disabled) window.churn.add('duration unavailable');
        const text = document.querySelector('#ruleWarning').textContent;
        if (!text.includes('Rule ·')) window.churn.add(text || 'blank');
        if (getComputedStyle(firstAction).opacity !== '1') window.churn.add('dimmed');
        window.sample = requestAnimationFrame(check);
      };
      check();
    });
    const batch = [first];
    for (let n = 1; n <= 36; n++) {
      const retry = structuredClone(first);
      retry.id = 'retry-' + n;
      retry.first_seen = new Date(start + n).toISOString();
      retry.flow.local = '[2001:db8::1]:' + (50123 + n);
      batch.push(retry);
      if (n % 3 === 0) {
        events = [...batch];
        await prompt.waitForFunction(count =>
          document.querySelector('#promptPending')?.textContent === 'Pending requests (' + count + ')', n + 1);
        if (n === 3) await ready(4);
        if (n === 15) {
          await allow.click();
          await ready(16);
          assert.match(await prompt.locator('#decisionWarning').innerText(), /click Allow always to confirm/);
          assert.equal(decisions.length, 0, 'a click during churn can review but cannot submit stale scope');
        }
        if (n === 18)
          assert.doesNotMatch(await prompt.locator('#decisionWarning').innerText(), /click Allow always to confirm/);
        assert.equal(await prompt.locator('#requestDetails').getAttribute('data-event-id'), first.id);
      }
    }
    const churn = await prompt.evaluate(() => {
      cancelAnimationFrame(window.sample);
      return [...window.churn];
    });
    assert.deepEqual(churn, []);
    assert.equal(decisions.length, 0);
    assert(nextReview <= 6, 'unattended updates must leave preview capacity free');
    await ready(37);
    assert(nextReview <= 8, 'one trailing preview pair after the burst settles');
    assert.equal(decisions.length, 0, 'automatic review must never submit a decision');
    await allow.click();
    for (let i = 0; i < 100 && !decisions.length; ++i) await prompt.waitForTimeout(20);
    assert.deepEqual(decisions.map(q => [q.id, q.action, q.scope]), [[first.id, 'allow', 'persistent']]);
    console.log('PASS 37 requests, review during burst, one click after quiet on first request');
  } else if (polish === 'compact') {
    const { verifyCompact } = await import('./permission-compact.mjs');
    await verifyCompact({ app, requestWindow, request, decisions, delayedPreviews, run,
      publish: batch => { events = batch; } });
  } else if (polish) {
    await verifyPolish(app, requestWindow);
  } else {
  const prompt = await requestWindow(first.id);
  prompt.setDefaultTimeout(8000);
  await prompt.waitForFunction(() => document.querySelector('#allowForAWhile')?.disabled === false);
  const sheets = (page) =>
    page.evaluate(() => Array.from(document.styleSheets, (s) => new URL(s.href).pathname));
  const main = app.windows().find((p) => p.url().endsWith('/index.html'));
  main.setDefaultTimeout(12000);
  assert.deepEqual(await sheets(main), [
    '/style.css', '/tooltip.css', '/desktop-layout.css', '/remember-preview.css', '/block-split.css', '/theme.css', '/user-style.css', '/user-desktop-layout.css',
  ]);
  assert.deepEqual(await sheets(prompt), ['/permission-popup.css', '/remember-preview.css', '/block-split.css', '/tooltip.css', '/popup-theme.css', '/user-permission-popup.css']);
  const appliedStyle = (page) => page.evaluate(() =>
    getComputedStyle(document.documentElement).getPropertyValue('--fixture-user-style').trim());
  assert.equal(await appliedStyle(main), 'main');
  assert.equal(await appliedStyle(prompt), 'permission');
  assert.equal(await main.locator('.toolbar').evaluate((el) => getComputedStyle(el).height), '47px');
  const units = main.getByRole('combobox', { name: 'Display units' });
  assert(await units.isHidden());
  await main.locator('#settingsMenu > summary').click();
  assert(await main.locator('#settingsMenu').getByRole('combobox', { name: 'Display units' }).isVisible());
  await units.selectOption('Mbit');
  await main.waitForFunction(() => window.flowgate.preferences().then((p) => p.displayUnit === 'Mbit'));
  await units.selectOption('autoByte');
  await main.waitForFunction(() => window.flowgate.preferences().then((p) => p.displayUnit === 'autoByte'));
  const timeout = main.getByRole('spinbutton', { name: 'Decision timeout (seconds)' });
  const saveTimeout = main.locator('#decisionTimeoutSave');
  await main.waitForFunction(() => document.querySelector('#decisionTimeoutSeconds')?.value === '30');
  assert(await saveTimeout.isDisabled());
  await timeout.fill('1');
  assert(await saveTimeout.isDisabled());
  await timeout.fill('61');
  assert(await saveTimeout.isDisabled());
  await timeout.fill('45');
  await saveTimeout.click();
  await main.waitForFunction(() => document.querySelector('#decisionTimeoutStatus')?.textContent === 'Saved for new requests.');
  assert.deepEqual(timeoutEdits, [45]);
  await main.locator('#decisionTimeoutRefresh').click();
  await main.waitForFunction(() => !document.querySelector('#decisionTimeoutSeconds')?.disabled);
  assert.equal(await timeout.inputValue(), '45');
  const deadline = await prompt.locator('#promptCountdown').innerText();
  assert(Number(deadline.match(/^(\d+) s left/)?.[1]) > 60, 'an active request retains its own deadline');
  assert(await prompt.locator('#requestMore #requestStatusLine').isHidden());
  assert.equal(await prompt.locator('footer #requestStatusLine, #controlStatus, #feedback').count(), 0);
  await main.screenshot({ path: path.join(run, 'permission-timeout.png') });
  await main.locator('#settingsMenu > summary').click();
  const rateMode = main.locator('#rateMode');
  await rateMode.hover();
  const desktopTooltip = main.getByRole('tooltip');
  await desktopTooltip.waitFor();
  assert.match(await desktopTooltip.innerText(), /cumulative|rates|rate/i);
  await main.screenshot({ path: path.join(run, 'app-tooltip.png') });
  await main.keyboard.press('Escape');
  await desktopTooltip.waitFor({ state: 'hidden' });
  const appRow = main.locator('#rows tr[data-id^="app:"]').filter({
    has: main.locator('.row-name-text', { hasText: /^Atlas Sync$/ }),
  });
  const chart = main.locator('#trafficGraph');
  const table = main.locator('#activityView .table-scroll');
  const sidebar = main.locator('#activityDetails');
  const grip = main.locator('#activityView > .sidebar-grip');
  await appRow.waitFor();
  assert(await main.getByRole('columnheader', { name: 'Traffic Rules', exact: true }).isVisible());
  await appRow.locator('.connection-status-slot').hover();
  await desktopTooltip.waitFor();
  await appRow.locator('td.filler').hover();
  await desktopTooltip.waitFor({ state: 'hidden' });
  await sidebar.waitFor({ state: 'hidden' });
  await grip.waitFor({ state: 'hidden' });
  await chart.waitFor();
  const fillsPlot = (page, detached = false) => page.evaluate((detached) => {
    const canvas = document.querySelector('#trafficCanvas').getBoundingClientRect();
    const panel = document.querySelector(detached ? '#paneContent' : '#trafficGraph').getBoundingClientRect();
    const header = document.querySelector('.graph-heading').getBoundingClientRect();
    return Math.abs((detached ? panel.top : header.bottom) - canvas.top) <= 1
      && Math.abs(panel.bottom - canvas.bottom) <= 1
      && Math.abs(panel.width - canvas.width) <= 2;
  }, detached);
  const chartHeader = chart.locator('.graph-heading');
  const sample = chart.locator('#graphSample');
  const download = chartHeader.getByRole('button', { name: 'Toggle download series' });
  await download.waitFor();
  assert(await chartHeader.getByRole('button', { name: 'Toggle upload series' }).isVisible());
  assert(await fillsPlot(main));
  const measurement = chartHeader.locator('.graph-explanation summary');
  assert(await chartHeader.locator('#graphStatus').isHidden());
  await measurement.click();
  assert.match(await chartHeader.locator('#graphStatus').innerText(), /Live ·/);
  assert(await fillsPlot(main));
  await measurement.click();
  const downloadHelp = await download.getAttribute('title');
  assert(downloadHelp);
  await download.hover();
  await desktopTooltip.waitFor();
  assert.equal(await desktopTooltip.innerText(), downloadHelp);
  assert((await desktopTooltip.boundingBox()).width <= 350);
  await chart.locator('#trafficCanvas').hover();
  await desktopTooltip.waitFor({ state: 'hidden' });
  assert.equal(await download.getAttribute('title'), downloadHelp);
  await sample.waitFor();
  assert((await sample.boundingBox()).width <= 350);
  assert(Math.abs((await sample.boundingBox()).x - (await chart.boundingBox()).x - 8) <= 1);
  assert(await sample.getByRole('button', { name: 'Close' }).isHidden());
  await chart.screenshot({ path: path.join(run, 'chart-sample.png') });
  await chart.locator('#trafficCanvas').click();
  await sample.getByRole('button', { name: 'Close' }).click();
  await main.mouse.move(5, 5);
  await sample.waitFor({ state: 'hidden' });
  const chartWidth = (await chart.boundingBox()).width;
  const fullTableWidth = (await table.boundingBox()).width;
  assert.equal(chartWidth, fullTableWidth);
  await main.screenshot({ path: path.join(run, 'activity-overview.png') });
  await appRow.click();
  await sidebar.waitFor();
  await grip.waitFor();
  const rules = sidebar.getByRole('table', { name: 'Rules by type and initiation direction' });
  await rules.waitFor();
  assert.deepEqual(await rules.locator('th[scope="row"]').allTextContents(), [
    'Blocker',
    'Limit',
    'Priority',
  ]);
  assert.equal(await appRow.locator('.status-strip > .status-slot').count(), 5);
  assert.match(await sidebar.locator('#selectedName').getAttribute('data-label'), /Atlas Sync/i);
  assert.match(await sidebar.locator('#selectedName').innerText(), /Atlas Sync/i);
  await sidebar.getByRole('button', { name: 'Rule list' }).click();
  assert.equal(await main.locator('#ruleListEmpty p').innerText(), 'No saved rules yet.');
  assert(await main.locator('#rulesTable').isHidden());
  assert.doesNotMatch(await main.locator('#rulesView').innerText(), /Select a saved rule|select an In \/ Out cell/);
  await main.getByRole('button', { name: 'Back to app rules' }).click();
  await sidebar.waitFor();
  assert(await appRow.locator('.status-strip').evaluate((group) => group.contains(document.activeElement)));
  const savedRule = (id, filter) => ({
    id, version: 2, action: 'allow', priority: 0, schema: 2,
    created: new Date(start).toISOString(), expires: '0001-01-01T00:00:00Z',
    executable: '/fixture/' + filter.application, filter,
  });
  savedRules = [
    savedRule('atlas-in', { ...first.remembered_filter, direction: 'incoming' }),
    { ...savedRule('atlas-out', first.remembered_filter), disabled: true },
    savedRule('atlas-other-account', { ...first.remembered_filter, uid: 1001 }),
    savedRule('other-app', second.remembered_filter),
  ];
  const deleteAll = sidebar.getByRole('button', { name: 'Delete all app rules…' });
  await deleteAll.waitFor();
  await sidebar.locator('[data-focus="cell:application:outgoing"]').click();
  for (const name of ['Advanced', 'Delete']) {
    // Policy refresh replaces the popup's controls. Inspect the current nodes
    // in one evaluation so a detached node cannot report an empty border.
    await main.waitForFunction((name) => {
      const actions = [...document.querySelectorAll('#activityDetails .quick-rule-editor button')]
        .filter((el) => el.textContent === name && el.getClientRects().length);
      return actions.length > 0 &&
        actions.every((el) => parseFloat(getComputedStyle(el).borderTopWidth) > 0);
    }, name);
  }
  await main.keyboard.press('Escape');
  await deleteAll.click();
  const confirmation = main.locator('#confirmation');
  assert.match(await confirmation.innerText(), /Delete 2 saved application rules for Atlas Sync/);
  assert.match(await confirmation.innerText(), /UID 1000/);
  await confirmation.locator('#confirmNo').click();
  assert.deepEqual(deletions, []);
  await deleteAll.click();
  await confirmation.locator('#confirmYes').press('Enter');
  await main.locator('#feedback').filter({ hasText: 'No rules deleted. A rule changed.' }).waitFor();
  assert.deepEqual(deletions, []);
  assert.deepEqual(savedRules.map(({ version }) => version), [2, 3, 2, 2]);
  await deleteAll.click();
  await confirmation.getByRole('button', { name: 'Delete all', exact: true }).click();
  await deleteAll.waitFor({ state: 'hidden' });
  assert.deepEqual(deletions, ['atlas-in', 'atlas-out']);
  assert.deepEqual(savedRules.map(({ id }) => id), ['atlas-other-account', 'other-app']);
  savedRules = [];
  const overviewTab = sidebar.getByRole('tab', { name: 'Overview', exact: true });
  const diagnosticsTab = sidebar.getByRole('tab', { name: 'Diagnostics' });
  assert.equal(await overviewTab.getAttribute('aria-selected'), 'true');
  assert.doesNotMatch(await sidebar.locator('#info').innerText(), /Application identity|Fast path/);
  await overviewTab.press('ArrowRight');
  assert.match(await sidebar.getByRole('tabpanel', { name: 'Diagnostics' }).innerText(), /Application identity/);
  await diagnosticsTab.press('Home');
  assert(await sidebar.getByRole('tabpanel', { name: 'Overview' }).isVisible());
  const sidebarWidth = () => sidebar.evaluate((el) => getComputedStyle(el).width);
  assert.equal(await sidebarWidth(), '300px');
  assert.equal((await chart.boundingBox()).width, chartWidth);
  assert((await chart.boundingBox()).y < (await table.boundingBox()).y);
  assert((await table.boundingBox()).width < fullTableWidth);
  const panesMenu = main.locator('#tabsPaneControls');
  await panesMenu.locator('summary').click();
  await panesMenu.getByRole('menuitemcheckbox', { name: 'Info View' }).click();
  await sidebar.waitFor({ state: 'hidden' });
  await appRow.click();
  await sidebar.waitFor();
  await sidebar.locator('.pane-close').click();
  await sidebar.waitFor({ state: 'hidden' });
  await appRow.click();
  await sidebar.waitFor();
  assert.match(await sidebar.locator('#selectedName').innerText(), /Atlas Sync/);
  for (const key of ['download_bps', 'upload_bps'])
    assert.doesNotMatch(await main.locator('.col-' + key + ' button').innerText(), /autoByte|\(def\)/);
  await grip.press('ArrowLeft');
  assert.equal(await sidebarWidth(), '310px');
  await main.screenshot({ path: path.join(run, 'activity-selected.png') });
  await main.getByRole('button', { name: 'Expand all', exact: true }).click();
  for (const zone of ['internet', 'local']) {
    const overview = main.locator(`tr[data-id="network:${zone}"] .network-icon-${zone}`);
    const grouped = main.locator(`tr[data-id^="app:"][data-id$=":${zone}"] .network-icon-${zone}`);
    assert(await overview.isVisible());
    assert(await grouped.first().isVisible());
    assert.equal(await overview.locator('path').getAttribute('d'), await grouped.first().locator('path').getAttribute('d'));
  }
  const socket = main.locator('#rows tr[data-id="atlas-socket"]');
  const elbow = socket.locator('.tree-elbow');
  await elbow.waitFor();
  assert.equal(await elbow.evaluate((el) => getComputedStyle(el, '::after').borderTopWidth), '1px');
  assert.equal(await elbow.evaluate((el) => el.parentElement.getAttribute('aria-hidden')), 'true');
  await main.screenshot({ path: path.join(run, 'activity-tree-guides.png') });
  const viewport = main.viewportSize() || await main.evaluate(() => ({ width: innerWidth, height: innerHeight }));
  await main.setViewportSize({ width: 800, height: 550 });
  const narrowChart = await chart.boundingBox();
  const narrowSidebar = await sidebar.boundingBox();
  assert(narrowSidebar.x + narrowSidebar.width <= 800);
  assert(narrowSidebar.y >= narrowChart.y + narrowChart.height);
  assert(await fillsPlot(main));
  await main.screenshot({ path: path.join(run, 'activity-narrow.png') });
  await main.setViewportSize(viewport);
  await chart.locator('.pane-close').click();
  await chart.waitFor({ state: 'hidden' });
  await sidebar.waitFor();
  await panesMenu.locator('summary').click();
  const infoMenuItem = panesMenu.getByRole('menuitemcheckbox', { name: 'Info View' });
  assert(await infoMenuItem.evaluate((item) => {
    const box = item.getBoundingClientRect();
    const info = document.getElementById('activityDetails').getBoundingClientRect();
    const x = box.x + box.width / 2, y = box.y + box.height / 2;
    return x > info.left && x < info.right && y > info.top && y < info.bottom
      && item.contains(document.elementFromPoint(x, y));
  }), 'the Panes menu receives clicks where it overlaps Info');
  await infoMenuItem.click();
  await sidebar.waitFor({ state: 'hidden' });
  await appRow.click();
  await sidebar.waitFor();
  const windowMenu = main.locator('.toolbar-window-menu');
  await windowMenu.locator('summary').click();
  await windowMenu.locator('[data-pane="chart"]').click();
  await chart.waitFor();
  await main.locator('#rows tr[data-id="overview"] .name').click();
  await sidebar.waitFor({ state: 'hidden' });
  await grip.waitFor({ state: 'hidden' });
  assert.equal((await table.boundingBox()).width, fullTableWidth);
  const shot = async (name) => {
    await prompt.evaluate(() => document.fonts.ready);
    await prompt.screenshot({ path: path.join(run, name + '.png') });
  };
  const bounds = (selector) => prompt.locator(selector).boundingBox();
  const active = () => prompt.evaluate(() => document.activeElement.id);
  async function tabTo(id) {
    for (let i = 0; i < 25; i++) {
      if ((await active()) === id) return;
      await prompt.keyboard.press('Tab');
    }
    assert.fail('Tab could not reach ' + id);
  }
  async function visibleActions() {
    const permanent = await prompt.locator('#decisionDuration').inputValue() === 'remember';
    const actions = permanent ? ['allow', 'block'] : ['allowForAWhile', 'blockForAWhile'];
    for (const id of [...actions, 'decisionDuration', 'dismiss']) {
      assert(
        await prompt.locator('#' + id).evaluate((button) => {
          const r = button.getBoundingClientRect();
          return (
            r.top >= 0 &&
            r.bottom <= innerHeight &&
            r.left >= 0 &&
            r.right <= innerWidth &&
            button.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2))
          );
        }),
        id + ' is fully visible and clickable without scrolling',
      );
    }
  }
  const allow = prompt.locator('#allow');
  const ruleField = prompt.locator('#rememberPanel input[data-field=address]');
  const leaseDuration = prompt.locator('#decisionDuration');
  const allowTemporary = prompt.locator('#allowForAWhile');
  const denyTemporary = prompt.locator('#blockForAWhile');
  const native = await app.browserWindow(prompt);
  await native.evaluate((w) => w.focus());
  const heading = prompt.getByRole('heading', {
    name: first.attribution.application.name,
    level: 1,
  });
  assert(await heading.isVisible());
  assert.equal(await leaseDuration.inputValue(), 'once');
  await visibleActions();
  const oncePosition = await bounds('#allowForAWhile');
  await chooseDuration(prompt, 'remember', true);
  // The rule additions and deletions above invalidate both previews. The
  // last list publication can arrive just as focus returns to this window.
  await prompt.waitForFunction(() => {
    const preview = document.querySelector('#rememberPreview');
    return preview?.innerText.includes('Match count unavailable') &&
      !document.querySelector('#allow')?.disabled && !document.querySelector('#block')?.disabled;
  });
  assert(await allow.isEnabled());
  assert(await prompt.getByRole('button', { name: /Block always/ }).isEnabled());
  assert.match(await prompt.locator('#block').getAttribute('title'), /can disconnect verified TCP connections/);
  assert.doesNotMatch(await allow.getAttribute('title'), /disconnect/);
  const popupErrors = [];
  prompt.on('pageerror', (err) => popupErrors.push(err.message));
  await prompt.evaluate(() => window.dispatchEvent(new Event('flowgate-account-name')));
  await prompt.evaluate(() => new Promise(requestAnimationFrame));
  assert.deepEqual(popupErrors, [], 'account updates must not access the main Activity tree in a popup');
  assert.equal(await allow.innerText(), 'Allow always');
  assert.equal(await prompt.locator('#promptPending').innerText(), 'Pending requests (2)');
  assert.deepEqual(await bounds('#allow'), oncePosition);
  await prompt.locator('#detailsToggle').click();
  await chooseDuration(prompt, 'once');
  assert.equal(await allowTemporary.getAttribute('title'), 'Allow this connection only.');
  await allowTemporary.hover();
  const permissionTooltip = prompt.getByRole('tooltip');
  await permissionTooltip.waitFor();
  assert.equal(await permissionTooltip.innerText(), 'Allow this connection only.');
  const tooltipBounds = await permissionTooltip.boundingBox();
  for (const id of ['allowForAWhile', 'blockForAWhile', 'decisionDuration', 'requestApplication', 'requestPeer']) {
    const rect = await bounds('#' + id);
    assert(tooltipBounds.y + tooltipBounds.height <= rect.y || tooltipBounds.y >= rect.y + rect.height ||
      tooltipBounds.x + tooltipBounds.width <= rect.x || tooltipBounds.x >= rect.x + rect.width,
      'Permission tooltip covers ' + id);
  }
  await prompt.mouse.move(3, 3);
  await permissionTooltip.waitFor({ state: 'hidden' });
  assert.equal(await prompt.locator('#rememberToggle, #forAWhileToggle').count(), 0);
  assert.equal(await leaseDuration.inputValue(), 'once');
  assert(await prompt.locator('#rememberPanel').isHidden());
  assert(await allow.isHidden());
  assert(await prompt.locator('#block').isHidden());
  assert((await bounds('#decisionDuration')).y < oncePosition.y);
  assert(await allowTemporary.isEnabled());
  assert(await denyTemporary.isEnabled());
  const identity = await bounds('#requestIdentity'),
    peer = await bounds('#requestPeer');
  assert(peer.y >= identity.y + identity.height - 1);
  assert(peer.y > (await bounds('#connectionHeader')).y);
  await visibleActions();
  await shot('default');
  const theme = path.join(config, 'flowgate', 'popup-theme.css');
  const reloadTheme = (version) => prompt.locator('link[href^="popup-theme.css"]').evaluate(
    (link, version) => new Promise((resolve, reject) => {
      link.onload = resolve;
      link.onerror = reject;
      link.setAttribute('href', 'popup-theme.css?' + version);
    }),
    version,
  );
  await fs.copyFile(path.join(electronDir, 'themes', 'signal-deck-popup.css'), theme);
  await reloadTheme('signal-deck');
  try {
    await prompt.waitForFunction(() => {
      const rect = (id) => document.getElementById(id).getBoundingClientRect();
      return rect('dismiss').top === rect('allowForAWhile').top
        && rect('blockForAWhile').top === rect('allowForAWhile').top
        && rect('decisionDuration').bottom <= rect('allowForAWhile').top;
    });
    await visibleActions();
    await shot('signal-deck');
  } finally {
    await fs.writeFile(theme, '');
    await reloadTheme('base');
  }
  const originalAllow = await allow.elementHandle();
  await shot('compact');
  await chooseDuration(prompt, 'remember');
  await prompt.waitForFunction(() => document.querySelector('#allow')?.disabled === false);

  await tabTo('detailsToggle');
  await prompt.keyboard.press('Enter');
  assert.equal(await active(), 'detailsToggle');
  assert(await heading.isVisible());
  assert(await prompt.getByRole('region', { name: 'Request details' }).isVisible());
  assert.match(await prompt.locator('#scopePreview').textContent(), /This application/);
  await prompt.keyboard.press('Enter');
  assert.equal(await active(), 'detailsToggle');

  await chooseDuration(prompt, 'remember', true);
  assert(await ruleField.isChecked());
  await ruleField.uncheck();
  await ruleField.check();
  await prompt.waitForFunction(() => !document.querySelector('#allow')?.disabled && document.querySelector('#scopePreview')?.textContent.includes('This application'));
  assert.equal(await prompt.evaluate(() => innerHeight), 448);
  assert.match(await prompt.locator('#scopePreview').textContent(), /This application/);
  assert(await originalAllow.evaluate((node) => node === document.querySelector('#allow')));
  await visibleActions();
  await shot('expanded');

  // Only CSS enters the running popup. No reload or renderer/markup changes.
  // Exercise a live style override while an edited scope is open.
  const alternate = path.join(run, 'alternate.css');
  await fs.writeFile(alternate, '#requestMore { --review-override: active; }');
  const key = await native.evaluate(
    (w, css) => w.webContents.insertCSS(css),
    await fs.readFile(alternate, 'utf8'),
  );
  try {
    assert.equal(await prompt.locator('#requestMore').evaluate(el =>
      getComputedStyle(el).getPropertyValue('--review-override').trim()), 'active');
    await visibleActions();
    assert(await originalAllow.evaluate((node) => node === document.querySelector('#allow')));
    assert(await ruleField.isChecked());
    await shot('alternate');
  } finally {
    await native.evaluate((w, key) => w.webContents.removeInsertedCSS(key), key);
    await fs.unlink(alternate);
  }
  await leaseDuration.selectOption('once');
  await prompt.waitForFunction(() => !document.querySelector('#allowForAWhile').disabled);
  await tabTo('allowForAWhile');
  assert.equal(decisions.length, 0);
  await prompt.keyboard.press('Enter');
  assert((await requestWindow(second.id)) === prompt, 'Expected the existing native permission window for ' + second.id);
  await prompt.waitForFunction(() => document.querySelector('#allowForAWhile')?.disabled === false);
  assert.deepEqual(
    decisions.map(({ action, scope, id }) => ({ action, scope, id })),
    [{ action: 'allow', scope: 'once', id: first.id }],
  );
  assert.equal(await prompt.locator('#promptPending').innerText(), 'Pending requests (1)');
  assert.equal(await leaseDuration.inputValue(), 'once');
  assert.match(await prompt.locator('#connectionHeader').innerText(), /Incoming/);
  assert.equal(await prompt.locator('#requestPeer .nl-label').textContent(), 'From');
  const name = second.attribution.application.name;
  assert(await prompt.getByRole('heading', { level: 1, name, exact: true }).isVisible());

  // Chromium viewport emulation keeps the desktop work area unchanged.
  await leaseDuration.selectOption('once');
  await prompt.setViewportSize({ width: 360, height: 400 });
  await prompt.waitForFunction(() => innerWidth === 360 && innerHeight === 400);
  await prompt.waitForFunction(() => { const name = document.querySelector('#requestApplication strong'); return name.scrollWidth <= name.clientWidth + 1; });
  assert(
    await prompt
      .locator('#requestApplication strong')
      .evaluate(
        (label) =>
          label.scrollWidth <= label.clientWidth + 1 &&
          label.getBoundingClientRect().height <= parseFloat(getComputedStyle(label).lineHeight) + 1,
      ),
  );
  assert(await prompt.locator('#promptBody').evaluate((el) => el.scrollWidth <= el.clientWidth));
  await visibleActions();
  await shot('long-compact');
  await chooseDuration(prompt, 'remember', true);
  assert(await ruleField.isChecked());
  await ruleField.uncheck();
  await ruleField.check();
  await prompt.waitForFunction(() => !document.querySelector('#allow').disabled);
  await ruleField.scrollIntoViewIfNeeded();
  assert(await prompt.locator('#promptBody').evaluate((el) => el.scrollWidth <= el.clientWidth));
  assert.equal(decisions.length, 1);
  const third = request('third-client', 'Another queued application', 'outgoing', timeoutSeconds);
  events.push(third);
  await leaseDuration.selectOption('60');
  await tabTo('allowForAWhile');
  await prompt.keyboard.press('Enter');
  for (let i = 0; i < 40 && decisions.length < 2; i++)
    await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(decisions.length, 2);
  assert.equal(decisions[1].id, second.id);
  assert.equal(decisions[1].action, 'allow');
  assert.equal(decisions[1].scope, 'for-a-while');
  assert.equal(decisions[1].duration_seconds, 60);
  assert((await requestWindow(third.id)) === prompt, 'Expected the existing native permission window for ' + third.id);
  await prompt.getByRole('heading', { level: 1, name: third.attribution.application.name }).waitFor();
  const nextCountdown = Number((await prompt.locator('#promptCountdown').innerText()).match(/^(\d+) s left/)?.[1]);
  assert(nextCountdown > 0 && nextCountdown <= 45);
  await denyTemporary.waitFor();
  await prompt.waitForFunction(() => !document.querySelector('#blockForAWhile').disabled);
  assert.equal(await leaseDuration.inputValue(), 'once');
  await leaseDuration.selectOption('60');
  await denyTemporary.click();
  for (let i = 0; i < 40 && decisions.length < 3; i++)
    await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(decisions.length, 3);
  assert.equal(decisions[2].id, third.id);
  assert.equal(decisions[2].action, 'block');
  assert.equal(decisions[2].scope, 'for-a-while');
  assert.equal(decisions[2].duration_seconds, 60);
  async function verifyDismissed() {
    // On KDE Wayland the compositor minimizes the warm surface directly.
    // Electron's isMinimized() can stay false after this transition.
    if (process.env.WAYLAND_DISPLAY && process.env.XDG_CURRENT_DESKTOP?.split(':').includes('KDE')) {
      const caption = await native.evaluate((w) => w.getTitle());
      const name = 'flowgate-fixture-hidden-' + app.process().pid + '-' + Date.now();
      const script = path.join(run, name + '.js');
      await fs.writeFile(script, `const matches = workspace.windowList().filter(w =>
        w.pid === ${app.process().pid} && w.caption === ${JSON.stringify(caption)});
        if (matches.length === 1 && matches[0].minimized && matches[0].opacity === 0)
          callDBus('org.kde.KWin', '/Scripting', 'org.kde.kwin.Scripting', 'unloadScript', ${JSON.stringify(name)});`);
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        const hidden = await withKWinScript(script, name, async () => {
          await new Promise((resolve) => setTimeout(resolve, 100));
          return kwin('/Scripting', 'org.kde.kwin.Scripting.isScriptLoaded', name) === 'false';
        });
        if (hidden) return;
      }
      assert.fail('KWin did not confirm a minimized, invisible permission window');
    }
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && await native.evaluate((w) => w.isVisible() && !w.isMinimized()))
      await new Promise((resolve) => setTimeout(resolve, 50));
    assert(await native.evaluate((w) => !w.isVisible() || w.isMinimized()),
      'the permission window must dismiss after answering');
  }
  await verifyDismissed();
  const last = request('last-client', 'Last application', 'outgoing', timeoutSeconds);
  events.push(last);
  assert((await requestWindow(last.id)) === prompt, 'Expected the existing native permission window for ' + last.id);
  await prompt.waitForFunction(() => !document.querySelector('#allowForAWhile')?.disabled);
  assert.equal(await prompt.locator('#blockForAWhile').getAttribute('title'), 'Block this connection only.');
  await chooseDuration(prompt, 'remember');
  await prompt.waitForFunction(() => !document.querySelector('#allow')?.disabled);
  assert.equal(await prompt.locator('#allow').getAttribute('title'), 'Save an Allow rule for this scope.');
  assert(await prompt.locator('#requestMore #rememberSummary').isHidden());
  await prompt.locator('#allow').click();
  await prompt.waitForFunction(() => document.querySelector('#allow')?.disabled);
  assert(await prompt.locator('#requestMore #rememberSummary').isHidden());
  assert(await prompt.locator('#decisionReconcile').isHidden());
  assert.match(await prompt.locator('#promptCountdown').innerText(), /waiting for acknowledgement/);
  for (let i = 0; i < 40 && !finishLastDecision; i++)
    await new Promise((resolve) => setTimeout(resolve, 50));
  assert(finishLastDecision, 'the popup must submit the last decision');
  finishLastDecision();
  assert.deepEqual(decisions.slice(3).map(({ id, action, scope }) => [id, action, scope]),
    [[last.id, 'allow', 'persistent']]);
  await verifyDismissed();
  const chartOpened = app.waitForEvent('window');
  await main.evaluate(() => window.flowgate.paneControl('chart', 'undock'));
  const detachedChart = await chartOpened;
  await detachedChart.waitForURL('flowgate://app/pane.html?pane=chart');
  const detachedHeader = detachedChart.locator('.detached-heading');
  await detachedHeader.getByRole('button', { name: 'Toggle upload series' }).waitFor();
  await detachedChart.setViewportSize({ width: 390, height: 300 });
  assert.equal(await detachedChart.locator('.graph-heading').count(), 1);
  assert(await fillsPlot(detachedChart, true));
  assert(await detachedHeader.locator('#dockPane').isVisible());
  await detachedHeader.getByRole('button', { name: 'Pause chart' }).click();
  assert.equal(await detachedHeader.locator('#graphPause').getAttribute('aria-pressed'), 'true');
  await detachedHeader.getByRole('button', { name: 'Return to live' }).click();
  assert.equal(await detachedHeader.locator('#graphPause').getAttribute('aria-pressed'), 'false');
  await detachedChart.screenshot({ path: path.join(run, 'chart-detached.png') });
  const paneOpened = app.waitForEvent('window');
  await main.evaluate(() => window.flowgate.paneControl('info', 'undock'));
  const pane = await paneOpened;
  await pane.waitForURL('flowgate://app/pane.html?pane=info');
  await pane.waitForLoadState('load');
  assert.deepEqual(await sheets(pane), [
    '/style.css', '/tooltip.css', '/pane.css', '/theme.css', '/user-style.css', '/user-pane.css',
  ]);
  assert.equal(await appliedStyle(pane), 'pane');
  assert.equal(
    await pane.locator('.detached-heading').evaluate((el) => getComputedStyle(el).height), '44px',
  );
  console.log(
    'PASS Activity chart and selection layout, native user styles, popup focus, previews, keyboard Allow Once, queue and long labels.',
    run,
  );
  }
  closingAfterChecks = true;
} finally {
  await app?.close();
  observerServer.close();
  server.close();
}

async function verifyPolish(app, requestWindow) {
  // The preloaded permission window may be created before the main page.
  const deadline = Date.now() + 10000;
  const findMain = () => app.windows().find((page) => page.url() === 'flowgate://app/index.html');
  while (!findMain() && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));
  const main = findMain();
  assert(main, 'main page must load');
  await main.locator('#requestsTab').waitFor();
  const mainNative = await app.browserWindow(main);
  async function activate(native) {
    const script = path.join(run, 'activate.js');
    // The renderer can be ready before KWin has mapped its surface.
    const deadline = Date.now() + 3000;
    let caption;
    do {
      caption = await native.evaluate((w) => w.getTitle());
      const name = 'flowgate-fixture-focus-' + app.process().pid + '-' + Date.now();
      await fs.writeFile(script, `for (const w of workspace.windowList()) {
        if (w.pid === ${app.process().pid} && w.caption === ${JSON.stringify(caption)}) workspace.activeWindow = w;
      }`);
      const focused = await withKWinScript(script, name, async () => {
        for (let i = 0; i < 5; i++) {
          if (await native.evaluate((w) => w.isFocused())) return true;
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
        return false;
      });
      if (focused) return;
    } while (Date.now() < deadline);
    assert.fail('KWin did not focus ' + caption);
  }
  await activate(mainNative);
  events = [first];
  const prompt = await requestWindow(first.id);
  prompt.setDefaultTimeout(8000);
  await prompt.waitForFunction(() => document.querySelector('#allowForAWhile')?.disabled === false);
  assert(await mainNative.evaluate((w) => w.isFocused()), 'automatic popup must leave focus on the previous window');
  const native = await app.browserWindow(prompt);
  if (polish === 'focus-loss') {
    const { verifyFocusLoss } = await import('./permission-focus-loss.mjs');
    return verifyFocusLoss({ prompt, main, native, mainNative, activate, first, second, decisions,
      publish: batch => { events = batch; } });
  }
  async function scaleCard() {
    if (polish !== 'scaled') return;
    // Scale Electron content while retaining the virtual output's native work area.
    await native.evaluate((w) => w.webContents.setZoomFactor(1.5));
    await prompt.waitForFunction(() => devicePixelRatio === 1.5);
  }
  async function captureCard(file) {
    const image = Buffer.from(await native.evaluate(async (w) =>
      (await w.webContents.capturePage()).toPNG().toString('base64')), 'base64');
    await fs.writeFile(path.join(run, file), image);
    return image;
  }
  await scaleCard();
  const dims = await prompt.evaluate(() => ({
    scale: devicePixelRatio, screen: [screen.width, screen.height], viewport: [innerWidth, innerHeight],
  }));
  if (polish === 'scaled') {
    assert.equal(dims.scale, 1.5);
    assert.deepEqual(dims.screen, [800, 600]);
  } else assert.equal(dims.scale, 1);
  const duration = prompt.locator('#decisionDuration');
  assert.equal(await duration.inputValue(), 'once');
  const label = (id) => prompt.locator('#' + id).innerText();
  assert(await prompt.locator('#allow').isHidden());
  assert(await prompt.locator('#block').isHidden());
  assert.equal(await label('allowForAWhile'), 'Allow once');
  assert.equal(await label('blockForAWhile'), 'Block once');

  async function verifyDurations(flow) {
    const initial = await prompt.locator('#allowForAWhile').boundingBox();
    await chooseDuration(prompt, 'remember', true);
    await prompt.waitForFunction(() => document.querySelector('#allow')?.disabled === false);
    assert.deepEqual(await prompt.locator('#allow').boundingBox(), initial);
    assert.equal(await label('allow'), 'Allow always');
    assert.equal(await label('block'), 'Block always');
    const address = prompt.locator('#rememberPanel input[data-field=address]');
    assert(await address.isChecked());
    await address.uncheck();
    await prompt.waitForFunction(() => document.querySelector('#decisionScopeSummary')?.innerText.includes('Any address'));
    await duration.selectOption('60');
    await prompt.waitForFunction(() => document.querySelector('#allowForAWhile')?.disabled === false);
    await prompt.locator('#promptBody').evaluate((body) => { body.scrollTop = 0; });
    assert((await prompt.locator('#requestMore').innerText()).includes(flow.local));
    assert.equal(await prompt.locator('#fieldRemote').innerText(), flow.remote);
    await prompt.locator('#detailsToggle').click();
    assert.match(await prompt.locator('#promptCountdown').innerText(), /^\d+ s left$/);
    assert(await prompt.locator('#requestStatusLine').isHidden());
    for (const [id, text] of [
      ['allowForAWhile', 'Allow 1 min'], ['blockForAWhile', 'Block 1 min'],
    ]) assert.equal(await label(id), text);
    const visible = await prompt.evaluate(() => Object.fromEntries([
      'requestApplication', 'requestPeer', 'promptCountdown', 'dismiss', 'decisionDuration',
      'allowForAWhile', 'blockForAWhile',
    ].map((id) => {
      const el = document.getElementById(id);
      const lines = Array.from(el.getClientRects());
      return [id, lines.length > 0 && lines.every((rect) => rect.width > 0 && rect.height > 0
        && rect.top >= 0 && rect.bottom <= innerHeight
        && rect.left >= 0 && rect.right <= innerWidth
        && el.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2)))];
    })));
    assert(Object.values(visible).every(Boolean), JSON.stringify({ dims, visible }));
    // The middle of a select can be clickable while its arrow sits under Allow.
    const bounds = await prompt.evaluate(() => {
      const rect = (id) => document.getElementById(id).getBoundingClientRect();
      return {
        queueRight: rect('dismiss').right, actionsLeft: rect('allowForAWhile').left,
        durationBottom: rect('decisionDuration').bottom, actionsTop: rect('allowForAWhile').top,
      };
    });
    assert(bounds.queueRight <= bounds.actionsLeft && bounds.durationBottom <= bounds.actionsTop, JSON.stringify({ dims, bounds }));
  }
  await verifyDurations(first.flow);
  await captureCard('action-durations.png');

  events.push(second);
  const next = prompt.getByRole('button', { name: 'Next request' });
  await next.waitFor();
  await activate(native);
  await next.focus();
  await prompt.keyboard.down('Enter');
  await new Promise((resolve) => setTimeout(resolve, 750));
  assert.equal(new URL(prompt.url()).searchParams.get('request'), first.id);
  await prompt.keyboard.up('Enter');
  assert((await requestWindow(second.id)) === prompt, 'Expected the existing native permission window for ' + second.id);
  await scaleCard();
  const name = second.attribution.application.name;
  const heading = prompt.getByRole('heading', { name, level: 1 });
  await heading.waitFor();
  await prompt.waitForFunction(() => document.activeElement?.id === 'requestApplication' && document.hasFocus());
  const fitted = await heading.locator('strong').evaluate((label) => ({
    text: label.textContent, title: label.title, width: label.scrollWidth - label.clientWidth,
    lines: label.clientHeight / parseFloat(getComputedStyle(label).lineHeight),
  }));
  assert(fitted.text.includes('…') && fitted.text.endsWith(name.slice(-10)));
  assert(fitted.title.includes(name) && fitted.title.includes(second.attribution.application.executable));
  assert(fitted.width <= 1 && fitted.lines <= 2.05);
  assert.equal(await heading.getAttribute('aria-describedby'), 'connectionHeader requestPeer');
  assert.equal(await prompt.locator('#fieldRemote').textContent(), second.flow.remote);
  assert.equal(await duration.inputValue(), 'once');
  assert.equal(decisions.length, 0);
  assert(events.some((event) => event.id === second.id && event.state === 'awaiting-decision'));
  await captureCard('keyboard-next.png');
  await prompt.locator('#detailsToggle').focus();
  await prompt.keyboard.press('Enter');
  assert.equal(await prompt.locator('#requestFullName').innerText(), name);
  assert.equal(await prompt.locator('#requestExecutable').innerText(), second.attribution.application.executable);
  await prompt.locator('#requestFullName').scrollIntoViewIfNeeded();
  assert(await prompt.locator('#requestFullName').isVisible());
  assert(await prompt.locator('#promptBody').evaluate((el) => el.scrollWidth <= el.clientWidth));
  await prompt.locator('#detailsToggle').focus();
  await prompt.keyboard.press('Enter');
  assert(await heading.isVisible());
  await verifyDurations(second.flow);
  const capture = await captureCard('long-ipv6-durations.png');
  if (polish === 'scaled') {
    assert(capture.readUInt32BE(16) <= dims.screen[0] && capture.readUInt32BE(20) <= dims.screen[1],
      'the settled card must fit the scaled output');
  } else {
    // At the minimum native size the entire document must scroll. Verify
    // actual focus targets, including the controls that start below the fold.
    const original = await native.evaluate(w => w.getContentSize());
    for (const factor of [1, 1.25, 1.5, 2]) {
      await native.evaluate((w, factor) => w.webContents.setZoomFactor(factor), factor);
      await native.evaluate(w => w.setContentSize(320, 180));
      await prompt.waitForFunction(z => Math.abs(innerWidth * z - 320) <= 1 &&
        Math.abs(innerHeight * z - 180) <= 1, factor);
      for (const id of ['detailsToggle', 'allowForAWhile', 'blockForAWhile', 'dismiss', 'decisionDuration', 'allow', 'block']) {
        if (id === 'allow') {
          await chooseDuration(prompt, 'remember');
          await prompt.waitForFunction(() => document.getElementById('allow')?.disabled === false);
        }
        const reachable = await prompt.locator('#' + id).evaluate(el => {
          el.focus();
          el.scrollIntoView({ block: 'center' });
          const r = el.getBoundingClientRect();
          const shell = el.closest('.prompt-shell');
          return document.activeElement === el && shell.scrollWidth <= shell.clientWidth + 1 &&
            r.left >= 0 && r.right <= innerWidth + 1 && r.height <= innerHeight &&
            el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
        });
        assert(reachable, id + ' is accessible at ' + factor);
      }
      await chooseDuration(prompt, '60');
    }
    await native.evaluate((w, [width, height]) => {
      w.webContents.setZoomFactor(1);
      w.setContentSize(width, height);
    }, original);
    await prompt.waitForFunction(() => devicePixelRatio === 1 && innerWidth > 320);
  }

  await main.locator('#requestsTab').click();
  if (polish === 'scaled') {
    // Both windows share zoom. A wide, scrolled table can otherwise put the
    // centre of a pending row underneath the adjacent permission inspector.
    const clipped = await main.evaluate(() => {
      const pane = document.querySelector('.request-list .table-scroll').getBoundingClientRect();
      const problems = [];
      for (const el of document.querySelectorAll('.tabs > button:not([hidden]), #search, #udpEntry, #requestRows tr')) {
        const r = el.getBoundingClientRect();
        if (!r.width || !r.height || r.right > innerWidth || r.bottom > innerHeight ||
            !el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)) ||
            (el.matches('tr') && (r.left < pane.left || r.right > pane.right)))
          problems.push(el.id || el.dataset.id);
      }
      return problems;
    });
    assert.deepEqual(clipped, []);
  }
  await main.locator(`#requestRows tr[data-id="${second.id}"]`).click();
  assert.equal(await main.locator('#decisionDuration').inputValue(), 'once');
  assert.equal(await main.locator('#block').innerText(), 'Block once');
  assert.doesNotMatch(await main.locator('#decisionDock').innerText(), /\bDeny\b/);
  if (polish === 'scaled') {
    await main.locator('#block').scrollIntoViewIfNeeded();
    await main.locator('#block').click({ trial: true });
    await main.locator('#allow').click({ trial: true });
    assert.equal(decisions.length, 0);
  }
  // Expire during edits on both surfaces. A running process and a retained
  // rule offer used to keep all four buttons active on the expired card.
  await chooseDuration(main, 'remember', true);
  await main.locator('#rememberDuration').selectOption('3600');
  await main.waitForFunction(() => document.getElementById('allow')?.disabled === false);
  const waitSummary = (page, text) => page.waitForFunction(expected =>
    document.getElementById('rememberPreview')?.innerText.includes(expected) &&
    !document.getElementById('allow')?.disabled, text);
  await waitSummary(main, 'Temporary rule');
  await chooseDuration(prompt, 'remember', true);
  await prompt.locator('#decisionZone').selectOption('any');
  await prompt.locator('#rememberPanel input[data-field=port]').uncheck();
  await waitSummary(prompt, 'Permanent rule');
  await waitSummary(prompt, '1 pending request matches');
  // Both windows review the same event, but maintain independent drafts.
  await main.locator('#decisionZone').selectOption('internet');
  await waitSummary(main, 'Internet');
  await main.locator('#rememberPanel input[data-field=port]').check();
  await waitSummary(main, '50123');
  assert.match(await main.locator('.review-scope').innerText(), /Local port/);
  assert.doesNotMatch(await main.locator('.review-scope').innerText(), /Remote port/);
  assert.equal(await prompt.locator('#decisionZone').inputValue(), 'any');
  await activate(native);
  await prompt.locator('#promptReviewJump').press('Enter');
  assert.equal(await prompt.evaluate(() => document.activeElement?.id), 'requestMore');
  const duplicate = structuredClone(second);
  duplicate.id = 'same-app';
  duplicate.first_seen = new Date(Date.now() + 1).toISOString();
  duplicate.remembered_filter.local_port = 50124;
  duplicate.flow.local = '[2001:db8::1]:50124';
  const allow = prompt.locator('#allow');
  await allow.hover();
  await prompt.mouse.down();
  events.push(duplicate);
  await waitSummary(prompt, '2 pending requests match');
  assert.equal(await main.locator('#pendingCount').textContent(), '3');
  assert.equal(await prompt.locator('#promptPending').textContent(), 'Pending requests (3)');
  await prompt.mouse.up();
  await waitSummary(main, '1 pending request matches');
  assert.match(await prompt.locator('.review-impact').innerText(), /Includes this request/);
  assert.equal(decisions.length, 0, 'old press must not confirm a renewed preview');
  events = events.filter(e => e.id !== duplicate.id);
  await prompt.waitForFunction(() => document.getElementById('ruleWarning')?.textContent.includes('before confirming'));
  assert.equal(await allow.innerText(), 'Allow always');
  assert.match(await allow.getAttribute('title'), /Confirm separately/);
  await allow.click();
  await waitSummary(prompt, '1 pending request matches');
  // Return both ten-minute reviews after a newer five-minute choice.
  await prompt.locator('#rememberDuration').selectOption('600');
  for (let n = 0; delayedPreviews.length < 2 && n < 60; n++) await prompt.waitForTimeout(20);
  assert.equal(delayedPreviews.length, 2);
  assert(await allow.isDisabled());
  reviewLifetime = 1650;
  await prompt.locator('#rememberDuration').selectOption('300');
  await waitSummary(prompt, '5 min');
  reviewLifetime = 30000;
  for (const finish of delayedPreviews.splice(0)) finish();
  await prompt.waitForTimeout(100);
  assert.match(await allow.innerText(), /5 min/);
  // Let that preview expire with Space held on the confirmation button.
  const panel = prompt.locator('#rememberPreview');
  const height = await panel.evaluate(el => el.offsetHeight);
  delayRenewal = true;
  await allow.focus();
  await prompt.keyboard.down('Space');
  for (let n = 0; delayedPreviews.length < 2 && n < 120; n++) await prompt.waitForTimeout(40);
  assert.equal(delayedPreviews.length, 2, 'both expired actions need a fresh preview');
  assert(await allow.isDisabled());
  assert(await prompt.locator('#block').isDisabled());
  assert(await panel.locator('.review-renewal').isVisible());
  assert(!await panel.locator('.review-impact').isVisible());
  assert.equal(await panel.evaluate(el => el.offsetHeight), height);
  delayRenewal = false;
  for (const finish of delayedPreviews.splice(0)) finish();
  await waitSummary(prompt, '5 min');
  await prompt.keyboard.up('Space');
  assert.equal(await prompt.locator('#rememberDuration').inputValue(), '300');
  assert.equal(decisions.length, 0);
  await activate(mainNative);
  await main.locator('#rememberDuration').focus();
  // Wait for the newly focused Wayland surface to commit before switching
  // windows again. A DOM focus request can complete before KWin has painted it.
  await main.waitForFunction(() => document.hasFocus() && document.activeElement?.id === 'rememberDuration');
  await main.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await activate(native);
  const focused = polish === 'scaled' ? 'allow' : 'block';
  await prompt.locator('#' + focused).focus();
  assert.equal(await prompt.evaluate(() => document.activeElement?.id), focused);
  const activeStyle = await prompt.locator('#allow').evaluate((b) => getComputedStyle(b).backgroundColor);
  const before = cardOperations.length;
  second.state = 'expired';
  second.deadline = new Date(Date.now() - 1000).toISOString();
  second.request_rule = {
    available: true, process_state: 'running', until: new Date(Date.now() + 20000).toISOString(),
    process_lease_available: true, pid: 4281,
  };
  second.revalidation = { code: 'connection_ended', reason: 'Original connection ended', checked_at: new Date().toISOString() };
  await prompt.waitForFunction(() => document.getElementById('promptCountdown')?.textContent === 'Request expired');
  await main.waitForFunction(() => document.getElementById('permissionTarget')?.textContent === 'Request expired');
  assert.notEqual(await prompt.locator('#allow').evaluate((b) => getComputedStyle(b).backgroundColor), activeStyle);
  assert.notEqual(await prompt.evaluate(() => document.activeElement?.id), focused);
  assert.notEqual(await main.evaluate(() => document.activeElement?.id), 'rememberDuration');
  await captureCard('expired-running.png');
  for (const id of ['allowForAWhile', 'blockForAWhile']) {
    const hidden = prompt.locator('#' + id);
    assert(await hidden.isHidden());
    assert(await hidden.isDisabled());
    await hidden.evaluate(el => el.click());
  }
  for (const [page, ids] of [
    [prompt, ['allow', 'block', 'decisionDuration', 'decisionZone', 'rememberDuration']],
    [main, ['allow', 'block', 'decisionDuration', 'rememberDuration', 'decisionZone']],
  ]) {
    await activate(page === main ? mainNative : native);
    assert(!await page.locator('#rememberPreview').isVisible());
    await page.keyboard.press('Enter');
    const inputs = page.locator('#rememberPanel input');
    assert(await inputs.count() > 0);
    assert(await inputs.evaluateAll((elements) => elements.every((i) => i.disabled)));
    for (const id of ids) {
      const control = page.locator('#' + id);
      assert(await control.isDisabled(), id + ' is disabled');
      assert(await control.isVisible(), id + ' is visible');
      await control.scrollIntoViewIfNeeded();
      const bounds = await control.boundingBox();
      assert(bounds?.width && bounds.height, id + ' has visible bounds');
      const x = bounds.x + bounds.width / 2, y = bounds.y + bounds.height / 2;
      assert(await control.evaluate((c, [x, y]) => c.contains(document.elementFromPoint(x, y)), [x, y]), id + ' is exposed');
      // Bypass Playwright's own disabled-element check to exercise Chromium.
      await page.mouse.click(x, y);
      await control.evaluate((el) => { el.focus(); el.click(); });
      await page.keyboard.press('Space');
      assert.notEqual(await page.evaluate(() => document.activeElement?.id), id);
    }
    assert(await page.locator('#requestMore').isVisible());
    await page.locator('#detailsToggle').click();
    assert(await page.locator('#requestMore').isHidden());
  }
  second.request_rule.process_state = 'ended';
  second.request_rule.process_lease_available = false;
  await captureCard('expired-process-ended.png');
  await activate(native);
  assert(await prompt.locator('#closePrompt').isEnabled());
  assert.equal(await prompt.locator('#dismiss').innerText(), 'Next request');
  assert.deepEqual(cardOperations.slice(before), [], 'no RPC from stale or expired input');
  assert.equal(decisions.length, 0);
  // A new card must not inherit the duration, scope or focus of the old one.
  await prompt.locator('#dismiss').click();
  await requestWindow(first.id);
  await prompt.waitForFunction(() => document.getElementById('allowForAWhile')?.disabled === false);
  assert.equal(await duration.inputValue(), 'once');
  assert(await prompt.locator('#rememberPanel input[data-field=address]').isChecked());
  // A control connection loss invalidates the inspector even if its event is
  // retained. Replacing it must clear the editor and any focused action.
  await activate(mainNative);
  await main.locator(`#requestRows tr[data-id="${first.id}"]`).click();
  await chooseDuration(main, 'remember', true);
  await main.locator('#rememberPanel input[data-field=address]').uncheck();
  await main.waitForFunction(() => document.getElementById('allow')?.disabled === false);
  disconnected = true;
  await main.waitForFunction(() => document.getElementById('permissionTarget')?.textContent.includes('Disconnected'));
  assert(await main.locator('#decisionDuration').isDisabled());
  assert(await main.locator('#allow').isDisabled());
  disconnected = false;
  await main.waitForFunction(() => document.getElementById('allow')?.disabled === false);
  await main.locator('#block').focus();
  first.state = 'allowed';
  const replacement = request('replacement', 'Different application', 'outgoing');
  events = [first, replacement];
  await main.waitForFunction(() => document.getElementById('requestDetails')?.dataset.eventId === 'replacement');
  assert.equal(await main.locator('#decisionDuration').inputValue(), 'once');
  assert(await main.locator('#rememberPanel input[data-field=address]').isChecked());
  await main.keyboard.press('Enter');
  await main.waitForTimeout(100);
  assert.equal(decisions.length, 0);
  if (polish === 'scaled') {
    await mainNative.evaluate(w => w.webContents.setZoomFactor(2));
    await main.waitForFunction(() => devicePixelRatio === 2 && innerWidth <= 520);
    await chooseDuration(main, 'remember', true);
    await waitSummary(main, 'Permanent rule');
    for (const selector of ['.request-list', '#rememberPreview', '#decisionActions']) {
      const bounds = await main.locator(selector).evaluate(node => {
        const r = node.getBoundingClientRect();
        return r.left >= 0 && r.right <= innerWidth && node.scrollWidth <= node.clientWidth + 1;
      });
      assert(bounds, 'stacked review fits ' + selector);
    }
    await main.locator('#requestRows tr').first().click({ trial: true });
    for (const id of ['allow', 'block']) {
      const action = main.locator('#' + id);
      assert.match(await action.innerText(), /always/);
      await action.focus();
      await action.click({ trial: true });
    }
    assert.equal(decisions.length, 0);
  }
  console.log('PASS permission popup polish', polish, JSON.stringify(dims), run);
}
