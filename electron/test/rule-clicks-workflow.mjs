// Opt in on a disposable Wayland desktop with the locked Electron and Playwright
// dependencies installed. From electron/ run npm run build, then
// node test/rule-clicks-workflow.mjs. Use an isolated checkout and profile.
// The real Electron client talks only to these synthetic local Unix sockets.
// This exercises UI and controller requests. It does not establish enforcement.
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { _electron } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import assert from 'node:assert/strict';
const electron = fs.realpathSync(createRequire(import.meta.url)('electron'));
const digest = createHash('sha256').update(fs.readFileSync(electron)).digest('hex');
if (process.env.FLOWGATE_RULE_ELECTRON_SHA256)
  assert.equal(digest, process.env.FLOWGATE_RULE_ELECTRON_SHA256, 'Unexpected Electron runtime');
const root = path.resolve(import.meta.dirname, '../..');
for (const dir of ['.workspace/tmp', 'build/desktop-session'])
  fs.mkdirSync(path.join(root, dir), { mode: 0o700, recursive: true });
const run = fs.mkdtempSync(path.join(root, '.workspace/panes-synthetic-'));
const prefs = path.join(root, 'build/desktop-session/electron-preferences.json'),
  old = fs.existsSync(prefs) ? fs.readFileSync(prefs) : undefined;
const application = {
  key: 'synthetic',
  revision: 'r',
  name: 'SYNTHETIC Native app',
  executable: '/synthetic/no-installed-icon',
};
const fixtureProcess = (pid) => ({
  id: pid + ':123',
  pid,
  start_ticks: '123',
  uid: 1000,
  application,
  executable: application.executable,
});
const p = fixtureProcess(101),
  q = fixtureProcess(102);
const target = (pid) => ({
  instance_id: (pid === 101 ? 'a' : 'b').repeat(32),
  session: 'g',
  boot_id: 'fixture',
  pid,
  start_ticks: '123',
  uid: 1000,
  netns: 'net:[1]',
  mountns: 'mnt:[2]',
  pidns: 'pid:[3]',
  executable: application.executable,
  revision: 'r',
});
const rule = (id, process, action) => ({
  id,
  version: 1,
  schema: process ? 3 : 2,
  executable: application.executable,
  created: new Date().toISOString(),
  action,
  priority: 100,
  disabled: false,
  expires: '0001-01-01T00:00:00Z',
  filter: {
    application: application.key,
    revision: 'r',
    uid: 1000,
    direction: 'incoming',
    protocol: 'tcp',
    remote_address: '*',
    local_port: 0,
    remote_port: 0,
    ...(process ? { process } : {}),
  },
});
const appRule = rule('application-rule', undefined, 'allow'),
  processRule = rule('process-rule', target(101), 'block');
const scopedRule = rule('scoped-rule', target(101), 'allow');
scopedRule.filter.remote_address = '203.0.113.7';
const stoppedRules = [
  ['stopped-in-a', 'incoming', 'allow', 443],
  ['stopped-in-b', 'incoming', 'block', 8443],
  ['stopped-out', 'outgoing', 'allow', 53],
].map(([id, direction, action, remote_port]) => ({
  ...rule(id, undefined, action),
  executable: '/synthetic/stopped-fixture',
  filter: { ...appRule.filter, application: 'saved-fixture', direction, remote_port },
}));
let disconnected = false;
let observationSequence = 0;
let exited = false,
  mutations = 0,
  sequence = 0;
const collected = new Date().toISOString();
const ref = (r) => ({
  id: r.id,
  version: String(r.version),
  action: r.action,
  priority: r.priority,
  scope: r.filter,
  disabled: r.disabled,
  expired: false,
  active: !r.filter.process || !exited,
  expires: r.expires,
  target_scope: r.filter.process ? 'process' : 'application',
  target_state: r.filter.process && exited ? 'inactive' : 'active',
  target_reason: exited ? 'Process exited' : 'Pinned fixture',
});
const dir = (d, r = []) => ({
  direction: d,
  configured: r.length ? (r[0].active ? 'scoped' : 'inactive_only') : 'absent',
  reason: 'SYNTHETIC backend classification',
  rules: r,
  active_rules: r.filter((r) => r.active).length,
  disabled_rules: 0,
  expired_rules: 0,
  potential_overlapping_actions: false,
  configured_default: { known: false, reason: 'Unavailable' },
  runtime_default: { known: false, reason: 'Stopped' },
  enforcement: { state: 'stopped', covered: false, reason: 'Monitoring only' },
});
function activity() {
  const processes = exited ? { [q.id]: q } : { [p.id]: p, [q.id]: q };
  return {
    sequence: ++observationSequence,
    collected: new Date().toISOString(),
    complete: true,
    processes,
    rows: Object.values(processes)
      .map((p) => ({
        id: 'socket-' + p.pid,
        owners: [p.id],
        ownership_category: 'visible-holder',
        state: 'Established',
        direction: 'Unknown',
        initiation: { state: 'unknown', source: 'synthetic', reason: 'Synthetic layout fixture' },
        socket: {
          protocol: 'tcp',
          local: '[::1]:44001',
          remote: '[2001:db8::1]:50000',
          uid: 1000,
          state: 1,
        },
        traffic: {
          available: true,
          partial: false,
          state: 'measured',
          since: 'synthetic-baseline',
          definition: 'tcp-transport-payload',
          uploaded: observationSequence * 200,
          downloaded: observationSequence * 400,
          upload_bps: 200,
          download_bps: 400,
          reason: 'SYNTHETIC display rates — not collector evidence',
        },
      }))
      .concat(exited ? [] : extraRows()),
  };
}
// SYNTHETIC: known outgoing initiation, shared holders and unidentified ownership.
function extraRows() {
  const base = (id, owners, category, local, remote, initiation, extra = {}) => ({
    id,
    owners,
    ownership_category: category,
    state: 'Established',
    direction: 'Unknown',
    initiation,
    socket: { protocol: 'tcp', local, remote, uid: 1000, state: 1 },
    traffic: {
      available: true,
      partial: false,
      state: 'measured',
      since: 'synthetic-baseline',
      definition: 'tcp-transport-payload',
      uploaded: observationSequence * 200,
      downloaded: observationSequence * 400,
      upload_bps: 200,
      download_bps: 400,
      reason: 'SYNTHETIC display rates — not collector evidence',
    },
    ...extra,
  });
  return [
    base('socket-out', [p.id], 'visible-holder', '[::1]:44002', '[2001:db8::2]:443', {
      state: 'known',
      direction: 'outgoing',
      source: 'synthetic',
      reason: 'SYNTHETIC initiated by this process',
    }),
    base(
      'socket-shared',
      [p.id, q.id],
      'shared',
      '[::1]:44003',
      '[2001:db8::3]:443',
      { state: 'unknown', source: 'synthetic', reason: 'SYNTHETIC shared holders' },
      { display_application: application },
    ),
    base('socket-unknown', [], 'unknown', '[::1]:44004', '[2001:db8::4]:80', {
      state: 'unknown',
      source: 'synthetic',
      reason: 'SYNTHETIC no holder',
    }),
  ];
}
let observedSnapshot;
function view() {
  const a = observedSnapshot || activity(),
    incoming = dir('incoming', [ref(appRule)]),
    outgoing = dir('outgoing');
  return {
    snapshot: {
      generation: 'g',
      token: exited ? 'exit' : 'live',
      sequence: String(++sequence),
      evaluated_at: new Date().toISOString(),
      meaning: 'SYNTHETIC current policy',
    },
    activity_sequence: String(a.sequence),
    activity_collected: a.collected,
    activity_available: true,
    complete: true,
    applications: [
      {
        ref: 'appref',
        identity: { key: application.key, revision: 'r', uid: 1000 },
        process_ids: Object.keys(a.processes),
        incoming,
        outgoing,
      },
    ],
    processes: [p, q].map((p) => ({
      ref: 'ref-' + p.pid,
      process_id: p.id,
      application_ref: 'appref',
      target: target(p.pid),
      state: p.pid === 101 && exited ? 'inactive' : 'active',
      reason:
        p.pid === 101 && exited
          ? 'Process exited; old target cannot rebind'
          : 'SYNTHETIC pinned instance',
      precedence: 'matching-process-before-application',
      incoming: dir('incoming', p.pid === 101 ? [ref(processRule), ref(scopedRule)] : []),
      outgoing,
      application_incoming: incoming,
      application_outgoing: outgoing,
    })),
    rows: a.rows.map((r) => ({
      row_id: r.id,
      status:
        r.owners.length === 1 ? 'observed_native' : r.owners.length ? 'shared' : 'unattributed',
      application_ref: 'appref',
      reason: 'SYNTHETIC',
      decision_authority: false,
    })),
  };
}
// Synthetic controller only. A preview cannot authorize a different request.
// No write is accepted unless the next UI action explicitly expects it.
let allowEdits = true,
  deleteSupported = true,
  expectedWrite,
  latestPreview;
const unrelated = [appRule, processRule, scopedRule];
const unchanged = structuredClone(unrelated);
const writes = [];
const saved = () => [...unrelated, ...stoppedRules];
const versionOf = ({ id, version }) => ({ id, version });
const logRule = (step, data) =>
  fs.appendFileSync(path.join(run, 'rule-actions.jsonl'), JSON.stringify({ step, data }) + '\n');

function controller(req, result) {
  assert.equal(allowEdits, true);
  assert.equal(req.generation, 'g');
  const current = stoppedRules.find((r) => r.id === req.id);
  if (req.operation === 'rule-preview') {
    latestPreview = req;
    const source = current || stoppedRules.find((r) => r.id === req.basis_rule_id);
    assert.ok(source);
    if (current) assert.equal(req.expected_version, current.version);
    for (const key of ['application', 'revision', 'uid'])
      assert.equal(req.rule.filter[key], source.filter[key]);
    result.saved_rule = {
      ...req.rule,
      id: current?.id || 'preview-only',
      version: (current?.version || 0) + 1,
    };
    result.scope_preview = 'SYNTHETIC review of ' + source.id;
    logRule('preview', req);
    return;
  }
  logRule('write', req);
  assert.ok(expectedWrite, 'unrequested controller mutation: ' + JSON.stringify(req));
  const { request, reject } = expectedWrite;
  expectedWrite = undefined;
  assert.deepEqual(req, request);
  writes.push(req);
  if (reject) {
    if (reject === 'version_conflict') assert.notEqual(req.expected_version, current.version);
    result.error_code = reject;
    result.error = 'SYNTHETIC ' + reject;
  } else if (req.operation === 'rule-save') {
    result.saved_rule = {
      ...req.rule,
      id: current?.id || 'created-rule',
      version: (current?.version || 0) + 1,
      created: current?.created || new Date().toISOString(),
    };
    if (current) stoppedRules[stoppedRules.indexOf(current)] = result.saved_rule;
    else stoppedRules.push(result.saved_rule);
  } else if (req.operation === 'rule-delete') {
    assert.equal(current.version, req.expected_version);
    result.deleted_rule = versionOf(current);
    stoppedRules.splice(stoppedRules.indexOf(current), 1);
  } else {
    assert.equal(req.operation, 'application-rule-delete');
    result.deleted_rules = stoppedRules.map(versionOf);
    stoppedRules.length = 0;
  }
  assert.deepEqual(unrelated, unchanged);
  logRule('after', { error: result.error_code, inventory: saved().map(versionOf) });
}

let exiting = false;
const handler = (monitor) => (s) =>
  s.once('data', (raw) => {
    if (disconnected) {
      s.destroy();
      return;
    }
    const req = JSON.parse(raw),
      result = {
        version: 1,
        generation: 'g',
        mode: monitor ? 'host-monitor' : 'daemon-monitor',
        read_only: monitor,
        server_time: new Date().toISOString(),
        capabilities: [
          'explicit-administrator-v1',
          'policy-explanations-v1',
          'process-instance-rules-v1',
          'observed-rule-create-v1',
          'stored-ask-v1',
          ...(deleteSupported ? ['conditional-rule-delete-v1', 'application-rule-delete-v1'] : []),
          'rule-from-basis-v1',
        ],
        permissions: {
          role: 'administrator',
          observation_scope: 'machine',
          policy_scope: 'machine',
          can_manage_rules: allowEdits,
          can_decide: false,
        },
        events: [],
        rules: saved(),
        rule_states: {
          'application-rule': {
            target_scope: 'application',
            state: 'active',
            reason: 'Application',
          },
          'process-rule': {
            target_scope: 'process',
            state: exited ? 'inactive' : 'active',
            reason: exited ? 'Process exited' : 'Live',
          },
        },
        enforcement: { state: 'stopped' },
        activity: activity(),
      };
    const reading = req.operation === 'list' || req.operation === 'policy-view';
    if (exiting) assert.ok(reading, 'unexpected request during teardown: ' + req.operation);
    if (monitor && result.activity) observedSnapshot = result.activity;
    if (req.operation === 'policy-view') result.policy_view = view();
    else if (req.operation !== 'list') {
      if (
        monitor ||
        !['rule-preview', 'rule-save', 'rule-delete', 'application-rule-delete'].includes(
          req.operation,
        )
      )
        mutations++;
      else controller(req, result);
    }
    // Electron may close the last polling socket while app.exit() is running.
    // Failed writes during the journey or to a mutation must still fail the test.
    s.once('error', (err) => {
      if (!exiting || !reading || err.code !== 'EPIPE' || err.syscall !== 'write') throw err;
      logRule('poll-disconnected-on-exit', { operation: req.operation, monitor });
    });
    s.end(JSON.stringify(result) + '\n');
  });
const server = net.createServer(handler(false)),
  observer = net.createServer(handler(true));
const endpoint = path.join(run, 's');
await new Promise((r) => server.listen(endpoint, r));
await new Promise((r) => observer.listen(endpoint + '.monitor', r));
let app;
const wait = async (fn) => {
  for (let end = Date.now() + 15000; Date.now() < end;) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw Error('Timeout ' + fn);
};
async function exerciseRuleChanges(page, stopped, shot) {
  const panel = page.locator('#infoRules');
  const card = (id) => panel.locator('[data-rule-id="' + id + '"]');
  const dialog = page.locator('#confirmation');
  const editor = page.locator('#ruleEditor');
  const read = () => page.evaluate(async () => (await window.flowgate.snapshot()).control);
  const hasText = (selector, pattern) =>
    wait(async () => pattern.test(await page.locator(selector).innerText()));
  const synced = async () => {
    const revisions = (rules) =>
      JSON.stringify(rules.map(versionOf).sort((a, b) => a.id.localeCompare(b.id)));
    await wait(async () => revisions((await read()).rules) === revisions(saved()));
    assert.deepEqual(unrelated, unchanged);
  };
  const submit = async (button, request, reject) => {
    const before = writes.length;
    const prior = structuredClone(saved());
    expectedWrite = { request: { version: 1, generation: 'g', ...request }, reject };
    await page.locator(button).click();
    await wait(() => writes.length === before + 1);
    if (reject) assert.deepEqual(saved(), prior);
    else await synced();
  };
  const selectApp = async () => {
    await stopped.locator('.name').click();
    await hasText('#selectedName', /stopped-fixture/);
    const list = panel.locator('.rule-details');
    await list.waitFor();
    if (!(await list.evaluate((d) => d.open))) await list.locator('summary').click();
  };
  const preview = async (source, action, port, disabled = false) => {
    const creating = !source;
    const id = source?.id || '';
    await wait(
      async () =>
        latestPreview?.id === id &&
        latestPreview.expected_version === source?.version &&
        latestPreview.rule.action === action &&
        latestPreview.rule.filter.remote_port === port &&
        latestPreview.rule.disabled === disabled &&
        (await page.locator('#saveRule').isEnabled()),
    );
    assert.match(await page.locator('#editorApplication').innerText(), /stopped-fixture.*incoming/);
    const scope = await page.locator('#scopeSummary').innerText();
    assert.match(scope, /Application · all instances/);
    assert.match(scope, new RegExp(action + ' incoming TCP connections', 'i'));
    assert.match(scope, new RegExp('any remote address · any local port · remote port ' + port));
    assert.equal(scope.includes('saved disabled'), disabled);
    const { rule: candidate, ...header } = latestPreview;
    assert.deepEqual(header, {
      version: 1,
      generation: 'g',
      operation: 'rule-preview',
      id,
      event_id: '',
      ...(creating ? { basis_rule_id: 'stopped-in-a' } : { expected_version: source.version }),
    });
    assert.deepEqual(candidate.filter, {
      application: 'saved-fixture',
      revision: 'r',
      uid: 1000,
      direction: 'incoming',
      protocol: 'tcp',
      remote_address: '*',
      remote: '',
      local_port: 0,
      remote_port: port,
    });
    assert.equal(candidate.created, source?.created ?? '0001-01-01T00:00:00Z');
    assert.equal(candidate.id, id);
    assert.equal(candidate.version, source?.version ?? 0);
    assert.equal(candidate.schema, 2);
    assert.equal(candidate.priority, 100);
    assert.equal(candidate.executable, '/synthetic/stopped-fixture');
    assert.equal(candidate.expires, '0001-01-01T00:00:00Z');
    assert.ok(!candidate.share_with_root);
    return { ...latestPreview, operation: 'rule-save' };
  };
  const save = async (request, reject) => {
    await submit('#saveRule', request, reject);
    if (reject) {
      await hasText('#editorFeedback', new RegExp(reject));
      assert.ok(await page.locator('#saveRule').isDisabled());
      return;
    }
    await editor.waitFor({ state: 'hidden' });
    const updated = stoppedRules.find((r) => r.id === (request.id || 'created-rule'));
    await wait(async () =>
      (await card(updated.id).locator('.activity-rule-expiry').getAttribute('title')).includes(
        updated.id + ' · version ' + updated.version,
      ),
    );
    assert.match(await card(updated.id).innerText(), new RegExp(updated.action, 'i'));
    assert.equal(
      await card(updated.id).locator('.rule-enabled-state').innerText(),
      updated.disabled ? 'Disabled' : 'Enabled (stored)',
    );
    return updated;
  };
  const open = async (r) => {
    await card(r.id).getByRole('button', { name: 'Advanced…' }).click();
    await editor.waitFor();
    assert.equal(await page.locator('#editRemote').inputValue(), String(r.filter.remote_port));
    assert.equal(await page.locator('#editAction').inputValue(), r.action);
  };
  await page.setViewportSize({ width: 1400, height: 900 });
  await selectApp();
  assert.match(await card('stopped-in-a').innerText(), /remote port 443\b/);
  assert.equal(await card('application-rule').count(), 0);
  await shot('07-stopped-details');

  // Change revision behind a reviewed draft. Its first Save must still name
  // the old version. Reload is explicit and keeps the entered Block.
  const source = stoppedRules[0];
  await open(source);
  await preview(source, 'allow', 443);
  await page.selectOption('#editAction', 'block');
  const stale = await preview(source, 'block', 443);
  assert.match(await page.locator('#scopeSummary').innerText(), /disconnect verified TCP/);
  stoppedRules[0] = { ...source, version: 2, priority: 99 };
  await synced();
  await save(stale, 'version_conflict');
  await shot('08-stale-review');
  await page.locator('#reloadRule').click();
  const updated = await save(await preview(stoppedRules[0], 'block', 443));
  assert.equal(updated.version, 3);

  // Create from the selected saved application. Edit only that new rule.
  await panel.getByRole('button', { name: 'Add rule' }).click();
  await editor.waitFor();
  await page.selectOption('#editProtocol', 'tcp');
  await page.selectOption('#editAction', 'ask');
  await page.locator('#anyRemote').uncheck();
  await page.fill('#editRemote', '9443');
  const added = await save(await preview(undefined, 'ask', 9443));
  assert.equal(added.id, 'created-rule');
  await open(added);
  await page.locator('#editEnabled').uncheck();
  const off = await save(await preview(added, 'ask', 9443, true));
  await open(off);
  await page.locator('#editEnabled').check();
  await page.selectOption('#editAction', 'allow');
  const enabled = await save(await preview(off, 'allow', 9443));
  await shot('09-confirmed-edits');
  const remove = async () => {
    await card(enabled.id).getByRole('button', { name: 'Delete…' }).click();
    await dialog.waitFor();
    assert.equal(await page.locator('#confirmTitle').innerText(), 'Delete rule');
    const text = await page.locator('#confirmText').innerText();
    assert.match(text, /stopped-fixture.*incoming tcp.*9443/);
    assert.ok(
      text.includes('Rule ' + enabled.id + ', version ' + enabled.version + ', generation g'),
    );
  };
  const cancel = async () => {
    const before = writes.length;
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await dialog.waitFor({ state: 'hidden' });
    await synced();
    assert.equal(writes.length, before);
    logRule('cancelled', { writes: before });
  };
  await remove();
  await shot('10-delete-cancel');
  await cancel();
  const deletion = { operation: 'rule-delete', id: enabled.id, expected_version: enabled.version };
  await remove();
  await submit('#confirmYes', deletion, 'forbidden');
  await hasText('#feedback', /SYNTHETIC forbidden/);
  await remove();
  const displayed = await page.locator('#confirmText').innerText();
  // Native modal dialogs prevent pointer selection underneath them. Deliver a
  // concurrent selection through the same presentation channel as Activity.
  const next = await page.locator('#rows tr[data-id^="app:synthetic"]').getAttribute('data-id');
  await page.evaluate(
    (selection) => window.flowgate.paneUpdate({ selection, generation: 'g' }),
    next,
  );
  await wait(
    async () =>
      (await page.locator('#rows tr[aria-selected=true]').getAttribute('data-id')) === next,
  );
  assert.equal(await page.locator('#confirmText').innerText(), displayed);
  logRule('selection-changed', { next, displayed });
  await submit('#confirmYes', deletion);
  await hasText('#feedback', /matching conditional acknowledgement/);
  await selectApp();
  assert.equal(await card(enabled.id).count(), 0);

  const all = panel.getByRole('button', { name: 'Delete all app rules…' });
  await all.click();
  await hasText('#confirmText', /Delete 3 saved application rules for .*stopped-fixture/);
  await shot('11-delete-application');
  await cancel();
  // A bulk delete cannot quietly switch to a newer rule revision. The main
  // process detects the changed review before any request reaches the daemon.
  await all.click();
  await dialog.waitFor();
  stoppedRules[1] = { ...stoppedRules[1], version: 2, priority: 98 };
  await synced();
  await page.locator('#confirmYes').click();
  await hasText('#feedback', /Rules or controller changed/);
  assert.equal(writes.length, 7);
  assert.equal(stoppedRules.length, 3);
  logRule('stale-batch-refused', stoppedRules.map(versionOf));
  deleteSupported = false;
  await wait(async () => !(await read()).capabilities.includes('conditional-rule-delete-v1'));
  await wait(() => all.isDisabled());
  assert.ok(await card('stopped-in-a').getByRole('button', { name: 'Delete…' }).isDisabled());
  logRule('delete-capability-absent', { writes: writes.length });
  deleteSupported = true;
  await wait(() => all.isEnabled());
  await all.click();
  await dialog.waitFor();
  // Revoking editing authority while review is open closes it without dispatch.
  allowEdits = false;
  await dialog.waitFor({ state: 'hidden' });
  await hasText('#feedback', /No rules deleted/);
  await wait(() => panel.getByRole('button', { name: 'Add rule' }).isDisabled());
  assert.equal(await panel.locator('.activity-rule-actions').count(), 0);
  assert.equal(await all.count(), 0);
  logRule('edit-authority-revoked', { writes: writes.length });
  await shot('12-read-only');
  allowEdits = true;
  await wait(() => all.isEnabled());
  await all.click();
  await dialog.waitFor();
  assert.equal(await page.locator('#confirmYes').innerText(), 'Delete all');
  await submit('#confirmYes', {
    operation: 'application-rule-delete',
    application_rule_delete: {
      application: 'saved-fixture',
      uid: 1000,
      rules: [
        versionOf(updated),
        { id: 'stopped-in-b', version: 2 },
        { id: 'stopped-out', version: 1 },
      ],
    },
  });
  await hasText('#feedback', /Deleted 3 saved application rules/);
  await stopped.waitFor({ state: 'detached' });
  assert.equal(writes.length, 8);
  assert.deepEqual(saved(), unchanged);
  await page.locator('#rows tr[data-id^="app:synthetic"] .name').click();
  assert.equal(await card('application-rule').count(), 1);
  assert.equal(await card('stopped-in-a').count(), 0);
  await shot('13-other-app-preserved');
}

try {
  fs.writeFileSync(prefs, '{}');
  app = await _electron.launch({
    executablePath: electron,
    chromiumSandbox: true,
    args: [
      '--ozone-platform=wayland',
      path.join(root, 'electron'),
      '--observer',
      endpoint + '.monitor',
      '--control',
      endpoint,
    ],
    env: {
      ...process.env,
      WAYLAND_DISPLAY: process.env.WAYLAND_DISPLAY || 'wayland-0',
      XDG_CACHE_HOME: path.join(run, 'cache'),
      TMPDIR: path.join(root, '.workspace/tmp'),
    },
  });
  const actual = await app.evaluate(() => ({
    path: process.execPath,
    version: process.versions.electron,
  }));
  assert.equal(fs.realpathSync(actual.path), electron);
  console.log('Electron', JSON.stringify({ ...actual, sha256: digest }));
  await wait(() => app.windows().some((w) => w.url() === 'flowgate://app/index.html'));
  const page = app.windows().find((w) => w.url() === 'flowgate://app/index.html');
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  const shot = (name, p = page) => p.screenshot({ path: path.join(run, name + '.png') });
  await page.setViewportSize({ width: 1280, height: 656 });
  await wait(async () => (await page.locator('#rows tr[data-id^="app:"]').count()) > 0);
  await page.click('#expand');
  const stopped = page.locator('#rows tr[data-id^="app:saved-fixture"]');
  const popup = page.locator('.quick-rule-editor');
  const incoming = stopped.locator('[data-direction=incoming]');
  assert.equal(await incoming.locator('.scoped-hint').textContent(), '+2');
  await incoming.click();
  await popup.waitFor();
  assert.match(await popup.innerText(), /Incoming rules/);
  for (const action of ['qs:stopped-in-a:block', 'qs:stopped-in-b:allow'])
    await wait(() => popup.locator(`[data-focus="${action}"]`).isEnabled());
  assert.equal(await popup.locator('[data-rule-id="stopped-out"]').count(), 0);
  await page.keyboard.press('Escape');
  await stopped.locator('[data-direction=outgoing]').click();
  assert.match(await popup.innerText(), /Outgoing rules/);
  await wait(() => popup.locator('[data-focus="qs:stopped-out:block"]').isEnabled());
  assert.equal(await popup.locator('[data-rule-id="stopped-in-a"]').count(), 0);
  await page.keyboard.press('Escape');
  await page.locator('#rows tr[data-id^="process:"] .name').last().click();
  const original = page.locator('#rows tr[data-id^="process:"]').first();
  await original.locator('[data-direction=incoming]').click();
  await page.locator('.quick-popup').waitFor();
  await wait(async () => /Process 101/.test(await page.locator('.quick-popup').innerText()));
  assert.equal(
    await page.locator('.quick-popup .qs-row').count(),
    2,
    'multiple rules have exact separate controls',
  );
  assert.equal(await page.locator('[data-focus="qs:scoped-rule:allow"]').count(), 1);
  await page.waitForTimeout(1100);
  assert.match(
    await page.locator('.quick-popup').innerText(),
    /Process 101/,
    'polling cannot retarget popup',
  );
  assert.equal(
    await page.locator('tr[aria-selected=true]').getAttribute('data-id'),
    await original.getAttribute('data-id'),
  );
  const rects = await page.evaluate(() => ({
    a: document
      .querySelector('#rows tr[data-id^="process:"] [data-direction=incoming]')
      .getBoundingClientRect()
      .toJSON(),
    p: document.querySelector('.quick-popup').getBoundingClientRect().toJSON(),
  }));
  assert.ok(Math.abs(rects.a.left - rects.p.left) < 10, 'table popup anchored to clicked strip');
  await page.screenshot({ path: path.join(run, 'table-popup-after.png') });
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('.quick-popup').count(), 0);
  await original.locator('[data-direction=outgoing]').focus();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Enter');
  assert.equal(mutations, 0, 'opening keys cannot mutate');
  await page.locator('#search').click();
  assert.equal(await page.locator('.quick-popup').count(), 0);
  await page.locator('#rows tr[data-id^="process:"] .name').first().click();
  await shot('01-main-before');
  const processRow = page.locator('#rows tr[data-id^="process:"]').first();
  await processRow.locator('.name').dblclick();
  assert.equal(
    await page.locator('#rows tr[data-id^="socket-"]').count(),
    3,
    'double click collapses selected process only',
  );
  await processRow.locator('.name').dblclick();
  assert.equal(
    await page.locator('#rows tr[data-id^="socket-"]').count(),
    5,
    'double click expands children',
  );
  await page.locator('#infoPaneControls summary').click();
  await page.locator('[data-undock=info]').click();

  const pane = async (kind) => {
    const url = 'flowgate://app/pane.html?pane=' + kind;
    await wait(async () => app.windows().some((p) => p.url() === url));
    const p = app.windows().find((p) => p.url() === url);
    await p.locator('#paneUnits').waitFor();
    return p;
  };
  const info = await pane('info');
  info.on('pageerror', (e) => errors.push(String(e)));
  await stopped.locator('.name').click();
  await wait(async () => /stopped-fixture/.test(await info.locator('#selectedName').innerText()));
  const detachedDrafts = await info.evaluate(async () => {
    const selected = await window.flowgate.ruleDraft({ id: 'stopped-in-a' });
    const basis = await window.flowgate.ruleDraft({
      basis: { rule: 'stopped-out', direction: 'incoming' },
    });
    const foreign = await window.flowgate
      .ruleDraft({ id: 'application-rule' })
      .catch((error) => String(error));
    return { id: selected.rule.id, filter: basis.rule.filter, foreign };
  });
  assert.equal(detachedDrafts.id, 'stopped-in-a');
  assert.equal(detachedDrafts.filter.application, 'saved-fixture');
  assert.equal(detachedDrafts.filter.direction, 'incoming');
  assert.match(detachedDrafts.foreign, /Saved rule does not belong to selected target/);
  await page.locator('#rows tr[data-id^="process:"] .name').first().click();
  await page.locator('#trafficGraph .pane-menu summary').click();
  await page.locator('[data-undock=chart]').click();
  const chart = await pane('chart');
  chart.on('pageerror', (e) => errors.push(String(e)));
  const mainURL = 'flowgate://app/index.html';
  const idleURL = 'flowgate://app/prompt.html?request=__idle__&generation=__idle__';
  const windows = () =>
    app.evaluate(({ BrowserWindow }) =>
      BrowserWindow.getAllWindows().map((w) => ({
        url: w.webContents.getURL(),
        visible: w.isVisible(),
        minimized: w.isMinimized(),
        id: w.id,
      })),
    );
  const ids = new Map();
  const verifyWindows = async (panes, visible = true) => {
    const expected = [
      mainURL,
      idleURL,
      ...panes.map((kind) => 'flowgate://app/pane.html?pane=' + kind),
    ].sort();
    await wait(async () => {
      const current = await windows();
      return (
        current.length === expected.length &&
        current.every(
          (w) => w.url === idleURL || (w.visible === visible && (!visible || !w.minimized)),
        )
      );
    });
    const current = await windows();
    console.log('SYNTHETIC windows', JSON.stringify(current));
    assert.deepEqual(current.map((w) => w.url).sort(), expected);
    assert.deepEqual(
      app
        .windows()
        .map((w) => w.url())
        .sort(),
      expected,
    );
    for (const w of current) {
      if (!ids.has(w.url)) ids.set(w.url, w.id);
      assert.equal(w.id, ids.get(w.url), 'window replaced: ' + w.url);
    }
    // KWin may map the idle shell. Its request reference and lack of
    // actionable permission controls are independent of compositor visibility.
    const idle = app.windows().find((w) => w.url() === idleURL);
    assert.equal(await idle.getByRole('button', { name: /allow|block/i }).count(), 0);
  };
  await verifyWindows(['info', 'chart']);
  const idle = app.windows().find((w) => w.url() === idleURL);
  idle.on('pageerror', (e) => errors.push(String(e)));
  // Isolated negative bridge contract for a nonexistent request. The idle
  // sender must be refused in main, before any controller operation.
  await assert.rejects(
    idle.evaluate(() =>
      window.flowgate.decide({
        id: 'synthetic-no-such-request',
        generation: 'g',
        action: 'block',
        scope: 'once',
      }),
    ),
    /Permission presentation is transitioning/,
  );
  assert.equal(mutations, 0);
  console.log('PASS idle decision rejected by main');
  await info.selectOption('#paneUnits', 'Mbit');
  await wait(async () => (await page.locator('#displayUnits').inputValue()) === 'Mbit');
  await chart.selectOption('#paneSource', 'udp');
  await wait(async () => (await info.locator('#paneSource').inputValue()) === 'udp');
  await chart.selectOption('#paneSource', 'tcp');
  await page.locator('#rows tr[data-id^="process:"] .name').last().click();
  await wait(async () => /102/.test(await info.locator('#selectedName').innerText()));
  await shot('02-main-detached');
  await shot('03-info-detached', info);
  await shot('04-chart-detached', chart);
  assert.equal(await info.evaluate(() => typeof window.flowgate.ruleDelete), 'undefined');
  await info.locator('[data-focus="cell:process:incoming"]').click();
  await info.locator('.quick-popup').waitFor();
  await info.screenshot({ path: path.join(run, 'detached-popup-after.png') });
  await info.keyboard.press('Escape');
  assert.equal(await info.locator('.quick-popup').count(), 0);
  for (const selector of ['.blocker-glyph', '.cell-text']) {
    await info.locator('[data-focus="cell:process:incoming"] ' + selector).click();
    await info.locator('.quick-popup').waitFor();
    await info.keyboard.press('Escape');
  }
  const td = info.locator('[data-focus="cell:process:incoming"]').locator('..');
  const tdBox = await td.boundingBox();
  await td.click({ position: { x: tdBox.width - 1, y: tdBox.height - 1 } });
  await info.locator('.quick-popup').waitFor();
  await info.keyboard.press('Escape');
  await info.locator('.unsupported-family').filter({ hasText: 'Limit' }).click();
  assert.equal(await info.locator('.quick-popup').count(), 0);
  await info.setViewportSize({ width: 330, height: 280 });
  await info.locator('[data-focus="cell:process:outgoing"]').click();
  const box = await info.locator('.quick-popup').boundingBox();
  assert.ok(box.x >= 0 && box.y >= 0 && box.x + box.width <= 330 && box.y + box.height <= 280);
  await info.keyboard.press('Escape');
  await info.setViewportSize({ width: 500, height: 650 });
  await chart.locator('[data-series=download]').click();
  assert.equal(await chart.locator('[data-series=download]').getAttribute('aria-pressed'), 'false');
  await wait(async () => {
    const g = await page.evaluate(async () =>
      window.flowgate.graph({
        id: (await window.flowgate.paneSnapshot()).presentation.selection,
        seconds: 600,
      }),
    );
    return g.points.length >= 8;
  });
  await page.evaluate(() => window.flowgate.paneUpdate({ chart: { seconds: 5 } }));
  await chart.locator('#trafficCanvas').focus();
  await chart.keyboard.press('-');
  await chart.keyboard.press('ArrowLeft');
  await wait(async () => await chart.locator('#graphSample').isVisible());
  await chart.locator('#graphPause').click();
  await wait(
    async () => (await chart.locator('#graphPause').getAttribute('aria-pressed')) === 'true',
  );
  await chart.locator('#trafficCanvas').press('PageUp');
  await wait(
    async () => (await chart.locator('#graphPause').getAttribute('aria-pressed')) === 'false',
  );
  await wait(
    async () =>
      (await page.evaluate(() => window.flowgate.paneSnapshot())).presentation.chart.end !==
      undefined,
  );
  const colors = async () =>
    chart.evaluate(() => ({
      download: getComputedStyle(document.querySelector('button[data-series=download]')).color,
      upload: getComputedStyle(document.querySelector('button[data-series=upload]')).color,
      sampleDown: getComputedStyle(document.querySelector('[data-sample-series=download]')).color,
      sampleUp: getComputedStyle(document.querySelector('[data-sample-series=upload]')).color,
    }));
  // build.mjs ships signal-deck.css. Check both rendered legends against that palette.
  const expected = {
    download: 'rgb(49, 230, 226)',
    upload: 'rgb(193, 148, 255)',
    sampleDown: 'rgb(49, 230, 226)',
    sampleUp: 'rgb(193, 148, 255)',
  };
  assert.deepEqual(await colors(), expected);
  await chart.screenshot({ path: path.join(run, 'chart-colors-after.png') });
  for (const key of ['download', 'upload']) {
    await chart.locator('button[data-series=' + key + ']').click();
    assert.deepEqual(await colors(), expected, 'hiding a series never swaps identity colors');
  }
  await chart.selectOption('#paneUnits', 'KB');
  assert.deepEqual(await colors(), expected);
  await chart.selectOption('#paneSource', 'udp');
  await chart.selectOption('#paneSource', 'tcp');
  await chart.locator('#graphLive').click();
  disconnected = true;
  await wait(
    async () => !(await page.evaluate(() => window.flowgate.snapshot())).observation.connected,
  );
  await wait(async () =>
    /Controller disconnected/.test(await info.locator('#paneEnforcement').innerText()),
  );
  assert.match(await info.locator('#paneEnforcement').innerText(), /protection unknown/);
  disconnected = false;
  await wait(
    async () => (await page.evaluate(() => window.flowgate.snapshot())).observation.connected,
  );
  await wait(async () =>
    /Firewall stopped/.test(await info.locator('#paneEnforcement').innerText()),
  );
  const history = await page.evaluate(async () =>
    window.flowgate.graph({
      id: (await window.flowgate.paneSnapshot()).presentation.selection,
      seconds: 600,
    }),
  );
  assert(
    history.points.some((p) => p.breakBefore),
    'reconnect remains a gap',
  );
  const mainID = ids.get(mainURL);
  await app.evaluate(({ BrowserWindow }, id) => BrowserWindow.fromId(id).hide(), mainID);
  await verifyWindows(['info', 'chart'], false);
  await app.evaluate(({ BrowserWindow }, id) => BrowserWindow.fromId(id).show(), mainID);
  await verifyWindows(['info', 'chart']);
  // Closing a native pane can destroy the renderer before Playwright gets
  // the click reply. Require both the close event and the new pane state.
  const closePane = async (target, name, kind, expected) => {
    await Promise.all([
      target.waitForEvent('close'),
      target
        .getByRole('button', { name, exact: true })
        .click()
        .catch((error) => {
          if (
            !target.isClosed() ||
            !error.message.includes('Target page, context or browser has been closed')
          )
            throw error;
        }),
    ]);
    const { presentation } = await page.evaluate(() => window.flowgate.paneSnapshot());
    assert.equal(presentation.panes[kind], expected);
  };
  await closePane(info, 'Dock', 'info', 'docked');
  await verifyWindows(['chart']);
  assert.equal(await page.locator('#infoRules').isVisible(), true);
  await closePane(chart, 'Close pane', 'chart', 'hidden');
  await verifyWindows([]);
  await page.locator('.toolbar-window-menu summary').click();
  await page.locator('.toolbar-window-menu [data-pane=chart]').click();
  await wait(async () => await page.locator('#trafficGraph').isVisible());
  assert.equal(
    await page.locator('#graphValues [data-series=download]').getAttribute('aria-pressed'),
    'true',
  );
  await page.setViewportSize({ width: 860, height: 600 });
  await shot('06-narrow-redocked');
  assert.equal(mutations, 0);
  assert.equal(writes.length, 0);
  assert.equal(latestPreview, undefined);
  await exerciseRuleChanges(page, stopped, shot);
  assert.deepEqual(errors, []);
  assert.equal(mutations, 0);
  console.log(
    JSON.stringify(
      {
        run,
        synthetic: true,
        windowsFinal: app.windows().length,
        writes: writes.length,
        unexpected: mutations,
        errors,
      },
      null,
      2,
    ),
  );
} catch (e) {
  if (app) {
    const p = app.windows().find((w) => w.url() === 'flowgate://app/index.html');
    if (p) {
      await p.screenshot({ path: path.join(run, 'failure.png') }).catch(() => {});
      console.error(await p.locator('body').innerText());
    }
    console.error(
      await app.evaluate(({ BrowserWindow }) =>
        BrowserWindow.getAllWindows().map((w) => [
          w.webContents.getURL(),
          w.isVisible(),
          w.isMinimized(),
        ]),
      ),
    );
    for (const pane of app.windows().filter((w) => w.url().includes('pane='))) {
      console.error(await pane.locator('body').innerText());
      await pane.screenshot({
        path: path.join(run, new URL(pane.url()).searchParams.get('pane') + '-failure.png'),
      });
    }
  }
  throw e;
} finally {
  if (app) {
    exiting = true;
    await app.evaluate(({ app }) => app.exit()).catch(() => {});
    await app.close().catch(() => {});
  }
  server.close();
  observer.close();
  if (old) fs.writeFileSync(prefs, old);
  else if (fs.existsSync(prefs)) fs.unlinkSync(prefs);
}
