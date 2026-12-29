// FLOWGATE_TEST_POPUP_POLISH=scoped | scoped-layout | scoped-recording
// uses permission-popup-layout.mjs's actual Electron app and private Unix sockets.
// This is a scripted controller, not an implementation of policy or packet delivery.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const durations = new Map([
  [15, '15 s'], [30, '30 s'], [60, '1 min'], [300, '5 min'],
  [600, '10 min'], [1800, '30 min'], [3600, '1 hour'],
]);
const narrow = { identity: 'process', protocol: 'current', address: 'current', port: 'current', network: 'current' };
const hex = n => n.toString(16).padStart(32, '0');
const iso = t => new Date(t).toISOString();
const host = s => s.slice(0, s.lastIndexOf(':')).replace(/^\[|\]$/g, '');
const service = f => Number((f.direction === 'incoming' ? f.local : f.remote).split(':').at(-1));
const shots = process.env.FLOWGATE_CAPTURE_DIR;
const wait = async (condition, label) => {
  const end = Date.now() + 8000;
  do {
    if (await condition()) return;
    await sleep(30);
  } while (Date.now() < end);
  throw Error('Timed out waiting for ' + label);
};

export function fixture({ generation, request, publish }) {
  let sequence = 0, offset = 0, events = [], active = [], ends = [];
  const now = () => Date.now() + offset;
  const previews = new Map(), submitted = [], revoked = [], held = [], calls = [];
  const ctrl = {
    reviews: 0, lists: 0, supported: true, lifetime: 30000, deadline: 180000, fault: '',
    durations: [...durations.keys()],
    // These are scripted replies, independently controlling the estimate
    // and the eventual settlement in a race against another client.
    estimate: 1, settle: [], advance(ms) { offset += ms; },
    get active() { return active; },
    set(batch) {
      events = batch;
      publish(events);
    },
    release() {
      ctrl.fault = '';
      for (const send of held.splice(0)) send();
    },
    retire(id, reason) {
      const row = active.find(p => p.id === id);
      assert(row, 'retirement must refer to an active permission');
      active = active.filter(p => p !== row);
      ends.unshift({ id, uid: row.uid, reason, ended_at: iso(now()) });
    },
    event(n, { key = 'atlas-sync', name = 'Atlas Sync', incoming = false, protocol = 'udp',
      peer = '2001:db8::2', port = 443, identities = ['process', 'application'], zone = 'internet' } = {}) {
      const e = request(key, name, incoming ? 'incoming' : 'outgoing');
      const process = identities.includes('process');
      Object.assign(e, {
        id: hex(n), request_group: [key, protocol, e.flow.direction].join('-'),
        first_seen: iso(now() + n), deadline: iso(now() + ctrl.deadline),
        process_session: process ? 'process' : 'unsupported',
        scoped_temporary: { identities, protocols: ['current', protocol, 'both'], addresses: ['current', 'any'],
          ports: ['current', 'any'], networks: ['current'] },
      });
      if (!process) {
        e.process_session_reason = 'A single verified process is required for a process lifetime.';
        delete e.scope_previews['for-a-while'];
      }
      Object.assign(e.flow, {
        family: 'ipv6', protocol, interface_index: 3, netns: 'net:[77]',
        local: '[2001:db8::1]:' + (incoming ? port : 50000 + n),
        remote: '[' + peer + ']:' + (incoming ? 48000 + n : port),
        network_scope: { ...e.flow.network_scope, zone },
      });
      Object.assign(e.remembered_filter, { protocol, remote_address: peer,
        [incoming ? 'local_port' : 'remote_port']: port });
      if (protocol === 'udp') {
        e.decision_effects = { once_window_seconds: 30, once_scope: 'This app version, account and UDP flow.',
          allow_once: 'recheck', block_once: 'discard', allow_remember: 'recheck', block_remember: 'discard' };
        e.scope_previews.once = 'This application and UDP flow.';
      }
      return e;
    },
    eight() {
      const batch = Array.from({ length: 8 }, (_, i) => ({
        ...ctrl.event(i + 1), block_group: 'a'.repeat(128), block_group_count: 8,
      }));
      ctrl.set(batch);
      ctrl.estimate = batch.length;
      ctrl.settle = batch.map(e => e.id);
      return batch;
    },
    held, previews, calls, submitted, revoked,
  };
  function list() {
    ctrl.lists++;
    const server_time = iso(now());
    for (const p of active)
      if (Date.parse(p.expires_at) <= now()) ctrl.retire(p.id, 'expired');
    return {
      server_time, block_group_capability: 'grouped-block-once-v1',
      process_session_capability: 'process-session-v1', process_sessions: [],
      ...(ctrl.supported && {
        scoped_temporary_capability: 'scoped-temporary-v1',
        scoped_temporary_durations: ctrl.durations,
        scoped_temporary_permissions: ctrl.inventoryUnavailable ? undefined : active.map(p => ({
          ...p, remaining_ms: Math.max(0, Date.parse(p.expires_at) - now()),
        })),
        scoped_temporary_ends: ends,
      }),
    };
  }
  function preview(q, e) {
    const timed = q.operation === 'scoped-temporary-preview';
    const match = timed ? q.temporary_match : q.session_match;
    if (timed) {
      assert(ctrl.durations.includes(q.duration_seconds));
      const fields = e.scoped_temporary;
      for (const [k, values] of Object.entries({ identity: fields.identities, protocol: fields.protocols,
        address: fields.addresses, port: fields.ports, network: fields.networks }))
        assert(values.includes(match[k]), 'unsupported ' + k + ' in ' + JSON.stringify(match));
      assert.deepEqual(Object.keys(match).sort(), Object.keys(narrow).sort());
      ctrl.reviews++;
    }
    const a = e.attribution.application, owner = e.attribution.owners[0], f = e.flow;
    const permission = {
      id: (++sequence).toString(16).padStart(8, '0') + 'a'.repeat(24),
      event_id: e.id, action: q.action, direction: f.direction,
      protocol: timed && match.protocol !== 'current' ? match.protocol : f.protocol,
      application: a.key, application_name: a.name, executable: a.executable, revision: a.revision,
      kind: a.kind, pid: owner.pid, start: owner.start_ticks, uid: owner.uid,
      local_address: host(f.local), remote_address: match.address === 'any' ? '*' : host(f.remote),
      service_port: match.port === 'any' ? 0 : service(f),
      network_zone: f.network_scope.zone, network_revision: f.network_scope.revision,
      interface_index: f.interface_index, rule: 'default-ask',
      description: timed ? 'Matching pending and future requests under the same Ask policy. No saved rule.'
        : 'Only this process until it exits. Configured rules still apply.',
      ...(timed ? { lifetime: 'fixed', duration_seconds: q.duration_seconds, identity_scope: match.identity }
        : { lifetime: 'process' }),
    };
    const value = { token: hex(sequence).padStart(64, '0'), matching: ctrl.estimate,
      permission, expires_at: iso(Math.min(Date.parse(e.deadline), now() + ctrl.lifetime)) };
    previews.set(value.token, { request: q, value });
    return { [timed ? 'scoped_temporary_preview' : 'process_session_preview']: value };
  }
  function respond(q, socket) {
    if (['list', 'policy-view', 'decision-preview', 'request-rule-preview', 'decision-timeout-status'].includes(q.operation))
      return false;
    calls.push(q);
    assert.equal(q.generation, generation);
    assert.equal(q.version, 1);
    const send = fields => socket.end(JSON.stringify({
      version: 1, generation, server_time: iso(now()), mode: 'isolated-lab', read_only: false, ...fields,
    }) + '\n');
    const event = events.find(e => e.id === q.id);
    switch (q.operation) {
      case 'scoped-temporary-preview':
      case 'process-session-preview': {
        if (!event) {
          send({ error_code: 'stale_decision', error: 'Request expired' });
          break;
        }
        const value = preview(q, event);
        if (ctrl.fault === 'delay') held.push(() => send(value));
        else if (ctrl.fault === 'conflict') send({
          error_code: 'permission_conflict', error: 'An overlapping permission is already active',
        });
        else send(value);
        break;
      }
      case 'scoped-temporary-confirm': {
        const { request: checked, value } = previews.get(q.preview_token);
        assert.deepEqual(q, { ...checked, operation: 'scoped-temporary-confirm', preview_token: value.token });
        assert(event && Date.parse(value.expires_at) > now(), 'confirmation requires a current request and preview');
        submitted.push(q);
        const permission = { ...value.permission, expires_at: iso(now() + q.duration_seconds * 1000),
          remaining_ms: q.duration_seconds * 1000 };
        active.push(permission);
        assert(ctrl.settle.includes(q.id));
        const settled = ctrl.settle.map(id => ({
          id, state: q.action === 'allow' ? 'allowed' : 'blocked', rule: 'session:' + permission.id,
        }));
        ctrl.set(events.filter(e => !ctrl.settle.includes(e.id)));
        send({ scoped_temporary_permission: permission, settled });
        break;
      }
      case 'scoped-temporary-revoke': {
        assert.deepEqual(q, { version: 1, generation, operation: q.operation, id: active[0].id });
        revoked.push(q);
        ctrl.retire(q.id, ctrl.fault === 'race' ? 'expired' : 'manual revocation');
        if (ctrl.fault === 'lost') socket.destroy();
        else if (ctrl.fault === 'race') send({ error_code: 'stale_decision', error: 'Permission expired' });
        else send({ revoked_session_id: q.id });
        break;
      }
      default:
        assert.fail('Unexpected controller operation ' + q.operation);
    }
    return true;
  }
  return { list, respond, verify: options => verify(ctrl, options) };
}

async function settled(page) {
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
}
function captureTools(app) {
  let index = 0;
  async function bytes(page) {
    const win = await app.browserWindow(page);
    try {
      return Buffer.from(await win.evaluate(async w => (await w.capturePage()).toPNG().toString('base64')), 'base64');
    } finally { await win.dispose(); }
  }
  async function capture(page, name) {
    if (!shots) return;
    await page.mouse.move(8, 8);
    await settled(page);
    await fs.writeFile(path.join(shots, name + '.png'), await bytes(page));
  }
  async function record(page, ms) {
    if (!shots) return;
    const start = performance.now();
    const count = Math.ceil(8 * ms / 1000);
    for (let frame = 1; frame <= count; frame++) {
      const file = 'frame-' + String(index++).padStart(4, '0') + '.png';
      await fs.writeFile(path.join(shots, 'frames', file), await bytes(page));
      await sleep(Math.max(0, start + frame * 125 - performance.now()));
    }
  }
  return { capture, record };
}

async function enabled(page, mode, action, label) {
  const selector = '#' + action + (mode === 'quick' ? 'ForAWhile' : '');
  await page.waitForFunction(([selector, label]) => {
    const button = document.querySelector(selector);
    return button && !button.disabled && button.offsetWidth && (!label || button.innerText === label);
  }, [selector, label]);
}

const choose = async (page, value) => {
  const selector = page.locator('#decisionDuration');
  await selector.selectOption(value);
  assert.equal(await selector.inputValue(), value);
};

async function timed(page, seconds, pending = false) {
  await choose(page, 'temp-' + seconds);
  await timedReady(page, seconds, pending);
}
async function timedReady(page, seconds, pending = false) {
  const controls = pending ? 'primary' : 'quick';
  await enabled(page, controls, 'allow', 'Allow ' + durations.get(seconds));
  await enabled(page, controls, 'block', 'Block ' + durations.get(seconds));
  assert(await page.locator('#blockChoices').isHidden());
  assert.equal(await page.locator('#temporaryFields').count(), 1);
  if (!pending) {
    assert(await page.locator('#popupScope #temporaryFields').isVisible());
    assert(await page.locator('#requestMore').isHidden(), 'editing scope should not require opening Details');
  }
  return page.locator('#decisionScopeSummary').innerText();
}

async function scope(page, field, value, seconds = 300, pending = false) {
  const selector = page.locator('#temporary' + field);
  if (pending && await selector.isHidden() && await page.locator('#requestMore').isHidden())
    await page.locator('#detailsToggle').click();
  await selector.selectOption(value);
  assert.equal(await selector.inputValue(), value);
  return timedReady(page, seconds, pending);
}

async function verify(ctrl, { app, requestWindow, mode }) {
  const { waylandDashboard } = await import('./wayland-window.mjs');
  const main = await waylandDashboard(app);
  main.setDefaultTimeout(8000);
  if (shots) {
    // Keep host account and machine names out of the captured desktop.
    await app.evaluate(({ ipcMain }) => {
      ipcMain.removeHandler('host:identity');
      ipcMain.handle('host:identity', () => 'desktop@workstation');
    });
    await main.reload();
  }
  await main.locator('#requestsTab').click();
  if (shots) await fs.mkdir(shots, { recursive: true });
  const { capture, record } = captureTools(app);
  const card = async id => {
    const page = await requestWindow(id);
    page.setDefaultTimeout(8000);
    await page.waitForFunction(() => document.getElementById('decisionDuration')?.disabled === false);
    await page.evaluate(() => document.fonts.ready);
    assert.equal(await page.locator('#decisionDuration').inputValue(), 'once');
    return page;
  };
  const pending = n => main.waitForFunction(count =>
    document.getElementById('pendingCount')?.textContent === String(count), n);
  const entry = id => main.locator('#scopedTemporaryRows [data-permission-id="' + id + '"]');
  async function history() {
    const records = main.locator('#scopedTemporaryEnds');
    const expand = main.locator('details:has(> #scopedTemporaryEnds):not([open]) > summary');
    if (await expand.count()) await expand.click();
    await records.waitFor();
    await records.scrollIntoViewIfNeeded();
    return records;
  }
  async function inventory() {
    await wait(() => ctrl.active.length === 1, 'one confirmed permission');
    const id = ctrl.active[0].id, row = entry(id);
    await row.waitFor();
    await row.scrollIntoViewIfNeeded();
    assert.match(await row.innerText(), /Allow|Block/);
    const end = row.locator('.end-temporary');
    if (!await end.isVisible()) await row.locator('summary').click();
    await end.scrollIntoViewIfNeeded();
    assert.match(await end.innerText(), /End now/i);
    assert(await end.isEnabled());
    return { id, row, end };
  }
  async function retire(item, failure = '') {
    const previous = ctrl.revoked.length;
    ctrl.fault = failure;
    await item.end.click();
    await wait(() => ctrl.revoked.length === previous + 1, 'one End now call');
    assert.equal(ctrl.revoked.at(-1).id, item.id);
    ctrl.fault = '';
    if (failure === 'lost')
      await main.waitForFunction(() => /unknown|unconfirmed/i.test(document.getElementById('feedback').innerText));
    await item.row.waitFor({ state: 'detached' });
    const records = await history();
    await records.filter({ hasText: item.id.slice(0, 8) }).waitFor();
  }
  if (mode === 'scoped-layout') {
    ctrl.deadline = 600000;
    const e = ctrl.event(501, {
      incoming: true, protocol: 'tcp', port: 17001, zone: 'local',
      name: 'Archive ' + 'Synchronization'.repeat(10), peer: '2001:db8:31ab:42cd:53ef:6400:7511:8622',
    });
    ctrl.set([e]);
    const p = await card(e.id);
    await geometry({ app, page: p, capture });
    assert.equal(ctrl.submitted.length, 0);
    return;
  }
  // Start with an exact eight-member Once offer, independent of temporary scope.
  if (mode === 'scoped-recording') ctrl.deadline = 30000;
  const eight = ctrl.eight();
  const p = await card(eight[0].id);
  await enabled(p, 'quick', 'block', 'Block 8 once');
  await pending(8);
  assert(await p.locator('#blockChoices').isVisible());
  assert.equal(await p.locator('#allowForAWhile').innerText(), 'Allow once');
  await capture(p, 'once');
  if (mode === 'scoped-recording') {
    assert(shots, 'Set FLOWGATE_CAPTURE_DIR for the recording');
    await fs.mkdir(path.join(shots, 'frames'), { recursive: true });
    await record(p, 1500);
    await timed(p, 300);
    await record(p, 1600);
    await scope(p, 'Address', 'any');
    await record(p, 1200);
    await scope(p, 'Port', 'any');
    await record(p, 1350);
    await p.locator('#blockForAWhile').hover();
    await record(p, 250);
    await p.locator('#blockForAWhile').click();
    await pending(0);
    const item = await inventory();
    assert.equal(ctrl.submitted.length, 1);
    assert.equal(ctrl.submitted[0].action, 'block');
    assert.deepEqual(ctrl.submitted[0].temporary_match, { ...narrow, address: 'any', port: 'any' });
    await record(main, 2000);
    await item.end.hover();
    await record(main, 1000);
    await retire(item);
    await record(main, 2000);
    console.log('PASS recording eight requests, five minutes, address, service, Block, active inventory and End now');
    return;
  }
  // A, C and D. Changing duration must not silently expand the target, save
  // a rule, or leave grouped Once available while a permission is selected.
  const expected = [...durations.keys()].map(n => 'temp-' + n);
  const choices = await p.locator('#decisionDuration option').evaluateAll(nodes => nodes.map(n => n.value));
  assert.deepEqual(choices, ['once', ...expected, 'session', 'remember']);
  for (const seconds of durations.keys()) {
    await timed(p, seconds);
    assert.equal(await p.locator('#temporaryIdentity').inputValue(), 'process');
    assert.equal(await p.locator('#temporaryProtocol').inputValue(), 'current');
    assert.equal(await p.locator('#temporaryAddress').inputValue(), 'current');
    assert.equal(await p.locator('#temporaryPort').inputValue(), 'current');
    assert.match(await p.locator('#temporaryNetwork').innerText(), /internet/i);
    assert.match(await p.locator('#decisionScopeSummary').innerText(), /retr|future/i);
    await capture(p, 'seconds-' + seconds);
  }
  await choose(p, 'session');
  await enabled(p, 'primary', 'block', 'Block until exit');
  assert(await p.locator('#sessionFields').isVisible());
  await capture(p, 'until-exit');
  await choose(p, 'remember');
  await enabled(p, 'primary', 'block', 'Block always');
  assert(await p.locator('#popupScope #rememberPanel').isVisible());
  await capture(p, 'remember');
  await choose(p, 'once');
  await enabled(p, 'quick', 'block', 'Block 8 once');
  await timed(p, 300);
  const count = ctrl.reviews;
  const address = p.locator('#temporaryAddress');
  await address.focus();
  const other = ctrl.event(9, { peer: '2001:db8::8' });
  ctrl.set([...eight, other]);
  await pending(9);
  await sleep(350);
  assert.equal(ctrl.reviews, count, 'a harmless arrival did not discard the accepted preview');
  assert(await address.evaluate(field => document.activeElement === field), 'refresh kept keyboard focus');
  assert.equal(await requestWindow(eight[0].id), p);
  assert.equal(await p.locator('#decisionDuration').inputValue(), 'temp-300');
  assert.match(await p.locator('#requestMatches').innerText(), /8/);
  await capture(p, 'current');
  await p.locator('#blockForAWhile').dblclick();
  await pending(1);
  const first = await inventory();
  assert.equal(ctrl.submitted.length, 1, 'one scoped operation decided the eight eligible requests');
  assert.deepEqual(ctrl.submitted[0].temporary_match, narrow);
  assert.equal(ctrl.submitted[0].duration_seconds, 300);
  assert.equal(ctrl.submitted[0].action, 'block');
  assert.equal(ctrl.submitted[0].id, eight[0].id);
  assert.match(await first.row.innerText(), /Atlas Sync/);
  assert.match(await first.row.innerText(), /2001:db8::2/);
  assert.match(await first.row.innerText(), /443/);
  await capture(main, 'active');
  await main.locator('#requestRows tr[data-id="' + other.id + '"]').waitFor();
  assert.equal(await main.locator('#requestRows tr[data-id]').count(), 1);
  const peer = await card(other.id);
  await enabled(peer, 'quick', 'block', 'Block once');
  await capture(peer, 'different-peer');
  assert.equal(ctrl.submitted.length, 1);
  console.log('PASS A/C/D one operation, eight settled, ninth destination remains independently actionable');
  // B. An existing narrow permission can conflict with broadening the other
  // destination. No implicit replacement or fallback to a legacy timed grant.
  ctrl.estimate = 1;
  await timed(peer, 300);
  ctrl.fault = 'conflict';
  await peer.locator('#temporaryAddress').selectOption('any');
  await peer.waitForFunction(() => /overlap|conflict/i.test(document.getElementById('decisionScopeSummary').innerText));
  await peer.locator('#temporaryManage').waitFor();
  assert(await peer.locator('#allowForAWhile').isDisabled());
  assert(await peer.locator('#blockForAWhile').isDisabled());
  await capture(peer, 'conflict');
  await main.locator('#activityTab').click();
  await peer.locator('#temporaryManage').click();
  await main.locator('#requestsView').waitFor();
  await first.end.waitFor();
  await first.end.focus();
  const countdown = first.row.locator('span').filter({ hasText: /remaining/i });
  const oldCountdown = await countdown.innerText();
  await wait(async () => await countdown.innerText() !== oldCountdown, 'changing remaining time');
  assert(await first.end.evaluate(button => document.activeElement === button), 'countdown kept End now focus');
  const staleEnd = await first.end.elementHandle();
  await retire(first);
  await capture(main, 'ended');
  assert.equal(ctrl.submitted.length, 1);
  const retry = ctrl.event(10, { peer: '2001:db8::8' });
  ctrl.set([other, retry]);
  ctrl.estimate = 2;
  ctrl.settle = [other.id];
  await pending(2);
  await choose(peer, 'once');
  await timed(peer, 300);
  const broad = await scope(peer, 'Address', 'any');
  assert.match(broad, /any address/i);
  await capture(peer, 'any-address');
  await scope(peer, 'Port', 'any');
  await scope(peer, 'Protocol', 'both');
  const all = await scope(peer, 'Identity', 'application');
  assert.match(all, /instances.*launch/i);
  assert.match(all, /tcp.*udp/i);
  assert.match(all, /any address.*port/i);
  await capture(peer, 'application');
  await sleep(550);
  await peer.locator('#allowForAWhile').click();
  await pending(1);
  assert.equal(ctrl.submitted.length, 2);
  assert.equal(ctrl.submitted[1].action, 'allow');
  assert.deepEqual(ctrl.submitted[1].temporary_match,
    { ...narrow, address: 'any', port: 'any', protocol: 'both', identity: 'application' });
  const second = await inventory();
  assert.notEqual(second.id, first.id);
  // A stale click aimed at the previous, already removed row must never
  // revoke the replacement permission, even for this same application.
  await staleEnd.evaluate(b => b.click());
  await staleEnd.dispose();
  await sleep(300);
  assert.equal(ctrl.revoked.length, 1);
  assert.equal(ctrl.active[0].id, second.id);
  await main.locator('#requestRows tr[data-id="' + retry.id + '"]').waitFor();
  await capture(main, 'partial');
  await retire(second, 'lost');
  const serial = ctrl.lists;
  await wait(() => ctrl.lists >= serial + 2, 'post-timeout refresh');
  assert.equal(ctrl.revoked.length, 2, 'no replay after losing the revoke acknowledgement');
  await capture(main, 'lost-ack');
  console.log('PASS B/F conflict, explicit wider scope, partial settlement, stale row, lost acknowledgement');

  // A fresh estimate can arrive while a control is pressed. It must not
  // authorize the release, nor can a preview survive past its expiry.
  const next = ctrl.event(11, { key: 'studio', name: 'Studio', protocol: 'tcp', identities: ['process'] });
  ctrl.set([next]);
  ctrl.estimate = 1;
  ctrl.settle = [next.id];
  await main.locator('#requestRows tr[data-id="' + next.id + '"]').click();
  await main.waitForFunction(() => document.getElementById('decisionDuration')?.value === 'once');
  ctrl.fault = 'delay';
  await choose(main, 'temp-30');
  await wait(() => ctrl.held.length === 2, 'both delayed previews');
  const identity = main.locator('#temporaryIdentity');
  assert.equal(await identity.inputValue(), 'process');
  assert(await identity.isDisabled());
  assert.equal(await identity.locator('option[value="application"]').count(), 0);
  const block = main.locator('#block');
  assert(await block.isDisabled());
  await block.scrollIntoViewIfNeeded();
  const box = await block.boundingBox();
  await main.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await main.mouse.down();
  ctrl.release();
  await timedReady(main, 30, true);
  await sleep(550);
  await main.mouse.up();
  await sleep(200);
  assert.equal(ctrl.submitted.length, 2);
  ctrl.lifetime = 1800;
  await timed(main, 60, true);
  await block.focus();
  await main.keyboard.down('Space');
  await main.waitForFunction(() => document.getElementById('block').disabled);
  await main.keyboard.up('Space');
  assert(await main.locator('#allow').isDisabled());
  assert.equal(await main.locator('#decisionDuration').inputValue(), 'temp-60');
  await capture(main, 'expired-preview');
  assert.equal(ctrl.submitted.length, 2);
  ctrl.lifetime = 30000;
  await timed(main, 300, true);
  await sleep(550);
  await block.click();
  await pending(0);
  assert.equal(ctrl.submitted.length, 3);
  assert.equal(ctrl.submitted[2].id, next.id);
  assert.deepEqual(ctrl.submitted[2].temporary_match, narrow);
  await retire(await inventory(), 'race');
  assert.equal(ctrl.revoked.length, 3);
  console.log('PASS held press across preview arrival, held key during expiry, Pending decision and concurrent expiry');

  // A process-ineligible event must not silently default to all instances.
  const limited = ctrl.event(12, { key: 'forge', name: 'Forge', identities: ['application'] });
  ctrl.set([limited]);
  ctrl.settle = [limited.id];
  const limitedCard = await card(limited.id);
  const previewsBefore = ctrl.reviews;
  await choose(limitedCard, 'temp-15');
  assert.equal(await limitedCard.locator('#temporaryIdentity').inputValue(), '');
  assert(await limitedCard.locator('#allowForAWhile').isDisabled());
  assert(await limitedCard.locator('#blockForAWhile').isDisabled());
  assert.equal(ctrl.reviews, previewsBefore);
  await capture(limitedCard, 'explicit-choice');
  await scope(limitedCard, 'Identity', 'application', 15);
  await sleep(550);
  await limitedCard.locator('#blockForAWhile').click();
  await pending(0);
  const expiring = await inventory();
  assert.equal(ctrl.submitted.length, 4);
  assert.equal(ctrl.submitted[3].duration_seconds, 15);
  assert.deepEqual(ctrl.submitted[3].temporary_match, { ...narrow, identity: 'application' });
  // E. Advance the fixture's server clock without sending an event. Expiry
  // alone must not create another question. A subsequent real list item can.
  ctrl.advance(16000);
  await expiring.row.waitFor({ state: 'detached' });
  await history();
  await main.waitForFunction(() => /expired/i.test(document.getElementById('scopedTemporaryEnds').innerText));
  await pending(0);
  await capture(main, 'expired');
  assert.equal(ctrl.active.length, 0);
  const fresh = ctrl.event(13, { key: 'forge', name: 'Forge', identities: ['application'] });
  ctrl.set([fresh]);
  await pending(1);
  await main.locator('#requestRows tr[data-id="' + fresh.id + '"]').click();
  await enabled(main, 'primary', 'block', 'Block once');
  assert.equal(await main.locator('#decisionDuration').inputValue(), 'once');
  await scopeAfterCapabilityLoss(ctrl, main);

  // Open the next card before its inventory is available. The list later
  // restores authority without changing request ID or advertised scopes.
  const recovered = ctrl.event(15, { key: 'relay', name: 'Relay' });
  ctrl.supported = true;
  ctrl.inventoryUnavailable = true;
  ctrl.set([recovered]);
  await main.locator('#requestRows tr[data-id="' + recovered.id + '"]').click();
  assert.equal(await main.locator('#decisionDuration option[value="temp-15"]').count(), 0);
  ctrl.inventoryUnavailable = false;
  await main.locator('#decisionDuration option[value="temp-15"]:enabled').waitFor({ state: 'attached' });
  assert.equal(await main.locator('#decisionDuration').inputValue(), 'once');
  await choose(main, 'temp-15');
  await timedReady(main, 15, true);
  assert.equal(await main.locator('#temporaryIdentity').inputValue(), 'process');
  await scope(main, 'Address', 'any', 15, true);
  recovered.scoped_temporary.addresses = ['current'];
  ctrl.set([recovered]);
  await main.waitForFunction(() => document.getElementById('temporaryAddress').options.length === 1);
  assert.equal(await main.locator('#temporaryAddress').inputValue(), 'current');
  assert(await main.locator('#allow').isDisabled());
  assert(await main.locator('#block').isDisabled());
  console.log('PASS restored inventory and withdrawn address require a new review');
  assert.equal(ctrl.submitted.length, 4);
  assert.equal(ctrl.revoked.length, 3);
  console.log('PASS E clock expiry, new actionable retry, no automatic application selection or legacy fallback');
  if (shots) await fs.writeFile(path.join(shots, 'operations.json'), JSON.stringify(ctrl.calls, null, 2));
}

async function scopeAfterCapabilityLoss(ctrl, main) {
  await choose(main, 'temp-30');
  await scope(main, 'Identity', 'application', 30, true);
  // The controller first withdraws only one duration, then the whole feature.
  // Neither change can turn a reviewed narrow grant into a legacy broad grant.
  ctrl.durations = [15, 300];
  await main.waitForFunction(() => document.getElementById('decisionDuration').selectedOptions[0]?.disabled);
  assert.equal(await main.locator('#decisionDuration').inputValue(), 'temp-30');
  assert(await main.locator('#block').isDisabled());
  assert(await main.locator('#allow').isDisabled());
  await choose(main, 'temp-15');
  if (!await main.locator('#temporaryIdentity').inputValue())
    await main.locator('#temporaryIdentity').selectOption('application');
  await timedReady(main, 15, true);
  ctrl.supported = false;
  const previous = ctrl.lists;
  await wait(() => ctrl.lists > previous + 1, 'capability loss');
  assert.equal(await main.locator('#decisionDuration').inputValue(), 'temp-15');
  assert(await main.locator('#block').isDisabled());
  assert(await main.locator('#allow').isDisabled());
  const old = ctrl.event(14, { key: 'editor', name: 'Editor' });
  delete old.scoped_temporary;
  ctrl.set([old]);
  await main.locator('#requestRows tr[data-id="' + old.id + '"]').click();
  assert.equal(await main.locator('#decisionDuration').inputValue(), 'once');
  assert.equal(await main.locator('#decisionDuration option[value^="temp-"]:enabled').count(), 0);
  assert(await main.locator('#temporaryFields').isHidden());
  await choose(main, '60');
  await enabled(main, 'primary', 'block', 'Block 1 min');
  assert.match(await main.locator('#decisionScopeSummary').innerText(), /process.*any address and port.*TCP and UDP/i);
}

// Exercise the real popup surface under a compositor. Electron zoom changes
// CSS pixels per logical window, independently of monitor / output scaling.
async function geometry({ app, page, capture }) {
  const native = await app.browserWindow(page);
  const rows = [], failures = [];
  const original = await native.evaluate(w => w.getContentSize());
  assert.deepEqual(original, [560, 448]);
  const sizes = [[560, 448], [480, 400], [420, 350], [360, 300], [320, 203], [320, 180]];
  async function measure(label, width, height, zoom, baseline) {
    await settled(page);
    const row = await page.evaluate(() => {
      const bad = [], boxes = [];
      const field = id => document.getElementById(id);
      const shell = document.querySelector('.prompt-shell');
      if (shell.scrollWidth > shell.clientWidth + 1) bad.push('horizontal overflow');
      const quick = field('allowForAWhile').offsetWidth > 0;
      const duration = field('decisionDuration').value;
      const buttons = ['decisionDuration', 'dismiss', ...(quick ? ['allowForAWhile', 'blockForAWhile'] : ['allow', 'block'])];
      const fields = duration.startsWith('temp-')
        ? ['temporaryIdentity', 'temporaryAddress', 'temporaryPort', 'temporaryProtocol'] : [];
      const emergency = innerHeight < 180 || innerWidth <= 310;
      // The grid itself can fit even when a wrapped IPv6 address spills
      // below the assigned peer track and covers the next row of controls.
      const meta = document.querySelector('#requestCard .request-meta').getBoundingClientRect();
      for (const content of document.querySelectorAll('#requestPeer .peer-address bdi, #requestPeer .service-port')) {
        const bounds = content.getBoundingClientRect();
        if (bounds.height && bounds.bottom > meta.top + 1) bad.push('peer overlaps Details');
      }
      if (['durationCaption', 'promptCountdown'].every(id =>
        field(id)?.offsetWidth && /review/i.test(field(id).innerText))) bad.push('duplicate review timer');
      const hit = el => {
        const r = el.getBoundingClientRect();
        return r.height > 0 && r.width > 0 && r.left >= -1 && r.right <= innerWidth + 1 &&
          !!el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
      };
      for (const id of buttons) {
        const el = field(id), r = el.getBoundingClientRect();
        boxes.push([r.x, r.y, r.width, r.height]);
        if (!emergency && (!hit(el) || r.top < -1 || r.bottom > innerHeight + 1)) bad.push('clipped ' + id);
        if (el.scrollWidth > el.clientWidth + 1) bad.push('label ' + id);
      }
      const summary = field('decisionScopeSummary');
      if (fields.length && (!summary.innerText.trim() || summary.clientHeight + 1 < summary.scrollHeight ||
        summary.clientWidth + 1 < summary.scrollWidth)) bad.push('summary');
      for (const id of [...fields, ...buttons]) {
        const el = field(id);
        el.focus();
        el.scrollIntoView({ block: 'center', behavior: 'instant' });
        if (document.activeElement !== el || !hit(el)) bad.push('unreachable ' + id);
      }
      // Move focus away from the action and leave the scope scroller at top.
      field('decisionDuration').focus();
      const scope = field('popupScope');
      for (let el = scope; el && el !== document.body; el = el.parentElement) el.scrollTop = 0;
      return { duration, viewport: [innerWidth, innerHeight], factor: devicePixelRatio,
        emergency, boxes, summary: summary.innerText, bad };
    });
    const spec = [width, height, zoom, label].join('-');
    const size = await native.evaluate(w => w.getContentSize());
    const physical = [Math.round(width * zoom), Math.round(height * zoom)];
    if (size.some((n, i) => n !== physical[i])) row.bad.push('resized ' + size);
    if (!row.emergency && baseline && row.boxes.flat().some((n, i) => Math.abs(n - baseline.flat()[i]) > 1))
      row.bad.push('decision controls moved');
    if (row.bad.length) failures.push({ spec, bad: row.bad });
    if ((label === 'narrow' || label === 'broad') && (zoom === 1 || zoom === 2))
      await capture(page, 'geometry-' + spec);
    if (label === 'broad' && !row.emergency) {
      // The top-of-card capture deliberately scrolls the controls away on
      // short screens. Also check the actual editing position before Allow.
      await page.locator('#temporaryProtocol').focus();
      await page.locator('#temporaryFields').evaluate(el => el.scrollIntoView({ block: 'center', behavior: 'instant' }));
      assert.match(row.summary, /All instances.*launches.*TCP.*UDP.*Any address.*port.*Retries included/i);
      assert(await page.evaluate(() => ['temporaryIdentity', 'temporaryProtocol', 'temporaryAddress', 'temporaryPort']
        .every(id => {
          const field = document.getElementById(id);
          const r = field.getBoundingClientRect();
          return field.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
        })), 'scope controls visible together during editing at ' + spec);
      if (width <= 420 && (zoom === 1 || zoom === 2)) await capture(page, 'editing-' + spec);
    }
    rows.push({ width, height, zoom, label, size, ...row });
    return row.boxes;
  }
  try {
    for (const z of [1, 1.25, 1.5, 1.75, 2]) {
      // Also exercise the smaller scrolling viewport at the minimum window.
      const bounds = z === 1 ? sizes : [...sizes, [320 / z, 180 / z]];
      for (const [width, height] of bounds) {
        await native.evaluate((w, [width, height, zoom]) => {
          w.webContents.setZoomFactor(zoom);
          w.setContentSize(Math.round(width * zoom), Math.round(height * zoom));
        }, [width, height, z]);
        await page.waitForFunction(([w, h, z]) => Math.abs(innerWidth - w) <= 1 &&
          Math.abs(innerHeight - h) <= 1 && Math.abs(devicePixelRatio - z) < 0.01, [width, height, z]);
        await choose(page, 'once');
        await enabled(page, 'quick', 'block', 'Block once');
        const base = await measure('once', width, height, z);
        await timed(page, 300);
        for (const [key, value] of Object.entries(narrow)) {
          if (key === 'network') continue;
          const field = key[0].toUpperCase() + key.slice(1);
          if (await page.locator('#temporary' + field).inputValue() !== value)
            await scope(page, field, value);
        }
        assert.match(await page.locator('#requestPeer').innerText(), /local port 17001/i);
        assert.match(await page.locator('#temporaryNetwork').innerText(), /local/i);
        await measure('narrow', width, height, z, base);
        for (const [field, value] of [['Identity', 'application'], ['Address', 'any'], ['Port', 'any'], ['Protocol', 'both']])
          await scope(page, field, value);
        await measure('broad', width, height, z, base);
        if (width === 560) {
          for (const seconds of durations.keys()) {
            if (seconds === 300) continue;
            await timed(page, seconds);
            await measure('seconds-' + seconds, width, height, z, base);
          }
        }
        await choose(page, 'session');
        await enabled(page, 'primary', 'block', 'Block until exit');
        await measure('session', width, height, z, base);
        await choose(page, 'remember');
        await enabled(page, 'primary', 'block', 'Block always');
        await measure('remember', width, height, z, base);
        console.log('Checked', width, height, z, 'failures', failures.length);
      }
    }
  } finally {
    if (shots) await fs.writeFile(path.join(shots, 'geometry.json'), JSON.stringify({ rows, failures }, null, 2));
    await native.dispose();
  }
  assert.equal(failures.length, 0, JSON.stringify(failures.slice(0, 10)));
  console.log('PASS geometry', rows.length, 'popup states at 100–200% zoom including small scrolling viewports');
}
