import { inventory, identifiers, longAddress } from './fixture.mjs';
import { inspect } from './visual.mjs';
import assert from 'node:assert/strict';

const hex = (n) => n.toString(16).padStart(32, '0');
export function grants() {
  const { processes } = inventory(25, 0, 'rank', '2026-04-10T00:00:00.000Z', 1);
  return [processes.p0, processes.p3, processes.p4].map(
    ({ application: a, pid, start_ticks: start, uid }, i) => ({
      id: hex(1000 + i),
      event_id: hex(5000 + i),
      action: i === 1 ? 'allow' : 'block',
      direction: i === 1 ? 'incoming' : 'outgoing',
      protocol: i === 1 ? 'udp' : 'tcp',
      application: a.key,
      application_name: a.name,
      revision: a.revision,
      kind: a.kind,
      executable: a.executable,
      ...(a.prefix ? { prefix: a.prefix } : {}),
      pid,
      start,
      uid,
      local_address: '2001:db8:2::1',
      remote_address: i === 1 ? '*' : longAddress,
      service_port: i === 2 ? 0 : 443,
      network_zone: 'internet',
      network_revision: 'zones',
      interface_index: 3,
      rule: 'default-ask',
      lifetime: 'process',
      description: 'Synthetic process permission for the active inventory.',
    }),
  );
}

export function sessionReply(result, request, state) {
  if (result.read_only) {
    if (result.activity && state.changedStart) result.activity.processes.p0.start_ticks = '12000';
    if (result.activity && state.exit) {
      delete result.activity.processes.p3;
      result.activity.rows = result.activity.rows.filter((r) => !r.owners.includes('p3'));
    }
    return result;
  }
  if (request.operation === 'process-session-revoke') {
    state.revocations.push(request);
    if (request.generation !== result.generation || !state.grants.some((s) => s.id === request.id))
      return { ...result, error: 'Permission no longer active', error_code: 'stale_decision' };
    delete result.error;
    state.grants = state.grants.filter((s) => s.id !== request.id);
    return { ...result, revoked_session_id: request.id };
  }
  if (request.operation === 'list') {
    result.process_session_capability = 'process-session-v1';
    result.process_sessions = state.grants;
  }
  return result;
}

export async function sessions({ page, row, state, screenshot, point, settle, advance }) {
  const active = '#sessionRows',
    detail = '#appSessionRows';
  const target = (id, session) => page.locator(id + ' details[data-session="' + session + '"]');
  const [game, voice, browser] = grants();
  const check = async (label) => {
    await settle(page);
    const el = await page.evaluate(inspect);
    const sessions = await page.evaluate(() =>
      [...document.querySelectorAll('#sessionRows details')].map((d) => d.dataset.session),
    );
    const details = await page.evaluate(() =>
      [...document.querySelectorAll('#appSessionRows details')].map((d) => d.dataset.session),
    );
    point('visual', { label, ...el, sessions, details, writes: state.revocations.map((q) => q.id) });
    await screenshot(label);
  };
  const view = async (id, s) => {
    const box = target(id, s.id);
    await box.locator('summary').click();
    const end = box.locator('button');
    assert.equal((await end.innerText()).trim(), 'End now');
    assert(await end.isEnabled());
    await end.scrollIntoViewIfNeeded();
    return end;
  };
  await row(identifiers.game).locator('.row-name-text').click();
  await view(detail, game);
  await check('session-application');
  assert.equal(await page.locator(detail + ' details').count(), 1);
  state.changedStart = true;
  await advance('rank', 1);
  await target(detail, game.id).waitFor({ state: 'detached' });
  await check('session-generation-changed');
  state.changedStart = false;
  await advance('rank', 2);
  await row(identifiers.game).locator('.row-name-text').click();
  await target(detail, game.id).waitFor({ state: 'attached' });
  await page.click('#requestsTab');
  await view(active, voice);
  await check('session-incoming');
  await target(active, voice.id).locator('summary').click();
  await view(active, game);
  await check('session-active');
  await target(active, game.id).locator('button').click();
  await target(active, game.id).waitFor({ state: 'detached' });
  assert.deepEqual(
    state.revocations.map((r) => r.id),
    [game.id],
  );
  assert.equal(await page.locator(active + ' details').count(), 2);
  await check('session-ended');
  state.exit = true;
  state.grants = [browser];
  await advance('rank', 3);
  await target(active, voice.id).waitFor({ state: 'detached' });
  await check('session-exit');
  // A controller can invalidate an item between pointer down and pointer up.
  const end = await view(active, browser);
  await end.hover();
  await page.mouse.down();
  state.grants = [];
  await target(active, browser.id).waitFor({ state: 'detached' });
  await page.mouse.up();
  await check('session-invalidated');
  const renewed = { ...game, id: hex(2001), event_id: hex(6001) };
  state.grants = [renewed, renewed];
  await page
    .locator(active)
    .getByText(/unavailable/i)
    .waitFor();
  await check('session-malformed');
  assert.equal(await page.locator(active + ' button').count(), 0);
  state.grants = [renewed];
  await page.click('#activityTab');
  await row(identifiers.game).locator('.row-name-text').click();
  const restored = await view(detail, renewed);
  await restored.focus();
  await page.keyboard.press('Enter');
  await target(detail, renewed.id).waitFor({ state: 'detached' });
  await check('session-keyboard-end');
  assert.deepEqual(
    state.revocations.map((q) => q.id),
    [game.id, renewed.id],
  );
  assert(!state.grants.length);
  point('sessions', { revocations: state.revocations });
}
