import { filmActivity } from './film.mjs';
import { identifiers as targets } from './fixture.mjs';
import { instrument, readFrame, changes } from './metrics.mjs';
import assert from 'node:assert/strict';

export async function churn({ page, advance, row, screenshot, point, settle, state, film }) {
  await page.evaluate(instrument);
  const read = (reset) => page.evaluate(readFrame, { targets, reset });
  const move = () => page.mouse.move(8, 38);
  const session = await page.context().newCDPSession(page);
  await session.send('Performance.enable');
  const metrics = async () =>
    Object.fromEntries(
      (await session.send('Performance.getMetrics')).metrics.map(({ name, value }) => [name, value]),
    );
  let previous;
  const key = (key) => page.keyboard.press(key);
  const select = async (id) => {
    await row(id).locator('.row-name-text').click();
    await move();
  };
  const sort = async (column) => {
    const button = page.locator('#headers .col-' + column);
    if ((await button.getAttribute('aria-sort')) === 'none') await button.locator('button').click();
  };
  let last;
  async function record(phase, kind, tick, shot = '') {
    const receipt = kind === 'start' ? null : await advance(kind, tick);
    const current = await metrics();
    const f = await read(!receipt);
    if (receipt && previous && kind !== 'interrupt' && f.changes === 1) {
      const fields = ['TaskDuration', 'ScriptDuration', 'LayoutDuration', 'RecalcStyleDuration'];
      f.rendererMs = Object.fromEntries(
        fields
          .filter((k) => Number.isFinite(current[k]) && Number.isFinite(previous[k]))
          .map((k) => [k, Math.round((current[k] - previous[k]) * 1e6) / 1e3]),
      );
    }
    const times =
      kind !== 'interrupt' && receipt && f.changes === 1
        ? {
            observedToSummaryMs: Math.round(f.summaryAt - receipt.due),
            observedToSampleMs: Math.round(f.wallAt - receipt.due),
          }
        : {};
    const delta = receipt ? changes(last, f) : {};
    point('churn', {
      phase,
      kind,
      count: state.count,
      tick,
      sequence: receipt?.sequence,
      offered: receipt?.count,
      ...times,
      ...delta,
      ...f,
    });
    last = f;
    if (shot) await screenshot(shot);
    previous = await metrics();
  }
  await advance('rank', 0, 250);
  await sort('download_bps');
  await select(targets.game);
  await key('ArrowRight');
  await settle(page);
  const finish = film && (await filmActivity(page));
  await record('rank', 'start', 0, 'rank0');
  for (let i = 1; i <= 7; i++) await record('rank', 'rank', i, [1, 4, 7].includes(i) ? 'rank' + i : '');
  await record('visibility', 'omit-game', 8, 'missing-game');
  await record('visibility', 'rank', 9, 'return-game');
  if (film) {
    point('film', await finish());
    return;
  }
  for (const n of [25, 100, 250, 500, 1000]) {
    await advance('rank', 0, n);
    const phase = async (name, setup, steps = [1, 2, 3]) => {
      await advance('rank', 0);
      await page.fill('#search', '');
      await page.click('#collapse');
      await sort('name');
      await setup();
      await move();
      await settle(page);
      await record(name, 'start', 0);
      for (const t of steps) await record(name, 'rank', t, n === 1000 && t === 2 ? 'large-' + name : '');
    };
    await phase('collapsed', () => page.focus('#tree'));
    await phase('app', async () => {
      await select(targets.game);
      await key('ArrowRight');
      await row(targets.proc).waitFor();
    });
    await phase('proc', async () => {
      await select(targets.game);
      await key('ArrowRight');
      await select(targets.proc);
      await key('ArrowRight');
      await row(targets.focus).waitFor();
    });
    await phase('expanded', async () => {
      await page.click('#expand');
      await select(targets.focus);
      await page
        .locator('#activityView .table-scroll')
        .evaluate((e) => (e.scrollTop = (e.scrollHeight - e.clientHeight) / 2));
    });
    if (n === 1000) {
      await record('settle', 'start', 3);
      for (let j = 0; j < 6; j++) await record('settle', 'rank', 3, j === 5 ? 'settled' : '');
    }
    await phase('download', async () => {
      await sort('download_bps');
      await select(targets.game);
      await key('ArrowRight');
    });
    await phase('upload', async () => {
      await sort('upload_bps');
      await select(targets.game);
      await key('ArrowRight');
    });
    await phase('filter', async () => {
      await page.fill('#search', 'Citadel');
      await page.click('#expand');
      await page.focus('#search');
    });
  }
  await advance('rank', 0, 100);
  await page.fill('#search', '');
  await page.click('#collapse');
  await sort('name');
  await select(targets.game);
  await key('ArrowRight');
  await select(targets.proc);
  await key('ArrowRight');
  await select(targets.focus);
  await row(targets.focus).evaluate((r) => r.scrollIntoView({ block: 'center' }));
  async function source(protocol) {
    await page.click('#settingsMenu > summary');
    await page.selectOption('#activitySource', protocol);
    await key('Escape');
    await settle(page);
  }
  await source('udp');
  await select(targets.server);
  await record('udp', 'start', 0);
  for (let i = 1; i <= 3; i++) await record('udp', 'rank', i);
  await source('tcp');
  await select(targets.focus);
  await record('connection', 'start', 0);
  for (const [i, k] of ['rank', 'omit-socket', 'rank', 'delayed', 'rebound', 'rank'].entries())
    await record('connection', k, i + 1, 'connection-' + i);
  await select(targets.game);
  await key('ArrowRight');
  await select(targets.proc);
  await key('ArrowRight');
  await select(targets.focus);
  await record('reuse', 'start', 0);
  await record('reuse', 'retire', 1, 'reuse-missing');
  if (await row(targets.focus).count()) {
    const tr = row(targets.focus);
    // A real pointer can land on an aria-disabled placeholder during churn.
    // Playwright's locator.click waits for enablement and would miss the interval.
    await tr.scrollIntoViewIfNeeded();
    const box = await tr.boundingBox();
    assert(box);
    await page.mouse.click(box.x + 50, box.y + 12);
    point('placeholder-click', {
      selected: await page.evaluate(
        () => document.querySelector('#rows [aria-selected=true]')?.dataset.id || null,
      ),
      retained: await tr.evaluate((e) => e.hasAttribute('data-retained')),
    });
  }
  await record('reuse', 'rebound', 2, 'reuse-owner');
  await page.click('#expand');
  await settle(page);
  point('reuse-check', {
    matches: await row(targets.focus).count(),
    selected: await page.evaluate(
      () => document.querySelector('#rows [aria-selected=true]')?.dataset.id || null,
    ),
  });
  await record('reuse', 'rank', 3);
  await page.click('#collapse');
  await select(targets.game);
  await key('ArrowRight');
  await select(targets.proc);
  await key('ArrowRight');
  await select(targets.focus);
  await record('retirement', 'start', 0);
  for (let i = 1; i <= 5; i++) await record('retirement', 'retire', i, 'retire-' + i);
  await record('retirement', 'rank', 6, 'tuple-reappears');
  await select(targets.game);
  await key('ArrowRight');
  await record('transport', 'start', 0);
  await record('transport', 'interrupt', 1, 'offline');
  await record('transport', 'rank', 2, 'online');
  // A final synthetic mutation verifies the detector. It must not be scored as product behavior.
  await page.focus('#tree');
  const prior = await read(true);
  await page.evaluate((game) => {
    const tr = document.querySelector('#rows [data-id="' + game + '"]'),
      copy = tr.cloneNode(true);
    tr.remove();
    document.querySelector('#rows').append(copy);
    document.querySelector('#search').focus();
  }, targets.game);
  const now = await read(false);
  const control = changes(prior, now);
  point('positive-control', { ...control, counts: now.counts });
  assert(control.lostFocus && now.counts.app.rankChanged > 0 && now.counts.app.replaced > 0);
}
