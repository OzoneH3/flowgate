// FLOWGATE_TEST_POPUP_POLISH=compact node test/permission-popup-layout.mjs
// Uses the real preload, renderer, native window and private daemon socket.
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';

const names = [
  'Atlas Sync',
  'Beacon',
  'Relay',
  'Stream Bridge',
  'Steam.exe',
  'PathOfExile.exe',
  '',
  'Atlas Sync',
  'Archive' + 'Synchronization'.repeat(14) + '.exe',
  'Cloud Mirror',
  'Timekeeper',
  'Archive Service',
  'Library.exe',
  'Telemetry',
  'Beacon',
  'Host Monitor',
  'Listener',
];
const v6 = '2001:db8:31ab:42cd:53ef:6400:7511:8622';
function fixture(request, n) {
  const id = 'compact-' + n;
  const incoming = [2, 10, 17].includes(n);
  const e = request(id, names[n - 1], incoming ? 'incoming' : 'outgoing', 600);
  const app = e.attribution.application;
  const address =
    n === 10 ? v6 : n === 16 ? 'archive.' + 'regional.'.repeat(18) + 'example.test' : '203.0.113.' + n;
  e.flow.remote = (n === 10 ? '[' + address + ']' : address) + ':443';
  e.flow.local = n === 10 ? '[2001:db8::1]:50123' : '192.0.2.23:50123';
  e.flow.family = n === 10 ? 'ipv6' : 'ipv4';
  e.remembered_filter.remote_address = address;
  e.attribution.owners[0].pid = n === 9 ? 2147483647 : 4281;
  e.attribution.reason = 'Executable matched the socket owner.';
  e.reason = 'No matching permission.';
  if ([3, 4, 14, 17].includes(n)) {
    e.flow.protocol = e.remembered_filter.protocol = 'udp';
    e.decision_effects = {
      once_window_seconds: 30,
      once_scope: 'This app version, account and UDP flow.',
      allow_once: n === 4 ? 'discard_future_only' : 'recheck',
      block_once: n === 4 ? 'discard_may_reprompt' : 'discard',
      allow_remember: 'recheck',
      block_remember: 'discard',
    };
    e.scope_previews.once = 'This application and UDP flow.';
  }
  if ([5, 6, 9, 13].includes(n)) {
    Object.assign(app, {
      kind: 'wine',
      prefix: '/fixture/prefix-' + n + '/' + 'library/'.repeat(8),
      runtime: n === 6 ? 'Proton' : 'Wine',
      executable: '/fixture/' + 'folder/'.repeat(n === 9 ? 60 : 1) + app.name,
    });
    e.attribution.owners[0].executable = app.executable;
  }
  if (n === 7) {
    e.attribution = {
      status: 'unknown',
      owners: [],
      visibility_complete: false,
      reason: 'No verified socket owner.',
    };
    delete e.remembered_filter;
    e.scope_previews = { once: 'Only this request.' };
  }
  return e;
}

async function geometry(page, native) {
  const bounds = await native.evaluate((w) => w.getBounds());
  const layout = await page.evaluate(() => {
    const ids = ['allow', 'block', 'dismiss', 'decisionDuration'];
    const rects = {},
      problems = [];
    for (const id of ids) {
      const primary = document.getElementById(id);
      const el = primary.hidden ? document.getElementById(id + 'ForAWhile') : primary;
      const { x, y, width, height, right, bottom } = el.getBoundingClientRect();
      if (
        !width ||
        !height ||
        x < 0 ||
        y < 0 ||
        right > innerWidth ||
        bottom > innerHeight ||
        el.scrollHeight > el.clientHeight + 1 ||
        el.scrollWidth > el.clientWidth + 1 ||
        !el.contains(document.elementFromPoint(x + width / 2, y + height / 2))
      )
        problems.push('clipped ' + id);
      for (const [other, r] of Object.entries(rects))
        if (x < r.x + r.width && y < r.y + r.height && right > r.x && bottom > r.y)
          problems.push(id + ' overlaps ' + other);
      rects[id] = { x, y, width, height };
    }
    for (const id of ['requestCard', 'promptBody']) {
      const el = document.getElementById(id);
      if (el.scrollHeight > el.clientHeight + 1 || el.scrollWidth > el.clientWidth + 1)
        problems.push(id + ' overflow ' + [el.scrollHeight, el.clientHeight, el.scrollWidth, el.clientWidth]);
    }
    if (document.getElementById('requestMore').hidden) {
      if (document.querySelector('#rememberPanel input')?.getBoundingClientRect().width)
        problems.push('rule filters leaked outside Details');
      if (document.getElementById('requestDetails').dataset.eventId === 'compact-7' &&
          document.querySelector('#decisionDuration option[value=remember]'))
        problems.push('unexpected Remember option');
    }
    if (document.activeElement?.id === 'allow') problems.push('persistent Allow focused');
    return { rects, problems, scale: devicePixelRatio };
  });
  return { bounds, ...layout };
}

export async function verifyCompact({
  app,
  requestWindow,
  request,
  decisions,
  delayedPreviews,
  publish,
  run,
}) {
  const baseline = process.env.FLOWGATE_CAPTURE_BASELINE === '1';
  const out = process.env.FLOWGATE_CAPTURE_DIR || run;
  await fs.mkdir(out, { recursive: true });
  const queue = names.map((_, i) => fixture(request, i + 1));
  const first = queue[0];
  publish([first]);
  const popup = await requestWindow(first.id);
  const main = app.windows().find((p) => p.url().endsWith('/index.html'));
  for (const page of [popup, main]) page.setDefaultTimeout(6000);
  const native = await app.browserWindow(popup);
  const desktop = await app.browserWindow(main);
  const records = [];
  const ready = async (n) => {
    await popup.waitForFunction(
      ([id, action]) =>
        document.getElementById('requestDetails')?.dataset.eventId === id &&
        document.getElementById(action)?.disabled === false,
      ['compact-' + n, baseline && n !== 7 ? 'allow' : 'allowForAWhile'],
    );
    await popup.evaluate(() => document.fonts.ready);
  };
  await ready(1);
  await native.evaluate((w) => {
    w.fixtureBoundsChanges = [];
    for (const type of ['move', 'resize'])
      w.on(type, () => w.fixtureBoundsChanges.push({ type, bounds: w.getBounds() }));
  });
  const scale = await popup.evaluate(() => devicePixelRatio);
  console.log({ scale, out, pid: app.process().pid });
  if (process.env.FLOWGATE_EXPECT_SCALE) assert.equal(scale, Number(process.env.FLOWGATE_EXPECT_SCALE));
  const save = async (id, page = popup) => {
    if (baseline) await sleep(450);
    await page.mouse.move(1, 1);
    await page.screenshot({ path: path.join(out, id + '.png') });
    console.log(id, await (page === popup ? native : desktop).evaluate((w) => w.getBounds()));
  };
  const measure = async (id) => {
    if (baseline) return;
    const frame = await geometry(popup, native);
    records.push({ id, ...frame });
    if (frame.problems.length) {
      await save('failure');
      console.log(await popup.locator('body').innerText());
    }
    assert.deepEqual(frame.problems, [], id);
    assert.deepEqual(frame.bounds, records[0].bounds, id);
    assert.deepEqual(frame.rects, records[0].rects, id);
  };
  const select = async (n) => {
    await main.evaluate((id) => window.flowgate.openPrompt(id), 'compact-' + n);
    await ready(n);
  };
  await measure('initial');
  await save('01');
  if (baseline && scale !== 1) return;
  await main.locator('#requestsTab').click();
  const matches = Array.from({ length: 3 }, (_, i) => ({ ...structuredClone(queue[7]), id: 'match-' + i }));
  publish([...queue, ...matches]);
  await main.waitForSelector('tr[data-id="compact-17"]');
  await measure('queue burst');
  for (const n of [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17]) {
    await select(n);
    if (!baseline && (n === 8 || n === 12)) {
      await popup.locator('#decisionDuration').selectOption('remember');
      await popup.waitForFunction(() => !document.getElementById('allow').disabled);
    }
    if (n === 11) await popup.locator(baseline ? '#forAWhileDuration' : '#decisionDuration').selectOption('60');
    if (n === 12) {
      if (!baseline) await popup.locator('#promptReviewJump').click();
      await popup.locator('#rememberPanel input[data-field=protocol]').check();
      await ready(n);
      await popup.locator('#rememberPreview').evaluate((el) => el.scrollIntoView({ block: 'start' }));
    }
    if (n === 13 || n === 14) {
      await popup.locator('#detailsToggle').click();
      await popup
        .locator(n === 13 ? '[data-section=application]' : '#udpOnceNote')
        .evaluate((el) => el.scrollIntoView({ block: 'start' }));
    }
    if (!baseline) {
      if (n === 2) assert.match(await popup.locator('#requestPeer').innerText(), /Local port 50123/);
      if (n === 4)
        assert.match(
          await popup.locator('#decisionWarning').innerText(),
          /future sends only.*discarded.*retry required.*held packets only/,
        );
      if (n === 8) assert.match(await popup.locator('#promptReviewJump').innerText(), /4 matches/);
      if (n === 9) assert.match(await popup.locator('#requestApplication strong').innerText(), /…/);
      if (n === 10) assert.match(await popup.locator('#requestPeer').innerText(), /8622/);
      if (n === 13) assert((await popup.locator('#requestExecutable').innerText()).includes('Library.exe'));
      if (n === 14) assert.match(await popup.locator('#udpOnceNote').innerText(), /Delivery unconfirmed/);
    }
    await measure('case ' + n);
    if (scale === 1) await save(n > 15 ? 'extra-' + n : String(n).padStart(2, '0'));
  }
  await select(15);
  const expiry = queue[14];
  // Inspect the disabled state under held input, before automatic retirement.
  await popup.locator('#allowForAWhile').hover();
  await popup.mouse.down();
  expiry.deadline = new Date(Date.now() + 1600).toISOString();
  await popup.waitForFunction(() =>
    document.querySelector('#promptCountdown')?.innerText.includes('expired'),
  );
  assert(await popup.locator('#allow').isDisabled());
  await measure('expired');
  if (scale === 1) await save('15');
  await popup.mouse.up();
  if (baseline) await select(1);
  else await ready(1);
  await main.locator('tr[data-id="compact-1"]').click();
  for (const [width, height] of [
    [800, 550],
    [1024, 640],
    [1180, 720],
  ]) {
    await desktop.evaluate((w, size) => w.setContentSize(...size), [width, height]);
    await sleep(160);
    if (!baseline) {
      const visible = await main.locator('#decisionActions').evaluate((el) => {
        const r = el.getBoundingClientRect();
        return (
          r.bottom <= innerHeight &&
          r.right <= innerWidth &&
          el.contains(document.elementFromPoint(r.x + 12, r.y + 12))
        );
      });
      assert(visible, 'Pending actions ' + width);
    }
  }
  if (scale === 1) {
    await save('16', main);
    await main.locator('#detailsToggle').click();
    await save('17', main);
  }
  if (baseline) return;
  await measure('before series');
  await popup.locator('#decisionDuration').selectOption('remember');
  await popup.waitForFunction(() => !document.getElementById('allow').disabled);
  // A response for a superseded draft must not re-enable the old choice.
  await popup.locator('#promptReviewJump').click();
  await popup.locator('#rememberDuration').selectOption('600');
  for (let i = 0; i < 100 && delayedPreviews.length < 2; i++) await sleep(20);
  assert.equal(delayedPreviews.length, 2);
  assert(await popup.locator('#allow').isDisabled());
  await measure('stale preview');
  await popup.locator('#rememberDuration').selectOption('300');
  await ready(1);
  for (const release of delayedPreviews.splice(0)) release();
  await sleep(100);
  assert.match(await popup.locator('#allow').innerText(), /5 min/);
  await measure('renewed preview');
  for (let i = 0; i < 100; i++) {
    await measure('before ' + i);
    const n = [2, 4, 5, 6, 7, 9, 10, 11, 3, 16, 17, 1][i % 12];
    await select(n);
    if (i % 10 === 3) await popup.locator('#detailsToggle').press('Enter');
    await measure('after ' + i);
  }
  if (scale === 1) {
    // Replace the request while a mouse press is held over a temporary Allow.
    await select(1);
    const action = popup.locator('#allowForAWhile');
    await action.hover();
    await popup.mouse.down();
    await sleep(120);
    publish([queue[1]]);
    await popup.waitForFunction(() => document.querySelector('#allowForAWhile')?.disabled);
    await measure('resolved externally');
    await popup.mouse.up();
    await ready(2);
    await measure('after release');
    assert.equal(decisions.length, 0);

    // Queue publications never replace the displayed request without explicit Next.
    // Optional real-time frame capture uses the same native window throughout.
    const film = process.env.FLOWGATE_CAPTURE_FRAMES;
    if (film) await fs.mkdir(film, { recursive: true });
    const clock = performance.now();
    const frames = [];
    let recording = Boolean(film);
    const capture = (async () => {
      while (recording) {
        const start = performance.now();
        // Chromium can retire its previous surface during loadURL. Sample the
        // next frame without replaying input or fabricating an image.
        const png = await native.evaluate(async (w) => {
          try {
            return (await w.webContents.capturePage()).toPNG().toString('base64');
          } catch (error) {
            if (!String(error).includes('UnknownVizError')) throw error;
          }
        });
        if (!png) {
          await sleep(50);
          continue;
        }
        const name = String(frames.length).padStart(4, '0') + '.png';
        frames.push({ name, ms: Math.round(start - clock) });
        await fs.writeFile(path.join(film, name), Buffer.from(png, 'base64'));
        await sleep(Math.max(0, 100 - (performance.now() - start)));
      }
    })();
    try {
      await popup.mouse.move(1, 1);
      let current = queue[1];
      for (const n of [3, 5, 6, 9, 10, 7, 4, 11, 16, 17, 13, 1]) {
        const next = queue[n - 1];
        publish([current, next]);
        await popup.waitForFunction(() => document.querySelector('#dismiss')?.dataset.nextRequest === 'true');
        await measure('arrival ' + n);
        assert.equal(await popup.locator('#requestDetails').getAttribute('data-event-id'), current.id);
        await popup.locator('#dismiss').click();
        await ready(n);
        publish([next]);
        await popup.waitForFunction(() => document.querySelector('#dismiss')?.dataset.nextRequest === 'false');
        await measure('explicit next ' + n);
        current = next;
      }
      await sleep(600);
    } finally {
      recording = false;
      await capture;
      if (film) await fs.writeFile(path.join(film, 'timing.json'), JSON.stringify(frames));
    }
  }
  assert.equal(decisions.length, 0);
  // A Wayland configure can notify Electron of a move to the same bounds.
  // Check every notification as well as both sides of each request change.
  const notifications = await native.evaluate((w) => w.fixtureBoundsChanges);
  for (const { bounds } of notifications) assert.deepEqual(bounds, records[0].bounds);
  await fs.writeFile(path.join(out, 'notifications.json'), JSON.stringify(notifications));

  await fs.writeFile(path.join(out, 'geometry.json'), JSON.stringify(records, null, 2));
  console.log('PASS', records.length, 'samples');
}
