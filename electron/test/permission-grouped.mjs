// FLOWGATE_TEST_POPUP_POLISH=grouped node test/permission-popup-layout.mjs
// Native Electron windows over the existing fixture sockets. No saved rule is needed.
import assert from 'node:assert/strict';
import path from 'node:path';
import fs from 'node:fs/promises';
import { setTimeout as sleep } from 'node:timers/promises';

const scale = Number(process.env.FLOWGATE_TEST_GROUP_SCALE || 100);
const shots = process.env.FLOWGATE_CAPTURE_DIR;
const baseline = process.env.FLOWGATE_CAPTURE_BASELINE === '1';
const calls = [];
export async function configure(run) {
  const dir = path.join(run, 'build/desktop-session');
  await fs.mkdir(dir, { recursive: true });
  const dimensions = scale === 100 ? {} : { width: 900, height: 640 };
  await fs.writeFile(path.join(dir, 'electron-preferences.json'),
    JSON.stringify({ ...dimensions, ui: { promptScale: scale } }));
  if (shots) await fs.mkdir(shots, { recursive: true });
}

export function receive(query, finish) {
  calls.push({ query, finish });
}

const hex = n => n.toString(16).padStart(32, '0');
const ready = (page, selector, text) => page.waitForFunction(([selector, text]) => {
  const button = document.querySelector(selector);
  return button && !button.disabled && (!text || button.textContent.trim() === text);
}, [selector, text]);
const capture = async (p, name) => {
  if (shots) await p.screenshot({path: path.join(shots, name + '.png')});
};
const dimensions = p => p.evaluate(() => [innerWidth, innerHeight, devicePixelRatio,
  ...['decisionDuration', 'allow', 'block'].map(id => {
    const quick = document.getElementById(id + 'ForAWhile');
    const b = quick?.offsetWidth ? quick : document.getElementById(id);
    if (!b && id === 'decisionDuration') return;
    const { x, y, width, height } = b.getBoundingClientRect();
    if (!width || !height || x < 0 || y < 0 || x + width > innerWidth || y + height > innerHeight ||
        !b.contains(document.elementFromPoint(x + width / 2, y + height / 2)) ||
        b.scrollWidth > b.clientWidth || b.scrollHeight > b.clientHeight) throw Error('Clipped ' + id);
    if (document.getElementById('decisionDuration') && document.getElementById('promptQueueControls') &&
        id !== 'decisionDuration') {
      const nav = document.getElementById('dismiss').getBoundingClientRect();
      if (Math.abs(nav.y - y) > 1 || Math.abs(nav.height - height) > 1)
        throw Error('Navigation and ' + id + ' do not share the same row');
    }
    return [x, y, width, height];
  })]);

export async function verify({ app, requestWindow, request, decisions, generation, publish, split }) {
  const base = request('atlas-sync', 'Atlas Sync', 'outgoing');
  const unrelated = request('relay', 'Relay' + ' Synchronization'.repeat(12), 'incoming');
  unrelated.remembered_filter.remote_address = '2001:db8:31ab:42cd:53ef:6400:7511:8622';
  unrelated.flow.remote = '[' + unrelated.remembered_filter.remote_address + ']:65432';
  unrelated.id = hex(1000);
  let revision = 0;
  function show(numbers, similar = false) {
    const token = 'a'.repeat(64) + (++revision).toString(16).padStart(64, '0');
    const events = numbers.map(n => ({
      ...base, id: hex(n), request_group: 'atlas',
      flow: { ...base.flow, local: '[2001:db8::1]:' + (50100 + n) },
      ...(numbers.length > 1 && { block_group: token, block_group_count: numbers.length }),
    }));
    const otherPort = { ...base, id: hex(99), request_group: 'atlas',
      flow: { ...base.flow, remote: '[2001:db8::2]:8443' },
      remembered_filter: { ...base.remembered_filter, remote_port: 8443 } };
    publish([...events, ...(similar ? [otherPort] : []), unrelated]);
    return { version: 1, generation, operation: 'block-group-once', block_group: token,
      event_ids: events.map(e => e.id) };
  }
  const eight = [1, 2, 3, 4, 5, 6, 7, 8];
  show(eight);
  const p = await requestWindow(hex(1));
  const main = app.windows().find(page => page.url().endsWith('/index.html'));
  for (const page of [main, p]) page.setDefaultTimeout(6500);
  const block = p.locator('#blockForAWhile');
  const once = n => 'Block ' + n + ' once';
  await ready(p, '#blockForAWhile');
  await p.evaluate(() => document.fonts.ready);
  const native = await app.browserWindow(p);
  const bounds = await native.evaluate(w => {
    w.changes = [];
    for (const name of ['move', 'resize']) w.on(name, () => w.changes.push(w.getBounds()));
    return w.getBounds();
  });
  const initial = await dimensions(p);
  console.log('Initial popup', await block.innerText(), initial, bounds);
  await capture(p, 'popup');
  if (!baseline) assert.equal((await block.innerText()).trim(), once(8));
  await main.locator('#requestsTab').click();
  await main.locator('#requestRows tr[data-id="' + hex(1) + '"]').click();
  if (baseline) await main.locator('#rememberToggle').uncheck();
  else assert.equal(await main.locator('#decisionDuration').inputValue(), 'once');
  await ready(main, '#block', baseline ? 'Block' : once(8));
  await capture(main, 'pending');
  console.log('Pending', await main.locator('#block').innerText());
  if (baseline) return;
  if (split) {
    const menu = p.locator('#blockOptions');
    const trigger = p.locator('#blockChoices');
    const one = p.locator('#blockOne');
    const all = p.locator('#blockMatching');
    await block.press('ArrowDown');
    await menu.waitFor();
    assert.equal(await one.innerText(), 'Block once');
    assert.equal(await all.innerText(), 'Block 8 once');
    await capture(p, 'split-popup');
    await one.press('ArrowDown');
    assert(await all.evaluate(b => b === document.activeElement));
    await all.press('Escape');
    await menu.waitFor({ state: 'hidden' });
    assert(await block.evaluate(b => b === document.activeElement));
    assert.equal(await requestWindow(hex(1)), p);
    assert.deepEqual(await dimensions(p), initial);
    for (const event of ['resize', 'blur']) {
      await trigger.click();
      await menu.waitFor();
      await p.evaluate(name => window.dispatchEvent(new Event(name)), event);
      await menu.waitFor({ state: 'hidden' });
    }
    // Same visible count and request, but the daemon has replaced one member.
    // A held click cannot confirm that newer snapshot or a single decision.
    await trigger.click();
    await all.hover();
    await p.mouse.down();
    show([1, 2, 3, 4, 5, 6, 7, 9]);
    await menu.waitFor({ state: 'hidden' });
    await p.mouse.up();
    await sleep(600);
    assert.equal(calls.length + decisions.length, 0);
    await trigger.click();
    await one.dblclick();
    for (let i = 0; i < 80 && !decisions.length; ++i) await sleep(15);
    assert.deepEqual(decisions.map(q => [q.id, q.action, q.scope]), [[hex(1), 'block', 'once']]);
    assert.equal(calls.length, 0);
    show([2, 3, 4, 5, 6, 7, 9]);
    await main.locator('#requestRows tr[data-id="' + hex(2) + '"]').click();
    await ready(main, '#block', once(7));
    for (const selector of ['.blockSplit', '#blockChoices', '#blockOptions', '#blockOne', '#blockMatching'])
      assert.equal(await main.locator(selector).count(), 1, 'one Pending ' + selector + ' after replacement');
    await sleep(600);
    await main.locator('#blockChoices').press('Enter');
    await capture(main, 'split-pending');
    await main.locator('#blockOne').press('Enter');
    for (let i = 0; i < 80 && decisions.length < 2; ++i) await sleep(15);
    assert.deepEqual(decisions.map(q => [q.id, q.action, q.scope]),
      [[hex(1), 'block', 'once'], [hex(2), 'block', 'once']]);
    assert.equal(calls.length, 0);
    const reviewed = show([3, 4, 5, 6, 7, 9], true);
    await requestWindow(hex(3));
    await ready(p, '#blockForAWhile', once(6));
    await sleep(600);
    await trigger.click();
    await all.click();
    for (let i = 0; i < 80 && !calls.length; ++i) await sleep(15);
    assert.deepEqual(calls.map(x => x.query), [reviewed]);
    // Keep the old list published and withhold the response. A locked card
    // cannot offer a second decision against this snapshot.
    assert(await trigger.isHidden());
    assert(await block.isDisabled());
    publish([unrelated]);
    calls[0].finish({ blocked: 6, skipped: 0, members: reviewed.event_ids.map(id => ({ id, status: 'blocked' })) });
    await requestWindow(unrelated.id);
    await ready(p, '#blockForAWhile', 'Block once');
    assert(await trigger.isHidden());
    assert.deepEqual(await dimensions(p), initial);
    assert.equal(decisions.length, 2);
    // Exercise the fixed footer at the minimum native size after all of
    // the ordinary (no resizing) transition and submission assertions.
    if (scale === 100) {
      await native.evaluate(w => w.setContentSize(320, 180));
      await p.waitForFunction(() => innerWidth === 320 && innerHeight === 180);
      const short = await dimensions(p);
      await p.locator('#decisionDuration').press('Tab');
      await p.locator('#decisionDuration').focus();
      assert(await p.locator('#decisionDuration').evaluate(el => {
        const style = getComputedStyle(el);
        return el.matches(':focus-visible') && parseFloat(style.outlineOffset) + parseFloat(style.outlineWidth) <= 0;
      }), 'the focused selector must leave the permission summary visible');
      await capture(p, 'short-single');
      assert.deepEqual(await dimensions(p), short);
    }
    console.log('PASS split Block mouse, keyboard, stale membership, single and exact group');
    return;
  }
  // Select in the same renderer task. A later control poll must never insert
  // the rule button and move Allow or Block during a press.
  const targets = [unrelated.id, hex(1)];
  assert.deepEqual(await main.evaluate(ids => ids.map(id => {
    document.querySelector('#requestRows tr[data-id="' + id + '"]').click();
    const card = document.getElementById('requestDetails');
    return [card.dataset.eventId, !!card.querySelector('#createRule')?.offsetWidth];
  }), targets), targets.map(id => [id, true]));
  for (const [page, geometry] of [[p, initial], [main, await dimensions(main)]]) {
    const duration = page.locator('#decisionDuration');
    assert.equal(await duration.inputValue(), 'once');
    for (const value of ['60', 'remember', 'once']) {
      await duration.selectOption(value);
      assert.equal(await duration.inputValue(), value);
      assert.equal(await page.locator('#blockChoices').isVisible(), value === 'once');
      assert.deepEqual(await dimensions(page), geometry, 'controls moved for ' + value);
    }
    await ready(page, page === p ? '#blockForAWhile' : '#block', once(8));
  }
  await block.focus();
  show([...eight, ...Array.from({ length: 56 }, (_, i) => 200 + i)]);
  await ready(p, '#blockForAWhile', once(64));
  // During the short review guard an immediate key press must never submit.
  await block.press('Enter');
  await sleep(600);
  assert.equal(calls.length + decisions.length, 0, 'a click was queued during the change guard');
  assert.deepEqual(await dimensions(p), initial);
  await capture(p, 'popup-64');
  show(eight, true);
  await ready(p, '#blockForAWhile', once(8));
  console.log('Subset', await block.getAttribute('title'));
  assert.match(await block.getAttribute('title'), /8 of 9/);
  assert.match(await p.locator('#requestMatches').innerText(), /8 of 9/);
  await capture(p, 'popup-subset');
  assert.deepEqual(await dimensions(p), initial);
  assert(await block.evaluate(b => b === document.activeElement));
  assert.equal(await requestWindow(hex(1)), p);
  // Keep the representative and count unchanged but swap one of the eligible IDs.
  // The ninth similar request leaves too, so we can observe the updated frame.
  await sleep(600);
  await block.hover();
  await p.mouse.down();
  const reviewed = show([1, 2, 3, 4, 5, 6, 7, 10]);
  await p.waitForFunction(() => document.getElementById('blockForAWhile')?.title.includes('Block 8 once'));
  await ready(p, '#blockForAWhile', once(8));
  await sleep(600);
  await p.mouse.up();
  await sleep(600);
  assert.equal(calls.length + decisions.length, 0, 'changed set accepted the previous press');
  await block.dblclick();
  for (let i = 0; i < 80 && !calls.length; i++) await sleep(15);
  assert.deepEqual(calls.map(x => x.query), [reviewed]);
  assert.equal(decisions.length, 0);
  const members = reviewed.event_ids.map((id, i) => ({ id, status: i === 7 ? 'expired' : 'blocked' }));
  show([111, 112, 113]);
  calls[0].finish({ blocked: 7, skipped: 1, members });
  await main.locator('#requestRows tr[data-id="' + hex(111) + '"]').waitFor();
  const next = await requestWindow(hex(111));
  assert.equal(next, p);
  await ready(p, '#blockForAWhile', once(3));
  assert.deepEqual(await dimensions(p), initial);
  assert.equal(calls.length, 1);
  assert.equal(decisions.length, 0);
  await ready(p, '#allowForAWhile', 'Allow once');
  await p.locator('#allowForAWhile').press('Enter');
  for (let i = 0; i < 80 && !decisions.length; i++) await sleep(15);
  assert.deepEqual(decisions.map(q => [q.id, q.action, q.scope]), [[hex(111), 'allow', 'once']]);
  const remaining = show([112, 113]);
  await main.locator('#requestRows tr[data-id="' + hex(112) + '"]').click();
  assert.equal(await main.locator('#decisionDuration').inputValue(), 'once');
  await ready(main, '#block', once(2));
  await sleep(600);
  await main.locator('#block').press('Enter');
  for (let i = 0; i < 80 && calls.length < 2; i++) await sleep(15);
  assert.deepEqual(calls.map(x => x.query), [reviewed, remaining]);
  publish([unrelated]);
  calls[1].finish({ blocked: 2, skipped: 0, members: remaining.event_ids.map(id => ({ id, status: 'blocked' })) });
  await requestWindow(unrelated.id);
  await ready(p, '#blockForAWhile', 'Block once');
  assert.deepEqual(await dimensions(p), initial);
  await capture(p, 'popup-single');
  assert.deepEqual(await native.evaluate(w => w.changes), []);
  assert.equal(calls.length, 2);
  assert.equal(decisions.length, 1);
  console.log('PASS grouped Block once', initial);
}
