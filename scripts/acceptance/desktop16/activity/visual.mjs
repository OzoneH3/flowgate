import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';
import { identifiers } from './fixture.mjs';
// Flags are triage signals. Scrolling, decorative layers and ellipses need human review.
export function inspect() {
  const rounded = (r) => [r.x, r.y, r.width, r.height].map(Math.round);
  const key = (e) =>
    e.id ||
    e.getAttribute('aria-label') ||
    e.title ||
    e.innerText?.trim().slice(0, 40) ||
    e.className ||
    e.tagName;
  const visible = (e) => {
    if (!e.checkVisibility({ visibilityProperty: true, opacityProperty: true })) return false;
    const closed = e.closest('details:not([open])');
    return !closed || closed.querySelector(':scope > summary')?.contains(e);
  };
  const root = document.querySelector('dialog[open]') || document.body;
  const actions = [...root.querySelectorAll('button,input,select,summary,[role="button"],a')].filter(visible);
  let depth = 0,
    disabled = 0;
  const unreachable = [],
    clipped = [],
    occluded = [],
    overflow = [],
    overlap = [],
    untabbable = [],
    control = [];
  const seen = new Set();
  for (const e of actions) {
    const r = e.getBoundingClientRect();
    if (!r.width || !r.height) continue;
    const name = key(e);
    if (e.matches(':disabled,[aria-disabled="true"]')) disabled++;
    else if (e.tabIndex < 0) untabbable.push(name);
    if (
      e.tagName === 'BUTTON' &&
      e.innerText.trim() &&
      (e.scrollWidth > e.clientWidth + 2 || e.scrollHeight > e.clientHeight + 2)
    )
      clipped.push(name);
    let ancestor = e.parentElement,
      scroll = 0,
      inScroll = false;
    while (ancestor) {
      const b = ancestor.getBoundingClientRect(),
        s = getComputedStyle(ancestor);
      const vert =
        ['auto', 'scroll'].includes(s.overflowY) && ancestor.scrollHeight > ancestor.clientHeight + 1;
      const horiz =
        ['auto', 'scroll'].includes(s.overflowX) && ancestor.scrollWidth > ancestor.clientWidth + 1;
      if (vert || horiz) scroll++;
      if (
        (vert && (r.y < b.y - 2 || r.bottom > b.bottom + 2)) ||
        (horiz && (r.x < b.x - 2 || r.right > b.right + 2))
      )
        inScroll = true;
      if (
        !inScroll &&
        ((['hidden', 'clip'].includes(s.overflowY) && (r.y < b.y - 3 || r.bottom > b.bottom + 3)) ||
          (['hidden', 'clip'].includes(s.overflowX) && (r.x < b.x - 3 || r.right > b.right + 3)))
      )
        unreachable.push(name);
      if (ancestor === root) break;
      ancestor = ancestor.parentElement;
    }
    depth = Math.max(depth, scroll);
    if (inScroll) continue;
    if (r.right > innerWidth + 2 || r.x < -2 || r.bottom > innerHeight + 2 || r.y < -2)
      unreachable.push(name);
    const el = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
    if (el && !e.contains(el) && !el.contains(e) && !e.matches(':disabled')) occluded.push([name, key(el)]);
    for (const other of seen) {
      if (other.contains(e) || e.contains(other)) continue;
      const a = other.getBoundingClientRect();
      if (
        Math.min(a.right, r.right) - Math.max(a.left, r.left) > 3 &&
        Math.min(a.bottom, r.bottom) - Math.max(a.top, r.top) > 3
      )
        overlap.push([name, key(other)]);
    }
    seen.add(e);
    if (e.id) control.push({ name, bounds: rounded(r) });
  }
  for (const e of root.querySelectorAll('main,nav,header,aside,.table-scroll,.filterbar,dialog'))
    if (visible(e) && e.scrollWidth > e.clientWidth + 2)
      overflow.push([key(e), e.scrollWidth - e.clientWidth]);
  return {
    viewport: [innerWidth, innerHeight],
    factor: devicePixelRatio,
    documentOverflow: document.documentElement.scrollWidth - innerWidth,
    size: [actions.length, disabled],
    scrollDepth: depth,
    unreachable: [...new Set(unreachable)].slice(0, 30),
    control,
    clipped: [...new Set(clipped)].slice(0, 30),
    occluded: occluded.slice(0, 30),
    overlap: overlap.slice(0, 30),
    overflow,
    untabbable: untabbable.slice(0, 30),
    actionButtons: actions
      .filter((e) => e.tagName === 'BUTTON' && /allow once|block.*once|end now/i.test(e.innerText))
      .map((e) => ({ label: e.innerText, enabled: !e.disabled, bounds: rounded(e.getBoundingClientRect()) })),
    focus: key(document.activeElement),
    empty: root.innerText.trim().length < 40,
    text: root.innerText.slice(0, 650),
  };
}

export async function visual({ page, app, row, state, screenshot, point, settle }) {
  const shot = async (label, p = page) => {
    await p.mouse.move(8, 38);
    await delay(260);
    await settle(p);
    const metrics = await p.evaluate(inspect);
    const bounds = await (await app.browserWindow(p)).evaluate((w) => w.getBounds());
    await screenshot(label, p);
    point('visual', { label, bounds, ...metrics });
  };
  const attempt = async (label, fn) => {
    try {
      await fn();
    } catch (err) {
      point('visual-error', { label, error: String(err).slice(0, 400) });
      await screenshot(label + '-error').catch(() => {});
    }
  };
  page.setDefaultTimeout(2200);
  const press = (s) => page.locator(s).click();
  const focus = () => page.evaluate(() => document.activeElement?.id || document.activeElement?.tagName);
  const keys = async (p, count) => {
    const items = [];
    for (let i = 0; i < count; i++) {
      await p.keyboard.press('Tab');
      items.push(
        await p.evaluate(
          () =>
            document.activeElement.id ||
            document.activeElement.getAttribute('aria-label') ||
            document.activeElement.tagName,
        ),
      );
    }
    return items;
  };
  await shot('activity');
  await attempt('keyboard', async () => {
    await page.focus('#tree');
    await page.keyboard.press('ArrowDown');
    point('keyboard', {
      treeFocus: await focus(),
      selected: await page.locator('#rows [aria-selected=true]').getAttribute('data-id'),
      tabs: await keys(page, 12),
    });
  });
  await attempt('details', async () => {
    await row(identifiers.game).locator('.row-name-text').click();
    await page.keyboard.press('ArrowRight');
    await shot('details');
    await row(identifiers.proc).locator('.row-name-text').click();
    await page.keyboard.press('ArrowRight');
    await row(identifiers.focus).locator('.row-name-text').click();
    await shot('connection');
  });
  await attempt('settings', async () => {
    await press('#settingsMenu > summary');
    await shot('settings');
  });
  await page.keyboard.press('Escape');
  await attempt('queue', async () => {
    state.queue = true;
    await press('#queueHealth');
    await shot('queue');
  });
  await page.keyboard.press('Escape');
  state.queue = false;
  for (const [label, selector] of [
    ['decisions', '#decisionLogTab'],
    ['usage', '#observedUsageTab'],
    ['rules', '#rulesTab'],
  ]) {
    await attempt(label, async () => {
      await press(selector);
      await delay(400);
      await shot(label);
    });
  }
  await attempt('editor', async () => {
    await page.locator('#ruleRows tr').first().click();
    await press('#editRule');
    await page.locator('#ruleEditor').waitFor();
    await shot('editor');
  });
  await page.keyboard.press('Escape');
  await attempt('resize', async () => {
    await press('#activityTab');
    const window = await app.browserWindow(page);
    const record = async (action) => {
      await delay(350);
      const metrics = await window.evaluate((w) => ({
        bounds: w.getBounds(),
        visible: w.isVisible(),
        minimized: w.isMinimized(),
        maximized: w.isMaximized(),
      }));
      point('window', { action, ...metrics, hidden: await page.evaluate(() => document.hidden) });
      return metrics;
    };
    const original = await record('original');
    await window.evaluate((w) => {
      w.unmaximize();
      w.setSize(930, 640);
    });
    await record('resize');
    await shot('resized');
    await window.evaluate((w, { maximized, bounds }) => {
      w.setBounds(bounds);
      if (maximized) w.maximize();
    }, original);
    await record('restore-size');
    await window.evaluate((w) => w.minimize());
    await record('minimize');
    await window.evaluate((w) => w.restore());
    await record('restore');
    await window.evaluate((w) => w.hide());
    await record('hide');
    await window.evaluate((w) => w.show());
    await record('show');
  });
  await attempt('pending', async () => {
    await press('#requestsTab');
    await shot('empty');
    state.pending = 8;
    state.started = Date.now() - 400;
    await page.locator('#requestRows tr').first().waitFor({ timeout: 6000 });
    await shot('pending');
  });
  await attempt('popup', async () => {
    let prompt;
    for (let i = 0; i < 60 && !prompt; i++) {
      for (const p of app.windows().filter((p) => p.url().includes('prompt.html')))
        if (await p.evaluate(() => !document.hidden && !!document.querySelector('#allow')).catch(() => false))
          prompt = p;
      if (!prompt) await delay(100);
    }
    if (!prompt) {
      await page.locator('#requestRows tr').first().click();
      await delay(400);
      prompt = app.windows().find((p) => p.url().includes('prompt.html'));
    }
    if (!prompt) throw Error('No standalone popup');
    prompt.setDefaultTimeout(2500);
    await prompt.waitForFunction(() => !document.hidden);
    prompt.on('pageerror', (err) => point('visual-error', { label: 'popup-pageerror', error: String(err) }));
    await shot('popup', prompt);
    const more = prompt.getByText('Details', { exact: true }).first();
    if (await more.count()) {
      await more.click();
      await shot('more', prompt);
      await more.click();
    }
    point('keyboard', { popupTabs: await keys(prompt, 14) });
    state.pending = 128;
    await prompt.waitForFunction(
      () => document.querySelector('#promptPending')?.innerText.includes('128'),
      null,
      { timeout: 6000 },
    );
    await shot('burst', prompt);
    state.expire = true;
    await delay(1600);
    if (!prompt.isClosed() && (await prompt.evaluate(() => !document.hidden))) await shot('expired', prompt);
    else point('expired', { hidden: true });
  });

  // Offscreen positive control for the same geometry detector, after all real screens.
  const test = await page
    .evaluate(() => {
      const root = document.createElement('dialog');
      root.id = 'qa-dialog';
      root.innerHTML =
        '<button id="qa-a">overflow</button><button id="qa-b">overlap</button><button id="qa-c" tabindex="-1">unreachable</button>';
      document.body.appendChild(root);
      root.showModal();
      for (const e of root.children)
        Object.assign(e.style, {
          position: 'fixed',
          left: e.id === 'qa-c' ? '-400px' : '8px',
          top: '8px',
          width: '26px',
          padding: '0',
          minWidth: '0',
          height: '24px',
          whiteSpace: 'nowrap',
          overflow: 'hidden',
        });
      return root.id;
    })
    .catch(() => null);
  if (test) {
    const check = await page.evaluate(inspect);
    point('geometry-control', {
      clipped: check.clipped,
      overlap: check.overlap,
      unreachable: check.unreachable,
      untabbable: check.untabbable,
    });
    assert(
      check.clipped.includes('qa-a') &&
        check.overlap.length &&
        check.unreachable.includes('qa-c') &&
        check.untabbable.includes('qa-c'),
    );
  } else throw Error('No geometry control');
}

// Separate the first captured popup from placement after the KWin fallback.
// Do not click a decision. A real tab sequence checks below-fold navigation.
export async function compact({ page, app, state, screenshot, point, settle }) {
  await page.click('#requestsTab');
  state.pending = 8;
  state.started = Date.now() - 400;
  await page.locator('#requestRows tr').first().waitFor({ timeout: 6000 });
  let prompt;
  for (let i = 0; i < 60 && !prompt; i++) {
    prompt = app.windows().find((p) => p.url().includes('prompt.html'));
    if (!prompt) await delay(100);
  }
  assert(prompt, 'no standalone window');
  await prompt.waitForFunction(
    // Once can use the quick action while the persistent control is hidden and disabled.
    () =>
      !document.hidden &&
      [...document.querySelectorAll('button:enabled')].some(
        (e) => e.getClientRects().length && /^block( [0-9]+)? once$/i.test(e.innerText.trim()),
      ),
    undefined,
    { timeout: 6000 },
  );
  await delay(1700);
  const target = await prompt.evaluate(() => {
    const visible = [...document.querySelectorAll('button:enabled')].filter((e) => e.getClientRects().length);
    return (
      visible.find((e) => /^block( [0-9]+)? once$/i.test(e.innerText.trim())) ??
      visible.find((e) => e.id === 'block')
    )?.id;
  });
  assert(target, 'no active Block action');
  const capture = async (label) => {
    await settle(prompt);
    const position = await prompt.evaluate((id) => {
      const el = document.getElementById(id),
        box = el.getBoundingClientRect();
      const x = box.x + box.width / 2,
        y = box.y + box.height / 2;
      return {
        label: el.innerText,
        enabled: !el.disabled,
        focused: document.activeElement === el,
        visible: el.contains(document.elementFromPoint(x, y)),
        belowFold: box.bottom > innerHeight + 1,
        offscreen: box.top > innerHeight,
        box: [box.x, box.y, box.width, box.height],
      };
    }, target);
    const result = await prompt.evaluate(inspect);
    point('visual', { label, position, ...result });
    await screenshot(label, prompt);
  };
  await capture('settled');
  const stops = [];
  for (let i = 0; i < 30; i++) {
    await prompt.keyboard.press('Tab');
    const current = await prompt.evaluate(() => document.activeElement.id || document.activeElement.tagName);
    stops.push(current);
    if (current === target) break;
  }
  point('keyboard', { popupTabs: stops });
  await capture('keyboard-block');
}
