// Real production popup with synthetic IPC. Keep the scope campaign opt-in so
// the older client and the original Phase 16B cards can be replayed unchanged.
import assert from 'node:assert/strict';

export async function scopeCases({
  control,
  ready,
  test,
  snapshot,
  emit,
  recording,
  until,
  action,
  sleep,
  short,
}) {
  function request(extra = {}) {
    const [e] = control.make(1, extra);
    e.flow.interface_index = 2;
    e.process_session = 'process';
    return e;
  }
  async function begin(extra) {
    control.resetSessions(true);
    const e = request(extra);
    control.replace([e]);
    const p = await ready(e.id);
    assert.equal(await p.locator('#decisionDuration').inputValue(), 'once');
    return { p, e };
  }
  if (short) {
    await test('scope-short', async () => {
      const first = control.writes.length;
      const { p } = await begin({ protocol: 'tcp', ipv6: true });
      const geometry = [];
      for (const [duration, field] of [
        ['once', null],
        ['60', null],
        ['session', 'sessionPort'],
        ['remember', 'rememberDuration'],
      ]) {
        const select = p.locator('#decisionDuration');
        if ((await select.inputValue()) !== duration) await select.selectOption(duration);
        const temporary = duration === 'once' || duration === '60';
        const id = temporary ? 'blockForAWhile' : 'block';
        await until(async () => p.locator('#' + id + ':enabled').isVisible(), 'compact action');
        await sleep(500);
        const measure = async (label) => {
          const card = await snapshot(p, label);
          const stats = await p.evaluate(
            ({ id, field, temporary }) => {
              function probe(key) {
                if (!key) return null;
                const el = document.getElementById(key);
                const box = el.getBoundingClientRect();
                const top = document.elementFromPoint(
                  box.x + box.width / 2,
                  box.y + box.height / 2,
                );
                return {
                  key,
                  hit: el.contains(top),
                  visible:
                    box.y >= 0 &&
                    box.bottom <= innerHeight + 1 &&
                    box.x >= 0 &&
                    box.right <= innerWidth + 1,
                  y: box.y,
                };
              }
              return {
                block: probe(id),
                allow: probe(temporary ? 'allowForAWhile' : 'allow'),
                selector: probe('decisionDuration'),
                focus: document.activeElement?.id,
                field: probe(field),
                scale: devicePixelRatio,
                scroll: [
                  ...document.querySelectorAll(
                    '#requestDetails,#requestCard,#promptBody,.prompt-shell',
                  ),
                ].map((e) => [e.id, e.scrollTop, e.scrollHeight - e.clientHeight]),
              };
            },
            { id, field, temporary },
          );
          emit({ kind: 'short', duration, label, viewport: card.size, ...stats });
          geometry.push(stats);
          return stats;
        };
        await measure('short-' + duration);
        const seen = [];
        await select.focus();
        for (let i = 0; i < 32; i++) {
          await p.keyboard.press('Tab');
          const active = await p.evaluate(() => document.activeElement?.id);
          seen.push(active);
          if (field && active === field) await measure('short-' + duration + '-field');
          if (seen.includes(id) && (!field || seen.includes(field))) break;
        }
        emit({ kind: 'short-tabs', duration, seen, id, field });
        await measure('short-' + duration + '-tab');
        assert(
          seen.includes(id) && (!field || seen.includes(field)),
          'required control absent from Tab order',
        );
      }
      assert.equal(control.writes.length, first);
      for (const g of geometry) {
        assert.equal(g.scale, 2);
        for (const x of [g.allow, g.block, g.selector])
          assert(x.hit && x.visible, 'off-screen action or duration ' + x.key);
        if (g.field && g.focus === g.field.key)
          assert(g.field.hit && g.field.visible, 'focused field unreachable');
      }
    });
    return;
  }
  async function show(p, duration, name) {
    const select = p.locator('#decisionDuration');
    if ((await select.inputValue()) !== duration) await select.selectOption(duration);
    const panel =
      duration === 'session'
        ? 'sessionFields'
        : duration === 'remember'
          ? 'rememberPanel'
          : 'fixedScope';
    const active = p.locator('#popupScope #' + panel);
    await active.waitFor();
    const button = panel === 'fixedScope' ? '#blockForAWhile' : '#block';
    await until(async () => p.locator(button + ':enabled').isVisible(), 'reviewable ' + name);
    await sleep(350);
    assert.equal(await p.locator('#popupScope fieldset:visible').count(), 1);
    assert(await p.locator('#requestMore').isHidden(), 'Details should stay closed');
    const card = await snapshot(p, name);
    const view = await active.evaluate((a) => {
      const shown = (x) => !!x.getClientRects().length;
      const fields = [...a.querySelectorAll('input,button,select')].filter(shown).map((f) => {
        const { x, y, width, height } = f.getBoundingClientRect();
        const top = document.elementFromPoint(x + width / 2, y + height / 2);
        return {
          key: f.id || f.dataset.field,
          disabled: f.disabled,
          value: f.type === 'checkbox' ? f.checked : f.value,
          tabIndex: f.tabIndex,
          hit: top === f || f.contains(top),
          inViewport:
            x >= 0 && y >= 0 && x + width <= innerWidth + 1 && y + height <= innerHeight + 1,
        };
      });
      return {
        text: a.innerText,
        fields,
        overflow: document.documentElement.scrollWidth > innerWidth + 1,
      };
    });
    emit({ kind: 'match-panel', name, duration, panel, ...view });
    assert.equal(card.duration, duration);
    assert(!view.overflow, 'horizontal overflow');
    for (const f of view.fields.filter((x) => !x.disabled)) {
      assert(f.tabIndex >= 0 && f.inViewport && f.hit, 'unreachable field ' + f.key);
    }
    if (panel === 'fixedScope') {
      assert.equal(view.fields.length, 0);
      assert.match(view.text, duration === 'once' ? /This request/i : /This process/i);
      if (duration !== 'once') {
        assert.match(view.text, /TCP and UDP/i);
        assert.match(view.text, /Any remote address/i);
      }
    }
    if (panel === 'sessionFields') {
      assert.equal(await active.locator('select:visible:enabled').count(), 2);
      assert.match(view.text, /Process 4242/i);
      assert.match(card.summary, /pending and future/i);
    }
    if (panel === 'rememberPanel') {
      const fields = active.locator('input:visible');
      assert.equal(await fields.count(), 5);
      const app = active.locator('input[data-field=application]');
      assert((await app.isChecked()) && (await app.isDisabled()), 'missing application anchor');
      assert.equal(await active.locator('select:visible').count(), 2);
    }
    return card;
  }
  async function change(p, field, value) {
    const count = control.sessionPreviews.size;
    await p.locator('#session' + field).selectOption(value);
    await until(() => control.sessionPreviews.size >= count + 2, 'new scope preview pair');
    await until(async () => p.locator('#allow:enabled').isVisible(), 'new scope active');
  }
  await test('scope-switch', () =>
    recording(async () => {
      const i = control.writes.length;
      const { p } = await begin();
      const once = await show(p, 'once', 'scope-once');
      const timed = await show(p, '60', 'scope-timed');
      const exact = await show(p, 'session', 'scope-current');
      assert.match(exact.summary, /This address/i);
      assert.match(exact.summary, /remote port 443/i);
      await change(p, 'Address', 'any');
      await change(p, 'Port', 'any');
      const wide = await show(p, 'session', 'scope-both');
      assert.match(wide.summary, /Any address/i);
      assert.match(wide.summary, /Any remote port/i);
      const rule = await show(p, 'remember', 'scope-rule');
      for (const field of ['address', 'port', 'protocol'])
        assert(
          await p.locator('#rememberPanel input[data-field=' + field + ']').isChecked(),
          'session widened rule',
        );
      const back = await show(p, 'once', 'scope-back');
      emit({
        kind: 'scope-geometry',
        cards: [once, timed, exact, wide, rule, back].map((c) => ({
          duration: c.duration,
          bounds: c.native.bounds,
          action: c.buttons.find((b) => b.id === 'block' || b.id === 'blockForAWhile'),
          focused: c.focused,
          element: c.element,
        })),
      });
      assert.equal(control.writes.length, i);
      assert.equal(control.events.length, 1);
    }));
  await test('scope-remember-wire', async () => {
    const { p, e } = await begin({ direction: 'incoming', protocol: 'tcp', ipv6: true });
    await show(p, 'remember', 'scope-incoming');
    const field = p.locator('#rememberPanel input[data-field=address]');
    assert(await field.isChecked());
    await field.focus();
    await p.keyboard.press('Space');
    assert(!(await field.isChecked()));
    await until(async () => p.locator('#block:enabled').isVisible(), 'edited rule');
    const card = await show(p, 'remember', 'scope-rule-keyboard');
    const d = await action(
      p,
      card.buttons.find((b) => b.id === 'block'),
      'keyboard',
    );
    assert.equal(d.operation, 'decide');
    assert.equal(d.scope, 'persistent');
    assert.deepEqual(d.ids, [e.id]);
    assert.equal(control.rules.length, 1);
    const filter = control.rules[0].filter;
    emit({ kind: 'accepted-fixture-rule', filter });
    assert.equal(filter.remote_address, '*');
    assert.equal(filter.local_port, 443);
    assert.equal(filter.protocol, 'tcp');
    assert.equal(filter.direction, 'incoming');
    assert.equal(filter.application, e.attribution.application.key);
  });
  await test('scope-next-request', async () => {
    const i = control.writes.length;
    const { p } = await begin();
    await show(p, 'session', 'scope-original');
    await change(p, 'Address', 'any');
    const next = request({ destination: 14, port: 8443, group: 'other', protocol: 'tcp' });
    control.replace([next]);
    const fresh = await ready(next.id);
    assert.equal(await fresh.locator('#decisionDuration').inputValue(), 'once');
    const current = await show(fresh, 'session', 'scope-replacement');
    assert.match(current.summary, /This address/i);
    assert.match(current.summary, /remote port 8443/i);
    for (const field of ['Address', 'Port'])
      assert.equal(await fresh.locator('#session' + field).inputValue(), 'current');
    assert.equal(control.writes.length, i);
    assert.deepEqual(
      control.events.map((x) => x.id),
      [next.id],
    );
  });
  await test('scope-press-change', async () => {
    const i = control.writes.length;
    const { p, e } = await begin();
    const original = await show(p, 'session', 'scope-press-old');
    const b = original.buttons.find((x) => x.id === 'allow');
    assert(b.enabled);
    await p.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
    emit({ kind: 'action', method: 'hold-through-preview-change', id: e.id, button: b.id });
    await p.mouse.down();
    try {
      // Programmatic Playwright selection while a trusted pointer is held.
      // Separately check fresh activation via the keyboard after release.
      await change(p, 'Address', 'any');
      const revised = await show(p, 'session', 'scope-press-new');
      assert.match(revised.summary, /Any address/i);
      const hit = await p.evaluate(
        ({ x, y, width, height }) =>
          document.elementFromPoint(x + width / 2, y + height / 2)?.closest('button')?.id,
        b,
      );
      emit({ kind: 'release-target', id: hit });
      assert.equal(hit, 'allow', 'changed button position during press');
    } finally {
      await p.mouse.up();
    }
    await sleep(900);
    assert.equal(control.writes.length, i, 'pointer release silently accepted a broader match');
    const d = await action(p, b, 'keyboard');
    assert.equal(d.operation, 'process-session-confirm');
    assert.equal(d.action, 'allow');
    assert.deepEqual(d.match, { address: 'any', port: 'current' });
    await sleep(800);
    assert.equal(control.writes.length, i + 1);
    assert.equal(control.rules.length, 0);
  });
}
