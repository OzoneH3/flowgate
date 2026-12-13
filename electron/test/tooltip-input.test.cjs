const assert = require('node:assert/strict');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');
const { buildSync } = require('esbuild');

const [{ text }] = buildSync({
  entryPoints: [path.join(__dirname, '../src/tooltip.ts')],
  bundle: true, platform: 'browser', format: 'cjs', write: false,
}).outputFiles;

function setup() {
  const handlers = {};
  let hit = null;
  let frames = [];
  const paint = () => {
    const pending = frames;
    frames = [];
    for (const f of pending) f();
  };
  class Control {
    constructor(title) { this.title = title; this.isConnected = true; this.attributes = new Map(); }
    closest(selector) { return selector === '[title]' && this.title !== undefined ? this : null; }
    matches(selector) { return selector === ':focus-visible'; }
    contains(node) { return node === this; }
    getBoundingClientRect() { return { left: 0, top: 0, bottom: 30, width: 80, height: 30 }; }
    setAttribute(key, value) { this.attributes.set(key, value); }
    getAttribute(key) { return key === 'title' ? this.title : this.attributes.get(key); }
    removeAttribute(key) { this.attributes.delete(key); }
    showPopover() { this.open = true; }
    hidePopover() { this.open = false; }
  }
  const tip = new Control();
  tip.style = {};
  const module = { exports: {} };
  const listen = (type, fn) => { handlers[type] = fn; };
  const window = { addEventListener: listen, screenX: 320, screenY: 130 };
  vm.runInNewContext(text, {
    module, HTMLElement: Control, Element: Control, Node: Control,
    requestAnimationFrame: fn => frames.push(fn),
    window, innerWidth: 1200, innerHeight: 800,
    document: {
      createElement: () => tip, body: { append() {} }, addEventListener: listen,
      elementFromPoint: (x, y) => x === 40 && y === 15 ? hit : null,
    },
    MutationObserver: class { observe() {} disconnect() {} takeRecords() {} },
  });
  module.exports.setupTooltips();
  function emit(type, event, paintNow = true) {
    handlers[type]({ timeStamp: 0, ...event });
    if (paintNow) paint();
  }
  return { Control, tip, window, setHit: (target) => { hit = target; }, emit, paint };
}

// Chromium can recompute the hit target without any input when a table or
// menu moves beneath the pointer, on either side of the activation key.
for (const [phase, title] of [['before', undefined], ['after', 'Another row']]) {
  test('stationary pointer crossing ' + phase + ' Enter preserves the keyboard description', () => {
    const { Control, tip, emit } = setup();
    const button = new Control('Show details');
    button.setAttribute('aria-describedby', 'context');
    const event = { target: new Control(title), pointerType: 'mouse', clientX: 120, clientY: 210,
      movementX: 0, movementY: 0 };
    const enter = () => emit('keydown', { key: 'Enter', target: button });
    emit('focusin', { target: button });
    if (phase === 'after') enter();
    emit('pointerout', { relatedTarget: event.target });
    emit('pointerover', event);
    if (phase === 'before') enter();
    assert.equal(tip.open, true);
    assert.equal(tip.textContent, button.title);
    assert.equal(button.getAttribute('aria-describedby'), 'context flowgateTooltip');
    assert.equal(event.target.title, title);

    emit('pointermove', event);
    emit('pointermove', { ...event, pointerType: 'touch', movementX: 2 });
    assert.equal(tip.textContent, button.title);
    emit('pointermove', { ...event, clientY: 211, movementY: 1 });
    assert.equal(button.getAttribute('aria-describedby'), 'context');
    assert.equal(tip.open, !!title);
    if (title) assert.equal(tip.textContent, title);
    emit('keydown', { key: 'Escape' });
    assert.equal(tip.open, false);
    assert.equal(event.target.title, title);
  });
}

for (const timing of ['window moved', 'queued before focus', 'queued before Enter']) {
  test('keyboard help ignores a pointer sample ' + timing + ' and follows the next real movement', () => {
    const { Control, tip, emit, window } = setup();
    const button = new Control('Status');
    const event = { target: new Control('Local Network'), pointerType: 'mouse',
      clientX: 640, clientY: 423, screenX: 960, screenY: 553,
      movementX: -588, movementY: -259, timeStamp: 1500 };
    emit('focusin', { target: button, timeStamp: 1400 });
    if (timing === 'queued before focus') event.timeStamp = 1350;
    else emit('keydown', { key: 'Enter', target: button, timeStamp: 1450 });
    if (timing === 'queued before Enter') event.timeStamp = 1440;
    if (timing === 'window moved') {
      window.screenX = 0;
      window.screenY = 0;
    }
    emit('pointerout', { relatedTarget: event.target });
    emit('pointerover', event);
    emit('pointermove', event);
    assert.equal(button.getAttribute('aria-describedby'), 'flowgateTooltip');
    assert.equal(tip.textContent, 'Status');
    assert.equal(event.target.title, 'Local Network');

    emit('pointermove', { ...event, clientX: 641, screenX: window.screenX + 641,
      screenY: window.screenY + 423, movementX: 1, movementY: 0, timeStamp: 1501 });
    assert.equal(button.getAttribute('aria-describedby'), undefined);
    assert.equal(tip.textContent, 'Local Network');
  });
}

for (const timing of ['before focus', 'after focus', 'after Enter']) {
  test('window placement before focus with its pointer update ' + timing, () => {
    const { Control, tip, emit, window } = setup();
    const button = new Control('Status');
    const cell = new Control('Row');
    const pointer = { pointerType: 'mouse', pointerId: 1, target: cell,
      clientX: 1228, clientY: 678, screenX: 1548, screenY: 808,
      movementX: 0, movementY: 0, timeStamp: 620 };
    emit('pointermove', pointer);
    window.screenX = 0;
    window.screenY = 0;
    const update = (timeStamp) => {
      const rebased = { ...pointer, clientX: 640, clientY: 419, screenX: 640, screenY: 419, timeStamp };
      emit('pointerout', { ...rebased, relatedTarget: cell });
      emit('pointerover', rebased);
      emit('pointermove', { ...rebased, movementX: -908, movementY: -389 });
    };
    if (timing === 'before focus') update(1280);
    emit('focusin', { target: button, timeStamp: 1300 });
    if (timing === 'after focus') update(1318);
    emit('keydown', { key: 'Enter', target: button, timeStamp: 1344 });
    if (timing === 'after Enter') update(1360);
    assert.equal(button.getAttribute('aria-describedby'), 'flowgateTooltip');
    assert.equal(tip.textContent, 'Status');
    emit('pointermove', { ...pointer, clientX: 641, clientY: 419, screenX: 641, screenY: 419,
      movementX: 1, timeStamp: 1400 });
    assert.equal(button.getAttribute('aria-describedby'), undefined);
    assert.equal(tip.textContent, 'Row');
  });
}

test('a different pointer can take over immediately after placement', () => {
  const { Control, tip, emit, window } = setup();
  const button = new Control('Status');
  const cell = new Control('Row');
  emit('pointermove', { target: cell, pointerType: 'pen', pointerId: 2 });
  window.screenX = 0;
  emit('focusin', { target: button, timeStamp: 200 });
  emit('pointermove', { target: cell, pointerType: 'mouse', pointerId: 1, timeStamp: 201,
    clientX: 120, clientY: 210, movementX: 1, movementY: 0 });
  assert.equal(button.getAttribute('aria-describedby'), undefined);
  assert.equal(tip.textContent, 'Row');
});

for (const resize of [true, false]) {
  test('a pointer that leaves before paint keeps keyboard help' + (resize ? ' across a resize' : ''), () => {
    const { Control, tip, emit, setHit, paint } = setup();
    const button = new Control('Allow this connection only.');
    const body = new Control();
    const target = new Control('Another row');
    const first = { target: body, pointerType: 'mouse', pointerId: 1, clientX: 940, clientY: 475,
      movementX: 0, movementY: 0, timeStamp: 200 };
    if (resize) {
      emit('pointermove', first);
      emit('resize', {});
    }
    setHit(button);
    emit('focusin', { target: button, timeStamp: 480 });
    const next = { ...first, target, clientX: 620, clientY: 345, timeStamp: 487 };
    emit('pointerout', { ...next, target: body, relatedTarget: target }, false);
    emit('pointerover', { ...next, relatedTarget: body }, false);
    emit('pointermove', { ...next, movementX: -320, movementY: -130 }, false);
    emit('pointerout', { ...next, relatedTarget: null }, false);
    paint();
    emit('resize', {});
    assert.equal(button.getAttribute('aria-describedby'), 'flowgateTooltip');
    assert.equal(tip.textContent, button.title);
    assert.equal(target.title, 'Another row');
    emit('pointerover', next);
    emit('pointermove', { ...next, clientX: 621, movementX: 1, timeStamp: 488 });
    assert.equal(button.getAttribute('aria-describedby'), undefined);
    assert.equal(tip.textContent, 'Another row');
  });
}

test('queued hover cannot overwrite a newer keyboard action or restore dismissed help', () => {
  for (const kind of ['focusin', 'keydown', 'pointerdown', 'blur', 'wheel']) {
    const { Control, tip, emit } = setup();
    const target = new Control('Another row');
    emit('focusin', { target: new Control('Status'), timeStamp: 10 });
    emit('pointermove', { target, pointerType: 'mouse', movementY: 1, timeStamp: 11 }, false);
    emit(kind, { key: 'Enter', target: new Control('Details'), timeStamp: 12 });
    assert.equal(target.title, 'Another row');
    if (kind === 'focusin') assert.equal(tip.textContent, 'Details');
    else if (kind === 'keydown') assert.equal(tip.textContent, 'Status');
    else assert.equal(tip.open, false);
  }
});

for (const timing of ['before focus', 'after focus', 'before paint']) {
  test('a resize ' + timing + ' rebases a pointer sample from outside the viewport only once', () => {
    const { Control, tip, emit, setHit, paint } = setup();
    const button = new Control('Allow this connection only.');
    const target = new Control('Another row');
    const event = { target, pointerType: 'mouse', pointerId: 1, clientX: 4.5625, clientY: 495.496,
      movementX: -1266, movementY: -130, timeStamp: 537 };
    setHit(button);
    if (timing === 'before focus') emit('resize', {});
    emit('focusin', { target: button, timeStamp: 310 });
    if (timing === 'after focus') emit('resize', {});
    emit('pointerover', event, false);
    emit('pointermove', event, false);
    if (timing === 'before paint') emit('resize', {}, false);
    paint();
    assert.equal(button.getAttribute('aria-describedby'), 'flowgateTooltip');
    assert.equal(tip.textContent, button.title);
    emit('pointermove', { ...event, clientX: 5.5625, movementX: 1, movementY: 0, timeStamp: 540 });
    assert.equal(button.getAttribute('aria-describedby'), undefined);
    assert.equal(tip.textContent, 'Another row');
  });
}

test('a resize does not consume a real first move between two points inside the viewport', () => {
  const { Control, tip, emit, setHit } = setup();
  const button = new Control('Status');
  setHit(button);
  emit('focusin', { target: button, timeStamp: 1400 });
  emit('resize', {});
  emit('pointermove', { target: new Control('Local Network'), pointerType: 'mouse',
    clientX: 10, clientY: 700, movementX: -1100, movementY: 670, timeStamp: 1700 });
  assert.equal(button.getAttribute('aria-describedby'), undefined);
  assert.equal(tip.textContent, 'Local Network');
});

test('a large deliberate movement in a stable window hands hover to the pointer immediately', () => {
  const { Control, tip, emit } = setup();
  const button = new Control('Status');
  emit('focusin', { target: button, timeStamp: 1400 });
  emit('pointermove', { target: new Control('Local Network'), pointerType: 'mouse',
    clientX: 640, clientY: 423, screenX: 960, screenY: 553,
    movementX: -588, movementY: -259, timeStamp: 1500 });
  assert.equal(button.getAttribute('aria-describedby'), undefined);
  assert.equal(tip.textContent, 'Local Network');
});

test('keyboard help still ends on focus loss, an explicit dismissal, or a pointer press', () => {
  const { Control, tip, emit } = setup();
  const button = new Control('Show details');
  for (const type of ['focusout', 'blur', 'keydown', 'pointerdown', 'scroll', 'resize']) {
    emit('focusin', { target: button });
    assert.equal(tip.open, true);
    emit(type, { key: 'Escape' });
    assert.equal(tip.open, false, type);
    assert.equal(button.getAttribute('aria-describedby'), undefined);
  }
  emit('pointerover', { target: button, pointerType: 'mouse', clientX: 40, clientY: 15 });
  assert.equal(tip.open, true);
  assert.equal(button.title, '');
  emit('pointerout', { relatedTarget: null });
  assert.equal(tip.open, false);
  assert.equal(button.title, 'Show details');
});

for (const type of ['scroll', 'resize']) {
  test('a late ' + type + ' keeps help on the visible keyboard target and drops it when covered', () => {
    const { Control, tip, emit, setHit } = setup();
    const button = new Control('Allow this connection only.');
    button.setAttribute('aria-describedby', 'context');
    setHit(button);
    emit('focusin', { target: button });
    emit(type, { target: new Control() });
    assert.equal(tip.open, true);
    assert.equal(tip.textContent, button.title);
    assert.equal(button.getAttribute('aria-describedby'), 'context flowgateTooltip');
    setHit(new Control());
    emit(type, { target: new Control() });
    assert.equal(tip.open, false);
    assert.equal(button.getAttribute('aria-describedby'), 'context');
  });
}

test('deliberate wheel input and layout changes on a hovered target still dismiss help', () => {
  const { Control, tip, emit, setHit } = setup();
  const button = new Control('Allow this connection only.');
  setHit(button);
  emit('focusin', { target: button });
  emit('wheel', { target: button });
  assert.equal(tip.open, false);
  emit('pointerover', { target: button, pointerType: 'mouse', clientX: 40, clientY: 15 });
  assert.equal(tip.open, true);
  emit('scroll', { target: button });
  assert.equal(tip.open, false);
  assert.equal(button.title, 'Allow this connection only.');
});
