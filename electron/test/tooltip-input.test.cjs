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
  class Control {
    constructor(title) { this.title = title; this.attributes = new Map(); }
    closest(selector) { return selector === '[title]' && this.title !== undefined ? this : null; }
    matches(selector) { return selector === ':focus-visible'; }
    getBoundingClientRect() { return { left: 0, bottom: 30, width: 80, height: 30 }; }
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
  vm.runInNewContext(text, {
    module, HTMLElement: Control, Element: Control, Node: Control,
    window: { addEventListener: listen }, innerWidth: 1200, innerHeight: 800,
    document: { createElement: () => tip, body: { append() {} }, addEventListener: listen },
    MutationObserver: class { observe() {} disconnect() {} takeRecords() {} },
  });
  module.exports.setupTooltips();
  return { Control, tip, emit: (type, event) => handlers[type](event) };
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
