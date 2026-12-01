const assert = require('node:assert/strict');
const { test } = require('node:test');
const { desktopDisplay } = require('../dist/test/desktop-display.cjs');

test('X11 launchers on the same display share the default screen only', () => {
  const x = DISPLAY => desktopDisplay(false, '/run/user/1000', { DISPLAY });
  for (const display of [':0', ':12', 'localhost:10', 'unix/:1', '[::1]:3']) {
    assert.equal(x(display + '.0'), x(display));
    assert.notEqual(x(display + '.1'), x(display));
  }
  assert.notEqual(x(':0'), x(':1'));
  assert.notEqual(x('localhost:0'), x('remote:0'));
});

test('Wayland socket names keep their own identity, including numeric suffixes', () => {
  const w = WAYLAND_DISPLAY => desktopDisplay(true, '/run/user/1000', { WAYLAND_DISPLAY });
  assert.equal(w('wayland-1'), w('/run/user/1000/wayland-1'));
  assert.equal(w(undefined), '/run/user/1000/wayland-0');
  assert.notEqual(w('wayland-1:0.0'), w('wayland-1:0'));
});
