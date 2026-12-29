const assert = require('node:assert/strict');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');
const { buildSync } = require('esbuild');

const [{ text: background }] = buildSync({
  entryPoints: [path.join(__dirname, '../src/background.ts')],
  bundle: true,
  platform: 'node',
  format: 'cjs',
  external: ['electron'],
  write: false,
}).outputFiles;

test('only File → Quit from a visible, focused, unminimized main window skips activation', async (t) => {
  for (const [name, windowState, fromFileMenu, shouldShow] of [
    ['File with focused main window', {}, true, false],
    ['File with hidden main window', { visible: false }, true, true],
    ['File with minimized main window', { minimized: true }, true, true],
    ['File with unfocused main window', { focused: false }, true, true],
    ['other Quit entry points with focused main window', {}, undefined, true],
  ]) {
    await t.test(name, async () => {
      const events = [];
      const main = {
        isVisible: () => windowState.visible ?? true,
        isMinimized: () => windowState.minimized ?? false,
        isFocused: () => windowState.focused ?? true,
      };
      const module = { exports: {} };
      let confirmation, announceFocus;
      const focused = new Promise(resolve => { announceFocus = resolve; });
      class Modal {
        constructor(options) {
          confirmation = this;
          assert.equal(options.parent, main);
          assert.equal(options.modal, true);
          assert.equal(options.title, 'Quit FlowGate UI');
          this.webContents = {
            mainFrame: { url: 'flowgate://app/quit.html' },
            setWindowOpenHandler() {}, on() {},
            ipc: { on: (name, choose) => { this.choose = choose; } },
          };
        }
        once(name, fn) { if (name === 'closed') this.closed = fn; }
        isDestroyed() { return false; }
        setMenu() {}
        async loadURL(url) { assert.equal(url, this.webContents.mainFrame.url); }
        show() { events.push('confirmation'); }
        focus() { events.push('focus'); announceFocus(); }
        close() { this.closed(); }
      }
      const electron = { nativeImage: { createFromPath: () => ({}) }, BrowserWindow: Modal };
      vm.runInNewContext(background, {
        module, __dirname: path.dirname(__dirname),
        require: name => {
          if (name === 'electron') return electron;
          if (name === 'node:child_process') return { execFile: () => {} };
          return require(name);
        },
        setInterval, clearInterval, performance,
      });
      const instance = new module.exports.Background(main, new Set(), () => ({
        control: { connected: true, events: [{ state: 'awaiting-decision', remainingMs: 1000 }] },
      }), () => events.push('show'), () => {}, () => events.push('quit'), () => {}, () => false, () => events.push('suspend'));
      try {
        const choice = instance.requestQuit(fromFileMenu);
        await focused;
        assert.deepEqual(events, ['suspend', ...(shouldShow ? ['show'] : []), 'confirmation', 'focus']);
        assert(instance.reviewingQuit);
        confirmation.choose({senderFrame: {}}, 'quit');
        await instance.requestQuit();
        assert.equal(events.at(-1), 'focus');
        confirmation.choose({senderFrame: confirmation.webContents.mainFrame}, 'keep');
        await choice;
        assert.equal(instance.reviewingQuit, false);
        assert.equal(events.includes('quit'), false);
      } finally {
        instance.close();
      }
    });
  }
});

test('no-tray login keeps the main window unmapped, while ordinary no-tray startup stays reachable', async () => {
  for (const login of [true, false]) {
    const module = { exports: {} };
    const electron = { nativeImage: { createFromPath: () => ({}) }, Notification: { isSupported: () => true } };
    let finishProbe, maps = 0, changes = 0;
    vm.runInNewContext(background, {
      module, __dirname: path.dirname(__dirname), setInterval, clearInterval, performance,
      require: name => name === 'electron' ? electron : name === 'node:child_process'
        ? { execFile: (_name, _args, _options, finish) => { finishProbe = finish; } } : require(name),
    });
    const main = {
      isVisible: () => false, isDestroyed: () => false, showInactive: () => ++maps, setIcon: () => {},
      webContents: { send: channel => { assert.equal(channel, 'background:changed'); ++changes; } },
    };
    const state = { control: { connected: false, events: [] }, observation: { connected: false } };
    const instance = new module.exports.Background(main, new Set(), () => state, () => {}, () => {},
      () => {}, () => {}, () => true, () => {}, login);
    try {
      assert.equal(instance.status().trayPending, true);
      finishProbe(Error('no watcher'), '');
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(instance.status().trayAvailable, false);
      assert.equal(instance.status().trayPending, false);
      assert.equal(maps, login ? 0 : 1);
      assert.equal(changes, 1);
    } finally { instance.close(); }
  }
});

test('tray distinguishes a disconnected queue from a verified zero and refreshes on reconnect', () => {
  const module = { exports: {} };
  let tip, menu;
  const electron = {
    nativeImage: { createFromPath: () => ({}) },
    Menu: { buildFromTemplate: (entries) => entries },
    Tray: class {
      isDestroyed() { return false; }
      setToolTip(value) { tip = value; }
      setContextMenu(entries) { menu = entries; }
      setImage() {}
      on() {}
      destroy() {}
    },
  };
  vm.runInNewContext(background, {
    module, __dirname: path.dirname(__dirname), setInterval, clearInterval, performance,
    require: name => name === 'electron' ? electron : name === 'node:child_process'
      ? { execFile: () => {} } : require(name),
  });
  const control = {
    connected: true, capabilities: ['continuous-firewall-v1'],
    protection: { state: 'stopped', cleanup: 'confirmed', desired_mode: 'monitoring' },
    events: [1, 2].map(id => ({ id, state: 'awaiting-decision', remainingMs: 2000 })),
  };
  const state = { control, observation: { connected: false } };
  const main = { isDestroyed: () => false, setIcon() {} };
  const instance = new module.exports.Background(main, new Set(), () => state, () => {}, () => {},
    () => {}, () => {}, () => false, () => {});
  try {
    const check = (status, count) => {
      instance.update(state);
      assert.equal(tip, 'FlowGate · ' + status);
      assert.equal(menu[1].label, 'Pending requests (' + count + ')');
    };
    check('2 pending · Monitoring only · protection stopped', 2);
    control.connected = false;
    check('Pending count unknown · Controller disconnected · protection unknown', 'unknown');
    control.connected = true;
    check('2 pending · Monitoring only · protection stopped', 2);
    control.events = [];
    check('0 pending · Monitoring only · protection stopped', 0);
    control.protection = { state: 'active', profile: 'incoming', cleanup: 'pending' };
    check('0 pending · Incoming protection · active', 0);
    control.protection = { state: 'degraded', cleanup: 'unconfirmed' };
    check('0 pending · Protection degraded · cleanup incomplete', 0);
    control.protection = undefined;
    control.enforcement = { state: 'active', profile: 'both' };
    check('0 pending · Protection unconfirmed', 0);
    control.capabilities = [];
    check('0 pending · Incoming + outgoing protection · active', 0);
  } finally { instance.close(); }
});
