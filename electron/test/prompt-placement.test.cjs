const { test } = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const { placementScript, PROMPT_TITLE, promptTitle } = require('../dist/test/prompt-placement.cjs');
test('KDE placement only touches own PID and fixed permission caption', () => {
  const desired = { x: 2040, y: 980, width: 520, height: 460 };
  const windows = [
    { pid: 42, caption: promptTitle(7) },
    { pid: 43, caption: promptTitle(7) },
    { pid: 42, caption: promptTitle(8) },
    { pid: 42, caption: 'FlowGate' },
    { pid: 42, caption: 'Firefox' },
  ];
  const workspace = { windowList: () => windows };
  vm.runInNewContext(placementScript(42, 7, desired), {
    workspace,
    print: () => {},
  });
  assert.deepEqual({ ...windows[0].frameGeometry }, desired);
  assert.equal(workspace.activeWindow, undefined);
  for (const w of windows.slice(1)) assert.equal(w.frameGeometry, undefined);
  assert.throws(() => placementScript(-1, 7, desired));
  assert.throws(() => placementScript(42, 7, { ...desired, x: NaN }));
});
test('KDE configured priority overrides Electron output order and uses that output workarea', () => {
  const { primaryOutputName } = require('../dist/test/prompt-placement.cjs');
  assert.equal(
    primaryOutputName({
      outputs: [
        { name: 'DP-3', priority: 2, connected: true },
        { name: 'DP-2', priority: 1, connected: true },
      ],
    }),
    'DP-2',
  );
  assert.equal(
    primaryOutputName({
      outputs: [
        { name: 'disabled', priority: 0, connected: true },
        { name: 'missing', priority: 1, connected: false },
      ],
    }),
    undefined,
  );
  const w = { pid: 42, caption: promptTitle(7) },
    output = { name: 'DP-2' };
  const workspace = {
    windowList: () => [w],
    screens: [{ name: 'DP-3' }, output],
    sendClientToScreen: (window, o) => assert.equal(o, output),
    currentDesktopForScreen: () => 1,
    clientArea: () => ({ x: 2560, y: 0, width: 2560, height: 1392 }),
  };
  vm.runInNewContext(placementScript(42, 7, { x: 2040, y: 980, width: 520, height: 460 }, 'DP-2'), {
    workspace,
    KWin: { PlacementArea: 0 },
    print: () => {},
  });
  assert.deepEqual({ ...w.frameGeometry }, { x: 4600, y: 932, width: 520, height: 460 });
});

test('startup handshake on KWin 6.6 waits for native configure and reveals without activation', () => {
  const { placementQML } = require('../dist/test/prompt-placement.cjs');
  const qml = placementQML(42, 7, { x: 0, y: 0, width: 520, height: 460 }, 'primary');
  const body = qml.slice(
    qml.indexOf('  function tick() {') + '  function tick() {'.length,
    qml.lastIndexOf('\n  }'),
  );
  const output = { name: 'primary' },
    other = { name: 'secondary' };
  let requested,
    focused = 0,
    stopped = 0;
  const w = {
    pid: 42,
    caption: promptTitle(7),
    internalId: 'native-A',
    output: other,
    opacity: 0,
    setMaximize() {},
    get frameGeometry() {
      return this.actual;
    },
    set frameGeometry(v) {
      requested = v;
    },
    actual: { x: 0, y: 0, width: 1280, height: 848 },
  };
  const state = {
    ticks: 0,
    nativeID: null,
    previous: '',
    stable: 0,
    applied: 0,
    waited: 0,
    confirmed: 0,
  };
  const workspace = {
    stackingOrder: [w, { ...w, pid: 43 }],
    screens: [other, output],
    sendClientToScreen(win, o) {
      win.output = o;
    },
    currentDesktop: { id: 'desktop-1' },
    clientArea(_kind, _output, desktop) {
      assert.equal(desktop, workspace.currentDesktop);
      return { x: 2000, y: 30, width: 900, height: 570 };
    },
    set activeWindow(v) {
      assert.equal(v, w);
      focused++;
    },
  };
  const context = vm.createContext({
    state,
    target: w,
    workspace,
    clock: {
      stop() {
        stopped++;
      },
    },
    KWin: { PlacementArea: 0 },
    console: { log() {} },
  });
  const tick = () => vm.runInContext(`(function(){${body}})()`, context);
  for (let i = 0; i < 5; i++) tick();
  assert.equal(w.opacity, 0);
  assert.equal(focused, 0);
  assert(requested);
  // Requested setBounds is NOT proof; native actual frame remains the restored main size.
  assert.equal(state.confirmed, 0);
  w.actual = { ...requested };
  for (let i = 0; i < 3; i++) tick();
  assert.equal(w.opacity, 1);
  assert.equal(w.keepAbove, true);
  assert.equal(focused, 0);
  assert.equal(stopped, 1);
  assert.deepEqual({ ...w.actual }, { x: 2380, y: 140, width: 520, height: 460 });
  assert.match(qml, /windowAdded.connect/);
  assert.match(qml, /windowAdded.disconnect/);
});
test('KWin minimizes only its idle permission window before geometry settles and guards late restores', () => {
  const { placementQML } = require('../dist/test/prompt-placement.cjs');
  const bounds = { x: 0, y: 0, width: 520, height: 460 };
  const qml = placementQML(42, 7, bounds, 'primary', false);
  const root = { target: null }, clock = { running: true };
  const context = vm.createContext({ root, clock, console: { log() {} } });
  const added = vm.runInContext('(' + qml.match(/function added\(w\) \{[\s\S]*?\n  \}/)[0] + ')', context);
  const changed = vm.runInContext('(' + qml.match(/function onMinimizedChanged\(\) \{[\s\S]*?\n    \}/)[0] + ')', context);
  for (const other of [{ pid: 43, caption: promptTitle(7) }, { pid: 42, caption: promptTitle(8) }, { pid: 42, caption: 'FlowGate' }]) {
    added(Object.freeze(other));
    assert.equal(context.target, undefined);
  }
  const shell = { pid: 42, caption: promptTitle(7), output: { name: 'primary' }, minimized: false };
  added(shell);
  assert.equal(context.target, shell);
  root.target = context.target;
  assert.deepEqual([shell.minimized, shell.opacity, shell.skipTaskbar, shell.skipSwitcher], [true, 0, true, true]);
  assert.match(qml, /target: clock.running \? root.target : null/);
  shell.minimized = false;
  changed();
  assert.equal(shell.minimized, true);
  clock.running = false;
  shell.minimized = false;
  changed();
  assert.equal(shell.minimized, false, 'a real reveal must remain visible after setup');
  for (const args of [[true, false], [true, true], [true, true, false]])
    assert.doesNotMatch(placementQML(42, 7, bounds, 'primary', ...args), /idleGuard|onMinimizedChanged/);
});
test('handshake rejects native-window replacement', () => {
  const { placementQML } = require('../dist/test/prompt-placement.cjs');
  const qml = placementQML(42, 7, { x: 0, y: 0, width: 520, height: 460 }, 'primary');
  const body = qml.slice(
    qml.indexOf('  function tick() {') + '  function tick() {'.length,
    qml.lastIndexOf('\n  }'),
  );
  const output = { name: 'primary' },
    w = { pid: 42, caption: promptTitle(7), internalId: 'new-native', output };
  let stopped = false;
  const context = vm.createContext({
    state: { ticks: 0, nativeID: 'old-native' },
    workspace: { stackingOrder: [w] },
    clock: {
      stop() {
        stopped = true;
      },
    },
  });
  vm.runInContext(`(function(){${body}})()`, context);
  assert.equal(stopped, true);
  assert.equal(w.opacity, undefined);
});

test('fullscreen primary redirects only the permission window to a free secondary output', () => {
  const primary={name:'DP-1'},secondary={name:'DP-2'};
  const desktop={id:1},otherDesktop={id:2};
  const run=(over={},screens=[primary,secondary],extra=[],perOutput=true)=>{
    const permission={pid:42,caption:promptTitle(7)};
    const game={pid:99,caption:'Synthetic fullscreen',fullScreen:true,minimized:false,output:primary,desktops:[desktop],...over};
    let target;
    const workspace={screens,windowList:()=>[permission,game,...extra],currentDesktop:desktop,
      ...(perOutput ? {currentDesktopForScreen:()=>desktop} : {}),
      sendClientToScreen:(w,output)=>{assert.equal(w,permission);target=output;},
      clientArea:(_kind,output,currentDesktop)=>{
        assert.equal(currentDesktop,desktop);
        return output===primary?{x:0,y:0,width:1920,height:1080}:{x:1920,y:0,width:1600,height:900};
      }};
    vm.runInNewContext(placementScript(42,7,{x:1400,y:620,width:520,height:460},'DP-1'),{workspace,KWin:{PlacementArea:0},print:()=>{}});
    assert.equal(game.frameGeometry,undefined,'fullscreen application is never moved');
    assert.equal(workspace.activeWindow,undefined,'placement does not request activation');
    return {permission,target};
  };
  const redirected=run();
  assert.equal(redirected.target,secondary);
  assert.deepEqual({...redirected.permission.frameGeometry},{x:3000,y:440,width:520,height:460});
  assert.equal(run({},[primary,secondary],[],false).target,secondary,'KWin 6.6 uses its shared desktop for fullscreen routing');
  assert.equal(run({desktops:[otherDesktop]},[primary,secondary],[],false).target,primary);
  assert.equal(run({fullScreen:false}).target,primary);
  assert.equal(run({minimized:true}).target,primary);
  assert.equal(run({desktops:[otherDesktop]}).target,primary);
  assert.equal(run({output:secondary}).target,primary);
  assert.equal(run({},[primary]).target,primary);
  assert.equal(run({},[primary,secondary],[{pid:100,fullScreen:true,output:secondary}]).target,primary,'no free secondary preserves primary fallback');
});

test('startup handshake uses fullscreen routing while awaiting native geometry confirmation', () => {
  const {placementQML}=require('../dist/test/prompt-placement.cjs');
  const qml=placementQML(42,7,{x:0,y:0,width:520,height:460},'DP-1');
  const body=qml.slice(qml.indexOf('  function tick() {')+'  function tick() {'.length,qml.lastIndexOf('\n  }'));
  const primary={name:'DP-1'},secondary={name:'DP-2'};
  const permission={pid:42,caption:promptTitle(7),internalId:'one',output:primary,opacity:0,setMaximize(){},frameGeometry:{x:0,y:0,width:1280,height:800}};
  const game={pid:99,fullScreen:true,output:primary};
  const state={ticks:0,nativeID:null,previous:'',stable:0,applied:0,waited:0,confirmed:0};
  const workspace={screens:[primary,secondary],stackingOrder:[permission,game],currentDesktopForScreen:()=>1,
    sendClientToScreen:(w,output)=>{w.output=output;},clientArea:()=>({x:1920,y:0,width:1600,height:900})};
  const context=vm.createContext({state,target:permission,workspace,clock:{stop(){}},KWin:{PlacementArea:0},console:{log(){}}});
  vm.runInContext(`(function(){${body}})()`,context);
  game.fullScreen=false; // Alt-tab during the asynchronous startup handshake.
  for(let i=0;i<12;i++)vm.runInContext(`(function(){${body}})()`,context);
  assert.equal(permission.output,secondary);
  assert.equal(permission.opacity,1);
  assert.equal(workspace.activeWindow,undefined);
});

test('borderless output-covering windows redirect without treating normal maximized windows as fullscreen', () => {
  const primary={name:'DP-1',geometry:{x:0,y:0,width:1920,height:1080}},secondary={name:'DP-2',geometry:{x:1920,y:0,width:1920,height:1080}};
  const run=(frame,over={},primaryName='DP-1')=>{
    const permission={pid:42,caption:promptTitle(7)};
    const game={pid:100,output:primary,fullScreen:false,normalWindow:true,noBorder:true,frameGeometry:frame,...over};
    let selected;
    const workspace={screens:[primary,secondary],windowList:()=>[permission,game],currentDesktopForScreen:()=>1,
      sendClientToScreen:(w,o)=>{assert.equal(w,permission);selected=o;},clientArea:(_k,o)=>o.geometry};
    vm.runInNewContext(placementScript(42,7,{x:0,y:0,width:520,height:460},primaryName),{workspace,KWin:{PlacementArea:0},print(){}});
    return selected;
  };
  assert.equal(run({...primary.geometry}),secondary);
  assert.equal(run({...primary.geometry},{},''),secondary,'discovery failure still uses fullscreen-aware routing');
  assert.equal(run({...primary.geometry},{},'missing-output'),secondary,'removed configured output has a usable fallback');
  assert.equal(run({x:0,y:30,width:1920,height:1050}),primary,'maximized workarea leaves panel space');
  assert.equal(run({...primary.geometry},{noBorder:false}),primary);
  assert.equal(run({...primary.geometry},{normalWindow:false}),primary,'panel/desktop surfaces are excluded');
  assert.equal(run({...primary.geometry},{minimized:true}),primary);
});


test('reused popup stays on secondary after alt-tab, but recovers when output disconnects', () => {
  const primary={name:'DP-1',geometry:{x:0,y:0,width:1920,height:1080}};
  const secondary={name:'DP-2',geometry:{x:1920,y:0,width:1600,height:900}};
  const permission={pid:42,caption:promptTitle(7),output:primary};
  const game={pid:99,fullScreen:true,output:primary};
  const workspace={screens:[primary,secondary],windowList:()=>[permission,game],
    currentDesktopForScreen:()=>1, clientArea:(_k,o)=>o.geometry,
    sendClientToScreen:(w,o)=>{w.output=o;}};
  const resize=(height=460)=>vm.runInNewContext(
    placementScript(42,7,{x:0,y:0,width:520,height},'DP-1',true),
    {workspace,KWin:{PlacementArea:0},print(){}});
  resize();
  assert.equal(permission.output,secondary,'warm popup moves away from fullscreen primary');
  game.fullScreen=false;
  game.minimized=true;
  resize(650);
  assert.equal(permission.output,secondary,'expanding Details after alt-tab retains output');
  assert.deepEqual({...permission.frameGeometry},{x:3000,y:250,width:520,height:650});
  resize();
  assert.equal(permission.output,secondary,'next compact request retains output');
  workspace.screens=[primary];
  resize();
  assert.equal(permission.output,primary,'disconnected output falls back to available primary');
});

test('a new popup returns to primary after fullscreen ends on the reused window', () => {
  const { placementQML } = require('../dist/test/prompt-placement.cjs');
  const primary = { name: 'DP-1', geometry: { x: 1920, y: 24, width: 1920, height: 1056 } };
  const secondary = { name: 'DP-2', geometry: { x: 0, y: 24, width: 1920, height: 1056 } };
  const permission = {
    pid: 42, caption: promptTitle(7), internalId: 'reused', output: primary,
    frameGeometry: { x: 3320, y: 620, width: 520, height: 460 },
  };
  const game = { pid: 99, fullScreen: true, output: primary };
  const workspace = {
    screens: [secondary, primary], stackingOrder: [permission, game],
    currentDesktopForScreen: () => 1, clientArea: (_kind, output) => output.geometry,
    sendClientToScreen: (w, output) => { w.output = output; },
    set activeWindow(_value) { assert.fail('placement must not activate the prompt'); },
  };
  const layout = (height, retainOutput) => {
    const qml = placementQML(42, 7, { x: 0, y: 0, width: 520, height }, primary.name, true, true, retainOutput);
    const body = qml.slice(qml.indexOf('  function tick() {') + '  function tick() {'.length, qml.lastIndexOf('\n  }'));
    let stopped = false;
    const context = vm.createContext({
      workspace, KWin: { PlacementArea: 0 }, console: { log() {} },
      clock: { stop: () => { stopped = true; } },
      state: { ticks: 0, nativeID: null, applied: 0, confirmed: 0, output: null },
    });
    for (let i = 0; i < 11 && !stopped; i++) vm.runInContext(`(function(){${body}})()`, context);
    assert.equal(permission.opacity, 1);
  };

  layout(460, false);
  assert.equal(permission.output, secondary, 'primary fullscreen routes the new request to secondary');
  game.fullScreen = false;
  layout(650, true);
  assert.equal(permission.output, secondary, 'Details retains the already visible monitor');
  permission.minimized = true;
  permission.opacity = 0;
  layout(460, false);
  assert.equal(permission.output, primary, 'a later request uses the configured primary');
  assert.deepEqual({ ...permission.frameGeometry }, { x: 3320, y: 620, width: 520, height: 460 });
});

test('only a warm opening starts immediately and probes at frame cadence', () => {
  const { placementQML } = require('../dist/test/prompt-placement.cjs');
  const qml = (warm, retain) => placementQML(
    42, 7, {x: 0, y: 0, width: 745, height: 686}, 'DP-1', true, warm, retain,
  );
  const opening = qml(true, false);
  const interval = Number(opening.match(/Timer \{ interval:(\d+); triggeredOnStart:true/)[1]);
  const ticks = Number(opening.match(/\+\+s\.ticks>(\d+)/)[1]);
  assert(interval > 0 && interval <= 17);
  assert(ticks * interval >= 1000, 'retain the slow-configure budget');
  for (const other of [qml(false, false), qml(true, true)]) {
    assert.match(other, /Timer \{ interval:50; repeat:true/);
    assert.doesNotMatch(other, /triggeredOnStart:true/);
  }
});

test('a newly opened KDE popup waits invisibly for its measured height', () => {
  const { placementQML } = require('../dist/test/prompt-placement.cjs');
  const area = { x: 0, y: 30, width: 1920, height: 1050 };
  const output = { name: 'DP-1' };
  const qml = placementQML(42, 7, { x: 0, y: 0, width: 745, height: 686 }, output.name, true, true, false);
  const body = qml.slice(qml.indexOf('  function tick() {') + '  function tick() {'.length, qml.lastIndexOf('\n  }'));
  let frame = { x: 1175, y: 490, width: 745, height: 590 };
  let requested;
  let stopped = false;
  const permission = {
    pid: 42, caption: promptTitle(7), internalId: 'warm', output, opacity: 0, minimized: true,
    get frameGeometry() { return frame; },
    set frameGeometry(size) {
      assert.equal(this.minimized, false, 'configure must be requested after the invisible restore');
      requested = size;
      frame = { ...frame, x: size.x, y: size.y };
    },
  };
  const workspace = {
    screens: [output], stackingOrder: [permission], clientArea: () => area,
    set activeWindow(_value) { assert.fail('opening must not activate the prompt'); },
  };
  const context = vm.createContext({
    workspace, KWin: { PlacementArea: 0 }, console: { log() {} },
    clock: { stop: () => { stopped = true; } },
    state: { ticks: 0, nativeID: null, applied: 0, waited: 0, confirmed: 0, output: null },
  });
  const tick = () => vm.runInContext(`(function(){${body}})()`, context);
  for (let i = 0; i < 12; i++) {
    tick();
    assert.equal(permission.opacity, 0, 'the old compact frame must stay hidden');
  }
  assert.equal(requested.height, 686);
  frame = { ...requested };
  tick();
  assert.equal(permission.opacity, 0, 'confirm the frame before its first visible tick');
  tick();
  assert.equal(permission.opacity, 1);
  assert.equal(frame.y + frame.height, 1080);
  assert.equal(frame.height, 686);
  assert(stopped);
});

test('warm KDE resize fits both frames before Wayland commits the new size', () => {
  const { placementQML } = require('../dist/test/prompt-placement.cjs');
  const area = { x: 0, y: 24, width: 1280, height: 976 };
  const output = { name: 'DP-1' };
  // KWin can apply position immediately and deliver the size asynchronously.
  for (const [from, to, late] of [[637, 590, false], [590, 637, false], [590, 637, true]]) {
    const qml = placementQML(42, 7, { x: 0, y: 0, width: 745, height: to }, 'DP-1', true, true);
    const body = qml.slice(qml.indexOf('  function tick() {') + '  function tick() {'.length, qml.lastIndexOf('\n  }'));
    let frame = { x: 535, y: 1000 - from, width: 745, height: from };
    let pending;
    let stopped = false;
    const w = {
      pid: 42, caption: promptTitle(7), internalId: 'warm', output, opacity: 0, minimized: true,
      get frameGeometry() { return frame; },
      set frameGeometry(request) {
        pending = request;
        frame = { ...frame, x: request.x, y: request.y };
      },
    };
    const workspace = {
      screens: [output], stackingOrder: [w], clientArea: () => area,
      set activeWindow(_value) { assert.fail('resize must not activate the prompt'); },
    };
    const tick = () => vm.runInContext(`(function(){${body}})()`, context);
    const context = vm.createContext({
      state: { ticks: 0, nativeID: null, applied: 0, output: null },
      workspace, KWin: { PlacementArea: 0 }, console: { log() {} },
      clock: { stop() { stopped = true; } },
    });
    tick();
    assert.equal(pending.height, to);
    assert(frame.y + frame.height <= 1000, 'old frame fits the new origin');
    tick();
    assert.equal(w.opacity, 0, 'a warm hidden prompt waits for the size');
    if (late) {
      for (let i = 0; i < 6; i++) tick();
      assert.equal(w.opacity, 1, 'the existing frame can be revealed with clearance for a late grow');
    }
    frame.height = pending.height;
    assert(frame.y + frame.height <= 1000, 'the new size fits before final anchoring');
    for (let i = 0; i < 3 && !stopped; i++) tick();
    assert.equal(frame.y + frame.height, 1000);
    assert.equal(w.opacity, 1);
    assert.equal(w.minimized, false);
    assert(stopped);
  }
});

test('a late fullscreen transition reroutes only a live bound prompt, including a covered secondary', () => {
  const { promptVisibilityQML } = require('../dist/test/prompt-placement.cjs');
  const qml = promptVisibilityQML(42, 7, 'private-guard');
  const route = qml.slice(qml.indexOf('  function route(review)'), qml.indexOf('  title: "FlowGate review"'));
  const primary = { name: 'DP-1', geometry: { x: 0, y: 0, width: 1440, height: 900 } };
  const secondary = { name: 'DP-2', geometry: { x: 1440, y: 0, width: 1024, height: 700 } };
  const prompt = {
    pid: 42, caption: promptTitle(7), internalId: 'native', output: primary,
    frameGeometry: { x: 940, y: 450, width: 500, height: 450 },
  };
  const game = { pid: 23, output: primary, fullScreen: false };
  const workspace = {
    screens: [primary, secondary], stackingOrder: [prompt, game], currentDesktop: 1,
    clientArea: (_kind, output) => output.geometry,
    sendClientToScreen(w, output) { assert.equal(w, prompt); w.output = output; },
    set activeWindow(_w) { assert.fail('Automatic routing must preserve typing focus'); },
  };
  const notice = { visible: false, width: 286 };
  const ctx = vm.createContext({ workspace, notice, target: prompt, nativeID: 'native', live: true, KWin: { PlacementArea: 0 } });
  vm.runInContext(route, ctx);
  ctx.route(false);
  assert.equal(prompt.output, primary);
  game.fullScreen = true;
  ctx.route(false);
  assert.equal(prompt.output, secondary);
  assert.deepEqual({ ...prompt.frameGeometry }, { x: 1964, y: 250, width: 500, height: 450 });
  game.fullScreen = false;
  ctx.route(false);
  assert.equal(prompt.output, secondary, 'Do not jump back when the game leaves fullscreen');
  game.fullScreen = true;
  game.output = secondary;
  ctx.live = false;
  ctx.route(false);
  assert.equal(prompt.output, secondary);
  ctx.live = true;
  prompt.internalId = 'replacement';
  ctx.route(false);
  assert.equal(prompt.output, secondary, 'A replacement with the same caption is not the bound window');
  prompt.internalId = 'native';
  ctx.route(false);
  assert.equal(prompt.output, primary, 'A covered secondary is not sticky');
  assert.equal(notice.visible, false);
  assert.equal(game.frameGeometry, undefined);
});

test('the fullscreen review control requires real occlusion, rechecks identity and only activates on demand', () => {
  const { promptVisibilityQML } = require('../dist/test/prompt-placement.cjs');
  const qml = promptVisibilityQML(42, 7, 'guard');
  const route = qml.slice(qml.indexOf('  function route(review)'), qml.indexOf('  title: "FlowGate review"'));
  const output = { name: 'primary', geometry: { x: 10, y: 0, width: 1280, height: 720 } };
  const prompt = { pid: 42, caption: promptTitle(7), internalId: 'bound', output };
  const game = { pid: 55, fullScreen: true, output, desktops: [1] };
  const workspace = {
    screens: [output], stackingOrder: [game, prompt], currentDesktopForScreen: () => 1,
    clientArea: () => output.geometry, activeWindow: game,
  };
  const notice = { visible: false, width: 286 };
  const ctx = vm.createContext({ workspace, notice, target: prompt, nativeID: 'bound', live: true, KWin: { PlacementArea: 0 } });
  vm.runInContext(route, ctx);
  ctx.route(false);
  assert.equal(notice.visible, false, 'A fullscreen application beneath the prompt needs no banner');
  workspace.stackingOrder = [prompt, game];
  game.desktops = [2];
  ctx.route(false);
  assert.equal(notice.visible, false, 'Other desktops do not count');
  game.desktops = [1];
  ctx.route(false);
  assert.equal(notice.visible, true);
  assert.equal(workspace.activeWindow, game);
  prompt.caption = 'FlowGate';
  ctx.route(true);
  assert.equal(workspace.activeWindow, game);
  assert.equal(notice.visible, false);
  prompt.caption = promptTitle(7);
  ctx.route(false);
  ctx.route(true);
  assert.equal(workspace.activeWindow, prompt);
  assert.equal(notice.visible, false);
  assert.equal(game.fullScreen, true, 'Keep the application in fullscreen');
  assert.throws(() => promptVisibilityQML(-1, 7, 'invalid'));
});

test('KWin acknowledges only after the actual reveal even when fullscreen starts during configure', () => {
  const { placementQML } = require('../dist/test/prompt-placement.cjs');
  const qml = placementQML(42, 7, { x: 0, y: 0, width: 520, height: 460 }, 'first', true, true, false, 'opening');
  const body = qml.slice(qml.indexOf('  function tick() {') + '  function tick() {'.length, qml.lastIndexOf('\n  }'));
  const first = { name: 'first', geometry: { x: 0, y: 0, width: 1440, height: 900 } };
  const second = { name: 'second', geometry: { x: 1440, y: 0, width: 1024, height: 768 } };
  const prompt = {
    pid: 42, caption: promptTitle(7), internalId: 'native', output: first, opacity: 0, minimized: true,
    frameGeometry: { x: 840, y: 400, width: 600, height: 500 },
  };
  const game = { pid: 17, fullScreen: false, output: first };
  const workspace = {
    screens: [first, second], stackingOrder: [prompt, game], currentDesktop: 1,
    sendClientToScreen: (w, screen) => { w.output = screen; }, clientArea: (_kind, screen) => screen.geometry,
  };
  let acknowledged = 0;
  const ctx = vm.createContext({
    workspace, KWin: { PlacementArea: 0 }, console: { log() {} },
    state: { ticks: 0, nativeID: null, applied: 0, output: null }, clock: { stop() {} },
    unload: { call() {
      assert.equal(prompt.output, second);
      assert.equal(prompt.opacity, 1);
      assert.equal(prompt.minimized, false);
      assert.equal(prompt.keepAbove, true);
      acknowledged++;
    } },
  });
  const tick = () => vm.runInContext(`(function(){${body}})()`, ctx);
  tick(); tick();
  assert.equal(acknowledged, 0);
  assert.equal(prompt.opacity, 0);
  game.fullScreen = true;
  for (let i = 0; i < 10 && !acknowledged; i++) tick();
  assert.equal(acknowledged, 1);
  assert.deepEqual({ ...prompt.frameGeometry }, { x: 1944, y: 308, width: 520, height: 460 });
});

test('hide acknowledgement requires one exact permission window and confirmed compositor state', () => {
  const { hidePromptQML } = require('../dist/test/prompt-placement.cjs');
  const qml = hidePromptQML(42, 7, 'one-hide');
  const body = qml.split('Component.onCompleted: {')[1].split('\n  }')[0];
  const hide = vm.runInNewContext('(function (Workspace, unload) {' + body + '})');
  const own = () => ({pid: 42, caption: promptTitle(7), opacity: 1, minimized: false});
  const other = { ...own(), pid: 43 };
  const main = { ...own(), caption: 'FlowGate' };
  const run = (...windows) => {
    let count = 0;
    hide({ stackingOrder: [main, other, ...windows] }, { call: () => count++ });
    assert.equal(main.opacity, 1);
    assert.equal(other.opacity, 1);
    return count;
  };
  const target = own();
  assert.equal(run(target), 1);
  assert.deepEqual(target, { ...own(), opacity: 0, minimized: true, skipTaskbar: true, skipSwitcher: true });
  assert.equal(run(), 0);
  const a = own(), b = own();
  assert.equal(run(a, b), 0);
  assert.equal(a.opacity, 1);
  assert.equal(b.opacity, 1);
  assert.equal(run(Object.defineProperty(own(), 'minimized', {get: () => false, set() {}})), 0);
  assert.equal(run(Object.defineProperty(own(), 'opacity', {get: () => 1, set() {}})), 0);
  assert.throws(() => hidePromptQML(-1, 7, 'a'));
  assert.throws(() => hidePromptQML(42, 0, 'a'));
});

test('reopening at the same scale keeps a manually positioned and resized KWin frame', () => {
  const { placementQML } = require('../dist/test/prompt-placement.cjs');
  const output = { name: 'primary' };
  const qml = placementQML(42, 7, {x: 0, y: 0, width: 560, height: 340}, output.name, true, true, false, undefined, true);
  const tick = qml.slice(qml.indexOf('  function tick() {') + '  function tick() {'.length, qml.lastIndexOf('\n  }'));
  const w = {
    pid: 42, caption: promptTitle(7), internalId: 'native', output, minimized: true, opacity: 0,
    get frameGeometry() { return {x: 88, y: 120, width: 620, height: 430}; },
    set frameGeometry(_) { assert.fail('manual bounds overwritten'); },
  };
  const context = vm.createContext({
    workspace: { screens: [output], stackingOrder: [w], clientArea: () => ({x: 0,y: 0,width: 1024,height: 768}) },
    KWin: {PlacementArea: 0}, clock: {stop() {}},
    state: {ticks: 0, nativeID: null, applied: 0, confirmed: 0, output: null},
  });
  for (let i=0; i<3; i++) vm.runInContext(`(function(){${tick}})()`, context);
  assert.equal(w.opacity, 1);
  assert.equal(w.minimized, false);
});
