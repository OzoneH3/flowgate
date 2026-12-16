#!/usr/bin/env node
import { execFileSync, spawn } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, readdir, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { backgroundReady, bindDesktopAccount, captureOutput, renderer, until, verifyRequestClock, verifyRequestClockAnchor, watchPermissionResult } from './browser.mjs';
import { recipeNames, startSeed, verifyDecisionSubmission } from './seeds.mjs';

const here = import.meta.dirname;
const plan = JSON.parse(await readFile(path.join(here, 'expected.json'), 'utf8'));
const slug = /^[a-z][a-z0-9-]*$/;
const flat = plan.journeys.flatMap(journey => journey.states);
const fileName = ({ window, id }) => window + '--' + id + '.json';
const expected = new Set(flat.map(fileName));
if (expected.size !== flat.length) throw Error('Duplicate expected window/state');
for (const { seed, states } of plan.journeys) {
  if (!recipeNames.includes(seed)) throw Error('Unknown seed recipe ' + seed);
  for (const state of states)
    if (!slug.test(state.window) || !slug.test(state.id) || !plan.windows[state.window])
      throw Error('Invalid expected window/state ' + fileName(state));
}
const argv = process.argv.slice(2);
if (argv.length === 1 && argv[0] === '--list') {
  for (const state of flat) console.log(fileName(state));
  process.exit(0);
}
const opts = {};
for (let i = 0; i < argv.length; i += 2) {
  if (!['--package', '--out', '--work', '--only'].includes(argv[i]) || !argv[i + 1] || opts[argv[i]])
    throw Error('Usage: node capture.mjs --package /path/to/extracted/gui --out /path/to/captures --work /short/private/path [--only journey-id]');
  opts[argv[i]] = argv[i + 1];
}
if (!opts['--package'] || !opts['--out'] || !opts['--work'])
  throw Error('Specify --package, --out and --work. Use --list to display expected files.');
const pkg = path.resolve(opts['--package']);
const out = path.resolve(opts['--out']);
const work = path.resolve(opts['--work']);
const journeys = opts['--only'] ? plan.journeys.filter(j => j.id === opts['--only']) : plan.journeys;
if (!journeys.length) throw Error('Unknown journey ' + opts['--only']);
const packageBuild = JSON.parse(await readFile(path.join(pkg, 'matched-manifest.json'), 'utf8'));
if (!/^[a-f0-9]{40}$/.test(packageBuild.source) || !packageBuild.version)
  throw Error('Packaged GUI build identity missing');
const executable = path.join(pkg, 'runtime', 'electron');
const client = path.join(pkg, 'electron');
await access(executable, constants.X_OK);
await access(path.join(client, 'dist', 'main.cjs'));
await mkdir(out, { recursive: true });
if ((await readdir(out)).length) throw Error('Use an empty output directory');
await mkdir(work, { recursive: true, mode: 0o700 });
const runtime = process.env.XDG_RUNTIME_DIR;
const wayland = process.env.WAYLAND_DISPLAY;
const actualWayland = wayland && (path.isAbsolute(wayland) ? wayland : runtime && path.join(runtime, wayland));
if (!actualWayland && !process.env.DISPLAY) throw Error('Run in a logged-in Linux desktop session');

const measure = (command, args) => execFileSync(command, args, { encoding: 'utf8', timeout: 3000 }).trim();
const desktopAccount = { user: measure('id', ['-un']), uid: Number(measure('id', ['-u'])),
  host: measure('uname', ['-n']), session: process.env.XDG_SESSION_ID ?? null };
if (desktopAccount.session) {
  const sessionUser = measure('loginctl', ['show-session', desktopAccount.session, '-p', 'User', '--value']);
  if (sessionUser !== String(desktopAccount.uid)) throw Error('Capture user does not own the desktop session');
}
const accountLabel = desktopAccount.user + '@' + desktopAccount.host;

let failures = 0;
let verification = [];
const expectedText = {
  guiRevision: 'GUI revision: ' + packageBuild.source,
  guiVersion: 'Version: ' + packageBuild.version,
  daemonRevision: 'Daemon build: ' + packageBuild.source,
  daemonVersion: 'Daemon version: ' + packageBuild.version,
};
const assertionFor = ({ includesBuild, ...assertion }) =>
  includesBuild ? { ...assertion, contains: expectedText[includesBuild] } : assertion;
async function publish(state, surface, status, controls, issues) {
  if (status !== 'captured') failures++;
  const record = { schemaVersion: 1, windowId: state.window, stateId: state.id, surface,
    status, controls, issues };
  await writeFile(path.join(out, fileName(state)), JSON.stringify(record, null, 2) + '\n', { flag: 'wx' });
  console.log(status + ' ' + fileName(state));
}

// Keep stdin transport separate from process arguments so the same AT-SPI
// executable can be used on any desktop session and does not need shell quoting.
async function desktop(operation) {
  return new Promise((resolve, reject) => {
    const child = spawn('/usr/bin/python3', [path.join(here, 'native.py')], { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), 12000);
    child.stdout.setEncoding('utf8').on('data', x => { stdout += x; });
    child.stderr.setEncoding('utf8').on('data', x => { stderr += x; });
    child.stdin.on('error', () => {});
    child.on('error', error => { clearTimeout(timer); reject(error); });
    child.on('close', code => {
      clearTimeout(timer);
      try {
        const json = JSON.parse(stdout);
        if (code !== 0) throw Error(json.error);
        resolve(json);
      } catch (error) { reject(Error(stdout ? error.message : stderr.trim() || 'Desktop accessibility yielded no response')); }
    });
    child.stdin.end(JSON.stringify(operation));
  });
}

function startApplication(directory, control, observer) {
  const env = { ...process.env, FLOWGATE_INSTALLED: '1',
    // Observe this Electron process even when the desktop-wide AT-SPI flag is off.
    ACCESSIBILITY_ENABLED: '1',
    XDG_RUNTIME_DIR: path.join(directory, 'run'), XDG_CONFIG_HOME: path.join(directory, 'config'),
    XDG_CACHE_HOME: path.join(directory, 'cache'), XDG_DATA_HOME: path.join(directory, 'data'),
    XDG_STATE_HOME: path.join(directory, 'state'), TMPDIR: path.join(directory, 'tmp'),
    TZ: 'UTC', LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8',
  };
  delete env.ELECTRON_RUN_AS_NODE;
  if (actualWayland) env.WAYLAND_DISPLAY = actualWayland;
  if (!env.DBUS_SESSION_BUS_ADDRESS && runtime) env.DBUS_SESSION_BUS_ADDRESS = 'unix:path=' + path.join(runtime, 'bus');
  const child = spawn(executable, ['--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
    '--force-renderer-accessibility', '--lang=en-US', ...(actualWayland ? ['--ozone-platform=wayland'] : ['--ozone-platform=x11']),
    client, '--show', '--control', control, '--observer', observer],
  { cwd: directory, env, stdio: ['ignore', 'pipe', 'pipe'] });
  const output = captureOutput(child);
  let launchError;
  child.once('error', error => { launchError = error; });
  const done = new Promise(resolve => child.once('close', resolve));
  return { child, log: output.log,
    endpoint: () => until(() => {
      if (launchError) throw launchError;
      if (child.exitCode !== null || child.signalCode) throw Error('Packaged Electron exited during launch');
      const address = output.address();
      return address && 'http://' + address;
    }, 'Packaged Electron did not publish a loopback DevTools endpoint', 12000),
    close: async () => {
      child.kill('SIGTERM');
      const timer = setTimeout(() => child.kill('SIGKILL'), 3000);
      try { await done; } finally { clearTimeout(timer); }
    },
  };
}

function locate(step) {
  return typeof step === 'string' ? { selector: step } : step;
}
async function waitForChart(page) {
  await until(() => page.run(() => {
    const chart = document.querySelector('#trafficGraph');
    if (!chart?.checkVisibility({ checkVisibilityCSS: true })) return false;
    return ['download', 'upload'].every(series =>
      chart.querySelector('#graphValues button[data-series="' + series + '"]')
        ?.checkVisibility({ checkVisibilityCSS: true })) &&
      Boolean(chart.querySelector('.graph-selection')?.textContent.trim());
  }), 'Activity chart has not painted its series and selection label', 8500);
}

function udpBadge(status) {
  const label = status.state === 'disabled' && !status.available ? 'unsupported' : status.state;
  const short = { disabled: 'Off', active: 'On', partial: 'On', unknown: 'Offline',
    unsupported: 'Unavailable' }[label] ?? (label.charAt(0).toUpperCase() + label.slice(1));
  const partial = status.partial || label === 'partial';
  return { text: 'UDP measurement: ' + short + (partial ? ' (partial)' : ''),
    accessibleName: 'UDP measurement: ' + short + (partial ? ' (partial)' : '') };
}

async function waitForUdpBadge(page, calls, originalReady) {
  return until(async () => {
    const updates = await page.run(() => window.inventoryUdpBadgeUpdates || []);
    const rendered = updates.at(-1);
    const primary = calls.filter(call => call.trafficMonitor && !call.error).at(-1);
    if (!rendered || !primary || (originalReady && !await page.verify(originalReady))) return false;
    const publication = calls.findLast(call =>
      call.trafficMonitor && !call.error && call.receivedAtMs <= rendered.atMs);
    if (!publication) return false;
    const expected = udpBadge(primary.trafficMonitor), prior = udpBadge(publication.trafficMonitor);
    if (expected.text !== prior.text || expected.accessibleName !== prior.accessibleName ||
        expected.text !== rendered.text || expected.accessibleName !== rendered.accessibleName) return false;
    return { kind: 'udp-badge-ready', primary, publication, renderer: rendered, updates };
  }, 'UDP badge has not reflected the primary fixture status while the requested state is ready');
}

async function perform(page, steps = []) {
  for (const step of steps) {
    if (step.chartReady) await waitForChart(page);
    if (step.wait) {
      await until(() => page.verify(step.wait), 'State not reached ' + JSON.stringify(step.wait), step.timeout);
      continue;
    }
    if (step.tabTo) {
      const target = locate(step.tabTo);
      const route = await page.tabTo(target);
      verification.push({ kind: 'tab-focus', target, route });
    }
    if (step.focus) await page.focus(locate(step.focus));
    if (step.type !== undefined) {
      await page.key('a', 2);
      for (const character of step.type) await page.key(character);
    }
    for (const key of step.keys ?? []) await page.key(key);
    if (step.press) {
      await page.focus(locate(step.press));
      await page.key(step.key ?? 'Enter', 0, step.closesWindow === true);
    }
  }
}
async function performDesktop(steps = [], pid) {
  for (const step of steps) {
    const target = step.focus && { ...step.focus, ...(step.focus.ownProcess ? { pid } : {}) };
    if (target) {
      let lastError;
      await until(async () => {
        try { return await desktop({ op: 'focus', locator: target }); }
        catch (error) { lastError = error; return null; }
      }, 'Desktop keyboard focus missing ' + JSON.stringify(target), 3000)
        .catch(error => { throw lastError ?? error; });
    }
    if (step.keys) await desktop({ op: 'key', keys: step.keys });
  }
}
const windowOf = (entry, state) => ({ ...entry, query: state.query ?? entry.query });

async function nativeShowing(page, window, pid) {
  const locator = { roles: ['frame', 'window'], pid, names: ['FlowGate'] };
  if (window.document === 'prompt.html') locator.names = ['FlowGate — connection permission · [0-9]+'];
  if (window.document === 'pane.html') {
    locator.heading = window.query.pane === 'info' ? 'Info View' : 'Traffic chart';
    locator.names = ['FlowGate pane', 'FlowGate — ' + locator.heading];
  }
  let lastError;
  const shown = await until(async () => {
    if (!await page.run(() => document.visibilityState === 'visible')) return null;
    try { return await desktop({ op: 'showing', locator }); }
    catch (error) { lastError = error; return null; }
  }, 'Renderer document is not visible', 3800).catch(error => {
    throw Error('Native showing check failed: ' + (lastError ?? error).message);
  });
  await page.assertIdentity();
  verification.push({ kind: 'native-showing', ...shown });
}

// An automatic card's tooltip depends on seat focus as well as the renderer's
// active element. Record both before sampling it on a stock X11 desktop.
async function verifyX11Tooltip(page, pid, fixtureCalls, request) {
  function properties(id) {
    const data = measure('xprop', ['-id', id, '_NET_WM_PID', '_NET_WM_NAME']);
    return { id, pid: Number(data.match(/_NET_WM_PID[^=]*= (\d+)/)?.[1]),
      title: data.match(/_NET_WM_NAME[^=]*= "(.*)"/)?.[1] };
  }
  const {permission, otherWindow} = await until(() => {
    const ids = measure('xprop', ['-root', '_NET_CLIENT_LIST']).match(/0x[0-9a-f]+/ig) ?? [];
    const clients = ids.map(properties);
    const windows = clients.filter(w => w.pid === pid);
    const target = windows.filter(w => /^FlowGate — connection permission · \d+$/.test(w.title));
    if (target.length !== 1) return null;
    const active = measure('xprop', ['-root', '_NET_ACTIVE_WINDOW']).match(/0x[0-9a-f]+/i)?.[0];
    const otherWindow = windows.find(w => w.title === 'FlowGate') ??
      clients.find(w => w.id === active && w.pid !== pid && w.title && w.title !== 'Desktop' && w.pid) ??
      clients.find(w => w.pid !== pid && w.title && w.title !== 'Desktop' && w.pid);
    return otherWindow && {permission:target[0], otherWindow};
  }, 'Could not identify mapped native permission and focus-loss windows', 8000);
  const activate = async target => {
    measure('/usr/bin/python3', ['-B', '-c', [
      'import gi, sys',
      'gi.require_version("Gdk", "3.0")',
      'from gi.repository import Gdk, GdkX11',
      'display = Gdk.Display.get_default()',
      'window = GdkX11.X11Window.foreign_new_for_display(display, int(sys.argv[1], 16))',
      'window.show()',
      'window.focus(Gdk.CURRENT_TIME)',
      'display.sync()',
    ].join('\n'), target.id]);
    return until(() => {
      const current = measure('xprop', ['-root', '_NET_ACTIVE_WINDOW']).match(/0x[0-9a-f]+/i)?.[0];
      return current === target.id && properties(current);
    }, 'Expected active native window ' + target.title);
  };
  const observe = () => page.run(() => {
    const tip = document.querySelector('#flowgateTooltip');
    return { focused: document.hasFocus(), active: document.activeElement?.id,
      visible: Boolean(tip?.matches(':popover-open') && tip.checkVisibility()),
      text: tip?.textContent?.trim(), request: new URL(location.href).searchParams.get('request') };
  });
  const button = {selector:'#allowForAWhile'};
  const visible = async () => {
    const state = await observe();
    return state.focused && state.active === 'allowForAWhile' && state.visible &&
      state.text === 'Allow this connection only.' && state;
  };
  const states = [];
  const initial = await activate(permission);
  await page.tabTo(button);
  states.push({phase:'focused', native:initial, renderer:await until(visible, 'Missing Allow once tooltip')});
  const other = await activate(otherWindow);
  const blurred = await until(async () => {
    const state = await observe();
    return !state.focused && !state.visible && state;
  }, 'Tooltip stayed visible on focus loss');
  states.push({phase:'blurred', native:other, renderer:blurred});
  const restored = await activate(permission);
  await until(() => page.run(() => document.hasFocus()), 'Permission renderer did not regain seat focus');
  // Give the control a new keyboard focus transition even if X11 restored its old activeElement.
  await page.key('Tab');
  const route = await page.tabTo(button);
  states.push({phase:'keyboard-refocused', native:restored, route,
    renderer:await until(visible, 'Tooltip did not return on keyboard refocus')});
  if (!request || states.some(s => s.renderer.request !== request) ||
      fixtureCalls.some(call => call.operation === 'decide')) throw Error('Selected request changed or a decision was submitted');
  verification.push({kind:'native-tooltip-focus-cycle', states, decisionSubmissions:0});
}

async function captureState(endpoint, pid, state, fixtureCalls) {
  const window = plan.windows[state.window];
  const verifyStart = verification.length;
  const surface = window.document ? 'electron' : 'desktop-accessibility';
  if (state.reason) {
    await publish(state, surface, 'blocked', [], [{ kind: 'blocked', id: state.window, message: state.reason }]);
    return;
  }
  if (window.document) {
    let page;
    try {
      await performDesktop(state.desktopSteps, pid);
      if (state.setup) {
        const setup = await renderer(endpoint, windowOf(plan.windows[state.setup.window], state.setup));
        try { await perform(setup, state.setup.steps); } finally { setup.close(); }
      }
      try {
        page = await renderer(endpoint, windowOf(window, state));
      } catch (error) {
        await publish(state, 'electron', 'missing', [], [{ kind: 'missing', id: state.window, message: error.message }]);
        return;
      }
      if (state.tooltipAnchor) await page.watchTooltip(state.tooltipAnchor);
      if (state.resultClock) await page.run(watchPermissionResult);
      if (process.env.FLOWGATE_INVENTORY_X11_TOOLTIP === '1' &&
          window.document === 'prompt.html' && !state.setup && state.tooltipAnchor === 'allowForAWhile') {
        await until(() => page.verify({selector:'#allowForAWhile', enabled:true}), 'Allow once not ready');
        await verifyX11Tooltip(page, pid, fixtureCalls, windowOf(window, state).query?.request);
      }
      await perform(page, state.steps);
      if (state.ready) await until(() => page.verify(state.ready), 'Expected surface not displayed ' + JSON.stringify(state.ready), state.timeout);
      if (state.id === 'settings-menu')
        await until(() => page.run(backgroundReady), 'Desktop prompt and tray discovery did not finish', 8000);
      try {
        await nativeShowing(page, window, pid);
      } finally {
        if (state.id === 'activity-empty' || window.document === 'pane.html') {
          try {
            verification.push({ kind: 'native-diagnostic',
              ...await desktop({ op: 'diagnose', pid, scratch: work }) });
          } catch (error) {
            verification.push({ kind: 'native-diagnostic', error: error.message });
          }
        }
      }
      if (state.chartReady) await waitForChart(page);
      const root = state.root ?? window.root;
      if (window.document === 'index.html' && root === 'body' &&
          await page.verify({ selector: '#rows tr[data-id="overview"]' })) {
        await until(() => page.verify({ selector: '#rows tr[data-id="overview"]', contains: accountLabel }),
          'Waiting for the independently measured desktop account in Activity');
      }
      const udp = state.udpBadgeReady ? await waitForUdpBadge(page, fixtureCalls, state.ready) : null;
      const controls = await page.capture(root, observation => {
        verification.push({ kind: 'renderer-capture', ...observation });
        if (state.requestClock) verifyRequestClock(observation, state.requestClockBoundary);
        if (state.requestClockAnchor) verifyRequestClockAnchor(observation.requestClock, fixtureCalls);
      }, state.requestClockBoundary);
      if (udp) {
        const badge = controls.find(control => control.id === 'extendedBadge');
        if (badge?.text !== udp.renderer.text || badge.accessibleName !== udp.renderer.accessibleName)
          throw Error('Captured UDP badge changed after the renderer update');
        verification.push(udp);
      }
      if (window.document === 'index.html' && root === 'body') {
        const fields = bindDesktopAccount(controls, accountLabel, state.id === 'activity-empty');
        if (fields.length) verification.push({ kind: 'desktop-account', identity: desktopAccount, fields });
      }
      const issues = [];
      for (const assertion of (state.expect ?? []).map(assertionFor)) {
        if (!await page.verify(assertion)) issues.push({
          kind: 'missing', id: assertion.selector, message: 'Expected rendered control/state: ' + JSON.stringify(assertion),
        });
      }
      if (state.decisionSubmission) {
        const { result, ...expected } = state.decisionSubmission;
        const submission = verifyDecisionSubmission(fixtureCalls, expected);
        const shown = await page.run((id) => {
          const rows = [...document.querySelectorAll('#permissionResultRows li[data-event]')]
            .filter(row => row.dataset.event === id && row.checkVisibility());
          if (rows.length !== 1 || !rows[0].classList.contains('result-ok')) return null;
          return rows[0].querySelector('.result-text')?.innerText;
        }, [expected.id]);
        if (shown !== result) throw Error('Visible decision result does not match the submitted request');
        verification.push({ kind: 'decision-submission', submission, displayedResult: shown,
          evidence: 'GUI request and fixture acknowledgement' });
      }
      await publish(state, 'electron', controls.length ? (issues.length ? 'partial' : 'captured') : 'unreadable',
        controls, controls.length ? issues : [{ kind: 'unreadable', id: state.window, message: 'No readable rendered controls' }]);
    } catch (error) {
      if (page && window.document === 'pane.html' &&
          !verification.slice(verifyStart).some(ev => ev.kind === 'native-diagnostic')) {
        try {
          verification.push({ kind: 'native-diagnostic', ...await desktop({ op: 'diagnose', pid, scratch: work }) });
        } catch (diagnosticError) {
          verification.push({ kind: 'native-diagnostic', error: diagnosticError.message });
        }
      }
      const controls = error.code === 'UNSTABLE_RULE_EDITOR' ? []
        : await page?.capture(state.root ?? window.root).catch(() => []) ?? [];
      await publish(state, 'electron', 'blocked', controls, [{ kind: 'blocked', id: state.window, message: error.message }]);
    } finally {
      for (const entry of verification.slice(verifyStart)) entry.state = state.id;
      if (state.resultClock) await page?.run(() => window.finishInventoryResult?.()).catch(() => {});
      page?.close();
    }
    return;
  }
  let lastError;
  try {
    if (state.setup) {
      const page = await renderer(endpoint, windowOf(plan.windows[state.setup.window], state.setup));
      try { await perform(page, state.setup.steps); } finally { page.close(); }
    }
    await performDesktop(state.steps, pid);
    const locator = { ...window.locator, ...(window.locator.ownProcess ? { pid } : {}) };
    const native = await until(async () => {
      try { return await desktop({ op: 'capture', locator }); } catch (error) { lastError = error; return null; }
    }, 'Desktop-accessible window absent').catch(error => { throw lastError ?? error; });
    for (const text of state.expectText ?? [])
      if (!native.controls.some(c => c.text === text || c.accessibleName === text))
        native.issues.push({ kind: 'missing', id: text, message: 'Expected native control missing' });
    await publish(state, 'desktop-accessibility', native.controls.length ? (native.issues.length ? 'partial' : 'captured') : 'unreadable',
      native.controls, native.issues.length || native.controls.length ? native.issues : [
        { kind: 'unreadable', id: state.window, message: 'Desktop reported no readable controls' },
      ]);
  } catch (error) {
    await publish(state, 'desktop-accessibility', 'blocked', [], [{ kind: 'blocked', id: state.window, message: error.message }]);
  }
}
for (const journey of journeys) {
  const directory = await mkdtemp(path.join(work, 'i-'));
  const childPaths = ['run', 'config', 'cache', 'data', 'state', 'tmp'];
  for (const name of childPaths) await mkdir(path.join(directory, name), { mode: 0o700 });
  const control = path.join(directory, 'c'), observer = path.join(directory, 'o');
  let fixture, app, endpoint;
  verification = [];
  try {
    if (Buffer.byteLength(control) > 107) throw Error('--work must give the fixture a shorter Unix socket path');
    fixture = await startSeed(journey.seed, control, observer, packageBuild);
    app = startApplication(directory, control, observer);
    endpoint = await app.endpoint();
    const main = await renderer(endpoint, plan.windows.main);
    try {
      const [language, ...geometry] = await main.run(() => [navigator.language, screen.width, screen.height, devicePixelRatio]);
      if (language !== 'en-US') throw Error('Expected the renderer UI language to be en-US, got ' + language);
      if (geometry.toString() !== '1920,1080,1') throw Error('Set the desktop to 1920×1080 at 100% scaling before capture');
      await until(() => main.verify({ selector: '#activityTab' }), 'Main toolbar missing');
      if (journey.states.some(state => state.udpBadgeReady)) await main.watchUdpBadge();
    } finally { main.close(); }
  } catch (error) {
    for (const state of journey.states) await publish(state, plan.windows[state.window].document ? 'electron' : 'desktop-accessibility',
      'blocked', [], [{ kind: 'blocked', id: state.window, message: error.message }]);
    await app?.close();
    await fixture?.close();
    await writeFile(path.join(directory, 'electron.log'), app?.log() ?? '');
    continue;
  }
  try {
    for (const state of journey.states) {
      if (state.seedStage) fixture.setStage(state.seedStage);
      await captureState(endpoint, app.child.pid, state, fixture.calls);
    }
  } finally {
    await app.close();
    await fixture.close();
    await writeFile(path.join(directory, 'electron.log'), app.log());
    await writeFile(path.join(directory, 'fixture-operations.json'), JSON.stringify(fixture.calls, null, 2));
    await writeFile(path.join(directory, 'verification.json'), JSON.stringify({
      journey: journey.id, language: 'en-US', fixtureStartedAtMs: fixture.startedAtMs, states: verification,
    }, null, 2));
  }
}
const written = await readdir(out);
if (written.length !== journeys.flatMap(journey => journey.states).length) throw Error('Incomplete capture output');
process.exitCode = failures ? 1 : 0;
