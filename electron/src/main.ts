import { CONNECTION_ANALYSIS_CAPABILITY, parseConnectionAnalysis } from './connection-analysis';
import { accountName } from './account-lookup';
import { DEFAULT_SHAPING, validateShapingDefaults, type UploadView } from './upload-shaping';
import { UploadShapingClient } from "./upload-shaping-client";
import { ConnectionChecksClient } from './connection-checks';
import { decisionTimeout } from './decision-timeout';
import { UsageHistoryClient } from './usage-history-client';
import { SessionExit, kdeSessionEnding } from './session-exit';
import { EndpointRules } from './endpoint-rules';
import { ruleCoversRevision, runtimeWitness } from './protocol';
import { readGuiBuild } from './gui-build';
import { matchesApplicationZone } from './application-zones';
import { ruleStatus } from './rule-status';
import { Essential } from './essential';
import { Protection } from './protection';
import { firewallPresentation } from './protection-model';
import { placeKDEPrompt, resizeKDEPrompt, PROMPT_TITLE, promptTitle } from './prompt-placement';
import { activateKDEMain } from './kwin';
import { AutomaticPrompts, MIN_PROMPT_TIME_MS, DEFAULT_PROMPT_SCALE, isPromptScale, PROMPT_MIN_HEIGHT, PROMPT_SCALES, compactPromptBounds, boundDecision, groupOf, inputSettled, queuedRemember, type QueuedRememberSelection } from './automatic-prompts';
import {
  app,
  BrowserWindow,
  clipboard,
  ipcMain,
  protocol,
  powerMonitor,
  session,
  screen,
  type IpcMainInvokeEvent,
} from 'electron';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { desktopDisplay } from './desktop-display';
import os from 'node:os';
import {
  PaneModel,
  paneKind,
  ruleAction,
  visibleGeometry,
  type PaneKind,
  type Rect,
} from './pane-model';
import { isDisplayUnit } from './display-units';
import { bundledAsset, userStylesheet } from './assets';
import { ApplicationIcons } from './icons';
import { promptState, promptQueue, promptAccountVisible, promptMetadataKeys, promptDocumentMatches } from './prompt-state';
import type { ClientState } from './protocol';
import { ActivityFrames } from './publication';
import { Background } from './background';
import { TrafficHistory } from './history';
import type { RequestRef } from './notifications';
import fs from 'node:fs';
import { ExtendedMonitoring } from './extended';
import { Rules } from './rules';
import { ZoneMigration } from './zone-migration';
import { sameProcessTarget } from './process-rules';
import { DecisionLogClient } from './decision-log-client';
import { ObservedUsageClient } from './observed-usage-client';
import { Evaluation } from './evaluation';
import type { Preferences } from './protocol';
import { Backend, call } from './backend';
import { UDPDesk } from './udp-desk';
import { validateDecision } from './protocol';
import { validateBlockGroupChoice } from './block-group';
import { scopedTemporaryScope, validateScopedTemporaryChoice } from './scoped-temporary';
import { processSessionScope, validateProcessSessionChoice, validateProcessSessionRevocation } from './process-session';
import { retainedRuleAvailable, validateRequestRule } from './request-rule';
import { endedLeaseResult, requestLock, validateEndedLease } from './prompt-decision';
import { attemptResult, failureResult, pairSubmissionOutcome } from './permission-results';
import { validatePairChoice } from './local-pair';
import { validForAWhileSeconds } from './process-lease';
if (process.getuid?.() === 0) throw Error('FlowGate Electron must run unprivileged');
app.enableSandbox();
// This is a local-only client: assets use flowgate:// and daemon IPC uses Unix
// sockets. Chromium background services must not create Internet permission
// prompts (or require a firewall exception for the UI).
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-component-update');
app.commandLine.appendSwitch('disable-domain-reliability');
// Native Wayland uses the accelerated OpenGL/ANGLE path; Vulkan presentation
// is unsupported by Chromium's Wayland surface factory in this Electron release.
// WebGPU's Vulkan/GL interop otherwise initializes Vulkan independently of the
// compositor flag. Select its GLES adapter too; do not disable GPU acceleration.
const nativeWayland = app.commandLine.getSwitchValue('ozone-platform') === 'wayland';
const MAIN_TITLE = 'FlowGate';
if (nativeWayland) {
  const disabled = new Set(
    app.commandLine.getSwitchValue('disable-features').split(',').filter(Boolean),
  );
  disabled.add('Vulkan');
  app.commandLine.appendSwitch('disable-features', [...disabled].join(','));
  app.commandLine.appendSwitch('use-angle', 'gl');
  app.commandLine.appendSwitch('use-webgpu-adapter', 'opengles');
}
const installed = process.env.FLOWGATE_INSTALLED === '1';
function userDirectory(variable: string, fallback: string) {
  const value = process.env[variable];
  return value && path.isAbsolute(value) ? value : fallback;
}
const runtime = process.env.XDG_RUNTIME_DIR;
if (installed && (!runtime || !path.isAbsolute(runtime)))
  throw Error('FlowGate requires an absolute XDG_RUNTIME_DIR in the desktop session.');
const sessionDirectory = installed
  ? path.join(runtime!, 'flowgate')
  : path.resolve(__dirname, '../../build/desktop-session');
const userConfig = path.join(
  userDirectory('XDG_CONFIG_HOME', path.join(app.getPath('home'), '.config')),
  'flowgate',
);
const config = installed ? userConfig : sessionDirectory;
for (const dir of new Set([sessionDirectory, config]))
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
let launchRequested = process.argv.includes('--show');
if (installed) {
  // A desktop launch should reach the running UI in this user's graphical session.
  // Leave Chromium caches, cookies and crash files in a fresh per-process profile.
  const display = desktopDisplay(nativeWayland, runtime!, process.env);
  const sessionKey = createHash('sha256').update(display).digest('hex').slice(0, 20);
  const instanceDirectory = path.join(sessionDirectory, 'desktop-' + sessionKey);
  fs.mkdirSync(instanceDirectory, { mode: 0o700, recursive: true });
  app.setPath('userData', instanceDirectory);
  if (!app.requestSingleInstanceLock({ show: launchRequested })) process.exit(0);
  app.on('second-instance', (_event, _args, _cwd, data) => {
    if (!data || typeof data !== 'object' || !('show' in data) || data.show !== true) return;
    launchRequested = true;
    if (main && !main.isDestroyed()) openFromTray();
  });
}
const profile = fs.mkdtempSync(path.join(sessionDirectory, 'electron-profile-'));
app.setPath('userData', profile);
app.setPath('sessionData', profile);
app.setPath('crashDumps', path.join(profile, 'crashes'));
protocol.registerSchemesAsPrivileged([
  {
    scheme: 'flowgate',
    privileges: { standard: true, secure: true, supportFetchAPI: false, corsEnabled: false },
  },
]);
function option(name: string) {
  const index = process.argv.indexOf(name);
  return index < 0 ? undefined : process.argv[index + 1];
}
const observer = option('--observer');
const controller = option('--control');
for (const p of [observer, controller])
  if (p !== undefined && (!path.isAbsolute(p) || Buffer.byteLength(p) > 107))
    throw Error('Endpoints must be absolute Unix socket paths of at most 107 bytes');
if (!observer) throw Error('Use scripts/run-electron.sh, or provide --observer /absolute/socket');
function dimension(name: string, fallback: number, min: number, max: number) {
  const value = option(name);
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) throw Error('Invalid window dimension');
  return n;
}
let saved: {
  width?: number;
  height?: number;
  ui?: Preferences;
  panes?: Partial<Record<PaneKind, Rect>>;
  // Reviewed Essential interface exclusions; validated by Essential on load.
  essential?: { excluded_interfaces?: unknown };
} = {};
const prefsFile = path.join(config, 'electron-preferences.json');
try {
  saved = JSON.parse(fs.readFileSync(prefsFile, 'utf8'));
} catch {}
// New release bundles start without preferences: closing should keep requests
// monitored in the tray. Preserve an explicit user opt-out.
saved.ui = { keepInTray: true, ...saved.ui };
const configuredPromptScale = () =>
  isPromptScale(saved.ui?.promptScale) ? saved.ui.promptScale : DEFAULT_PROMPT_SCALE;
let activePromptScale = configuredPromptScale();
try { saved.ui.shapingDefaults = validateShapingDefaults(saved.ui.shapingDefaults); }
catch { saved.ui.shapingDefaults = {...DEFAULT_SHAPING}; }
const persist = () => fs.writeFileSync(prefsFile, JSON.stringify(saved), { mode: 0o600 });
const width = dimension(
    '--width',
    Math.max(800, Math.min(3840, Number(saved.width) || 1280)),
    800,
    3840,
  ),
  height = dimension(
    '--height',
    Math.max(550, Math.min(2160, Number(saved.height) || 820)),
    550,
    2160,
  );
// Application icon (shield with allowed and denied flow; source assets/flowgate.svg).
const APP_ICON = path.join(__dirname, 'flowgate.png');
let main: BrowserWindow;
let prompt: BrowserWindow | undefined;
let nextRemember: ReturnType<typeof queuedRemember>;
const automaticPrompts = new AutomaticPrompts();
// Keep the old native window until release: its input stream must not reach a new card.
const TRANSITION_MS = 650;
let transitionUntil = 0;
let transitionTimer: ReturnType<typeof setTimeout> | undefined;
const pressedPromptKeys = new Set<string>();
const rendererPromptKeys = new Set<string>();
let promptPointerDown = false;
let promptDismissed = false;
let promptAdvanceInPlace = false;
let promptIdle = false;
let promptKDEReady = false;
// A mapped xdg_toplevel can take keyboard focus even through Electron's
// showInactive(). Enable a shell notification once compositor preparation
// has confirmed that this window cannot be revealed passively.
let notifyForAutomaticPrompt: boolean | undefined = nativeWayland ? undefined : false;
function preparedPromptRoute(kwin: boolean) {
  promptKDEReady = kwin;
  notifyForAutomaticPrompt = nativeWayland && !kwin;
  console.info('FlowGate: automatic request route', kwin ? 'KWin' : nativeWayland ? 'Wayland fallback' : 'native window');
  if (background) {
    background.update(backend.view());
    if (!main.isDestroyed()) main.webContents.send('background:changed');
  }
}
const measuredPrompts = new WeakSet<RequestRef>();
const editingPrompts = new WeakSet<RequestRef>();
const promptOutputRefresh = new WeakSet<RequestRef>();
const revealedScale = new WeakMap<BrowserWindow, number>();
const promptPlacement = new Map<number, Promise<void>>();
const promptLayouts = new Map<number, Promise<void>>();
function pacePrompt() {
  // Next is in a separate column on every card. Still wait for the full
  // input release, but reserve the double-click guard for automatic changes.
  const delay = promptAdvanceInPlace ? 65 : TRANSITION_MS;
  transitionUntil = Date.now() + delay;
  clearTimeout(transitionTimer);
  transitionTimer = setTimeout(automaticDecision, delay + 10);
}
const promptRefs = new Map<number, RequestRef>();
const promptTransitioning = (ref: RequestRef) =>
  promptIdle || promptDismissed || !!transitionUntil || !measuredPrompts.has(ref);
const promptURL = (ref: RequestRef, remember?: QueuedRememberSelection, focusHeading = false) =>
  'flowgate://app/prompt.html?request=' +
  encodeURIComponent(ref.id) +
  '&generation=' +
  encodeURIComponent(ref.generation) +
  (remember ? '&rememberField=' + remember.field + '&rememberDuration=' + remember.duration : '') +
  (focusHeading ? '&focus=heading' : '') +
  (activePromptScale === DEFAULT_PROMPT_SCALE ? '' : '&scale=' + activePromptScale);
// The one permission window shows one request card. Switching card reuses the
// window: rebinding promptRefs first makes decisions from the old card fail closed.
function retarget(ref: RequestRef, reload = false, remember?: QueuedRememberSelection, focusHeading = false, revealAt = 0) {
  const w = prompt!,
    current = promptRefs.get(w.webContents.id);
  if (!reload && current?.id === ref.id && current.generation === ref.generation) {
    current.group = ref.group ?? current.group;
    return;
  }
  const previousScale = activePromptScale;
  if (reload) activePromptScale = configuredPromptScale();
  const scale = activePromptScale;
  promptRefs.set(w.webContents.id, ref);
  if (reload) promptOutputRefresh.add(ref);
  // A mapped surface belongs to the user. Rebinding a request never
  // repositions it or discards manual resizing.
  if (!reload) {
    void w.loadURL(promptURL(ref, remember, focusHeading));
    return;
  }
  const reset = (
    promptLayouts.get(w.webContents.id) ||
    promptPlacement.get(w.webContents.id) ||
    Promise.resolve()
  ).then(async () => {
    // Load the document behind the previous hide. A first layout cannot
    // reveal or arm the new card until the preceding input guard has elapsed.
    if (w.isDestroyed() || w !== prompt || promptIdle || promptRefs.get(w.webContents.id) !== ref) return;
    if (revealAt) void w.loadURL(promptURL(ref, remember, focusHeading));
    const remaining = revealAt - Date.now();
    if (remaining > 0) await new Promise(resolve => setTimeout(resolve, remaining));
    if (w.isDestroyed() || promptIdle || background?.reviewingQuit || promptRefs.get(w.webContents.id) !== ref) return;
    // On KDE the measured layout reveals the warm window at the verified size.
    if (promptKDEReady) return;
    const current = backend.view().control;
    if (
      current.generation !== ref.generation ||
      !current.events.some(
        (e) => e.id === ref.id && e.state === 'awaiting-decision' && e.remainingMs > TRANSITION_MS,
      )
    )
      return;
    const currentBounds = w.getBounds();
    const compact = compactPromptBounds(
      screen.getDisplayMatching(currentBounds).workArea,
      nativeWayland,
      scale,
    );
    if (scale !== previousScale)
      w.setBounds(compact);
    if (!w.isVisible()) {
      if (nativeWayland) w.show(); // Explicit review on the notification route.
      else w.showInactive();
    }
  });
  promptLayouts.set(w.webContents.id, reset);
  if (!revealAt) void w.loadURL(promptURL(ref, remember, focusHeading));
}
function hidePrompt(w: BrowserWindow) {
  if (!promptKDEReady) {
    w.hide();
    return;
  }
  const id = w.webContents.id;
  // Finish any in-flight KWin reveal before hiding the warm window. A later
  // request queues its reveal behind this hide through the same layout chain.
  const prior = promptLayouts.get(id) ?? promptPlacement.get(id) ?? Promise.resolve();
  const hidden = prior.then(async () => {
    if (w.isDestroyed() || w !== prompt) return;
    // KWin owns both ends of this hide/restore. Minimizing again through
    // Electron can leave Chromium presenting the old frame after the next
    // document has already bound the controls to a different request.
    if (!await resizeKDEPrompt(profile, process.pid, w.id, w.getBounds(), false))
      throw Error('KWin did not confirm the permission window was hidden');
  }).catch((error) => {
    console.info('FlowGate: prompt hide unavailable', String(error));
    if (w.isDestroyed() || w !== prompt) return;
    // Never reuse a surface whose visibility is unknown. The closed handler
    // rechecks the live queue without treating this as a user dismissal.
    promptAutoClosing = true;
    w.destroy();
  });
  promptLayouts.set(id, hidden);
}
// Temporary Allow/Block hides at once; remembered saves hide after acknowledgement.
// Outcomes stay in Pending requests › Results, and the next request is paced.
function promptAnswered(sender: Electron.WebContents) {
  const w = prompt;
  if (!w || w.isDestroyed() || w.webContents !== sender || promptIdle) return;
  promptIdle = true;
  // The click that answered is the release: a hidden window's pointer-up/key-up
  // report arrives a frame later or never, and must not hold the input-release
  // guard forever (no further popup would ever appear). The next card is still
  // paced and ignores input until its own layout settles.
  promptPointerDown = false;
  pressedPromptKeys.clear();
  rendererPromptKeys.clear();
  hidePrompt(w);
  pacePrompt();
}
function trackResult<T>(
  generation: string,
  id: string,
  run: Promise<T>,
  ok: (value: T) => Parameters<Backend['noteResult']>[2],
): Promise<T> {
  const record = (outcome: Parameters<Backend['noteResult']>[2]) => {
    backend.noteResult(generation, id, outcome);
    // The normal state broadcast skips windows Electron reports as hidden or
    // minimized. A completed permission action must still update Pending
    // requests even when that native visibility flag lags behind the renderer.
    if (!quitting && !main.isDestroyed() && (!main.isVisible() || main.isMinimized()))
      main.webContents.send('state', senderState(main.webContents, backend.view()));
  };
  run.then(
    (value) => record(ok(value)),
    (error) => record(failureResult(error)),
  );
  return run;
}
// Closed by FlowGate because its request group is settled: not a user dismissal.
let promptAutoClosing = false;
function openDecision(ref: RequestRef, remember?: QueuedRememberSelection, revealAt = 0) {
  if (background?.reviewingQuit) return;
  // A hidden window (answered or dismissed) always presents a fresh card.
  const hidden = promptIdle;
  nextRemember = undefined;
  promptIdle = false;
  promptDismissed = false;
  ref = { ...ref, group: ref.group ?? groupOf(backend.view(), ref.id) };
  if (prompt && !prompt.isDestroyed()) {
    retarget(ref, hidden, hidden ? remember : undefined, false, revealAt);
    if (!hidden && notifyForAutomaticPrompt) prompt.focus();
    return;
  }
  prompt = windowFor(true, ref.id, ref.generation, ref.group);
}
const promptInputSettled = () =>
  inputSettled({
    now: Date.now(),
    transitionUntil,
    keys: pressedPromptKeys.size,
    rendererKeys: rendererPromptKeys.size,
    pointerDown: promptPointerDown,
  });
function automaticDecision(publication?: ClientState) {
  if (quitting || background?.reviewingQuit || !backend || !main) return;
  const view = publication ?? backend.view();
  if (prompt && !prompt.isDestroyed() && !promptIdle) {
    const ref = promptRefs.get(prompt.webContents.id);
    // A receipt can confirm a decision after the original IPC call returned.
    if (ref && ref.generation === view.control.generation &&
        view.control.events.some((e) => e.id === ref.id && e.attempt?.phase === 'acknowledged')) {
      promptAnswered(prompt.webContents);
      return;
    }
    const pinned = ref && automaticPrompts.continueVisible(view, ref, measuredPrompts.has(ref) && editingPrompts.has(ref));
    if (!promptDismissed && pinned) {
      if (transitionUntil) {
        transitionUntil = 0;
        clearTimeout(transitionTimer);
      }
      return;
    }
    if (!promptInputSettled()) {
      // Keep the old surface under held input. Release starts a fresh guard.
      if (!transitionUntil) pacePrompt();
      return;
    }
    const needsGuard = !transitionUntil || promptAdvanceInPlace;
    transitionUntil = 0;
    if (promptDismissed && promptAdvanceInPlace) {
      promptAdvanceInPlace = false;
      const following = automaticPrompts.next(view, false, MIN_PROMPT_TIME_MS, ref);
      if (following) {
        // Keep the foreground window mapped for an intentional Next action.
        promptDismissed = false;
        retarget(following, false, undefined, prompt.isFocused());
        return;
      }
    }
    // Expiry and external settlement never dismiss a live retry in the
    // same group. Hide the locked document and reselect from the live list.
    promptAdvanceInPlace = false;
    promptIdle = true;
    hidePrompt(prompt);
    if (needsGuard) pacePrompt();
    else setImmediate(automaticDecision);
    return;
  }
  // Wait for the placement handshake. Without a verified passive reveal the
  // desktop alert or Pending list lets the user open the interactive window.
  if (nativeWayland && !promptKDEReady) return;
  const next = automaticPrompts.next(view, false, MIN_PROMPT_TIME_MS);
  if (!promptInputSettled() && !(next && promptIdle && promptKDEReady &&
      !pressedPromptKeys.size && !rendererPromptKeys.size && !promptPointerDown)) return;
  const revealAt = transitionUntil;
  transitionUntil = 0;
  const event = next && view.control.events.find((e) => e.id === next.id);
  if (next && event) openDecision(next, nextRemember?.(next.generation, event), revealAt);
}
const windows = new Set<BrowserWindow>();
const activityFrames = new ActivityFrames();
function receivesBackendUpdates(w: BrowserWindow) {
  if (w.isDestroyed() || paneRoles.has(w.webContents.id)) return false;
  // KWin can reveal the warm popup without updating Electron's native
  // visibility flags. Use the current card's lifecycle for its state and clock.
  if (w === prompt) return !promptIdle;
  return w.isVisible() && !w.isMinimized();
}
function activityVisible() {
  return [main, ...detached.values()].some(w => w && !w.isDestroyed() && w.isVisible() && !w.isMinimized());
}
function watchActivityWindow(w: BrowserWindow) {
  const update = () => backend.setActivityVisible(activityVisible());
  w.on('focus', update);
  w.on('show', update);
  w.on('restore', update);
  w.on('hide', update);
  w.on('minimize', update);
  w.on('closed', update);
}
function cardRef(sender: Electron.WebContents) {
  const ref = promptRefs.get(sender.id);
  if (!ref) return;
  return !promptIdle && promptDocumentMatches(sender.getURL(), ref) ? ref : { id: '', generation: '' };
}
function senderState(sender: Electron.WebContents, state: ClientState) {
  const ref = cardRef(sender);
  if (ref) return promptState(state, ref);
  // One publication drives both the badge and the open menu. The permission
  // document and detached panes never receive these action tokens.
  if (sender !== main.webContents) return state;
  return activityFrames.snapshot({ ...state, firewallMenu: {
    protection: protection.view(state.control),
    evaluation: evaluation.view(state),
  } });
}
let backend: Backend;
let temporaryUDP: UDPDesk | undefined;
let evaluation: Evaluation;
let protection: Protection;
let background: Background;
let quitting = false;
const sessionExit = new SessionExit(kdeSessionEnding, () => app.quit());
const paneModel = new PaneModel(
  isDisplayUnit(saved.ui?.displayUnit) ? saved.ui.displayUnit : 'autoByte',
);
const detached = new Map<PaneKind, BrowserWindow>();
const paneRoles = new Map<number, PaneKind>();
const paneFrame = (state = backend.view()) => ({ presentation: paneModel.value, state });
let panePublication = '';
let mainPresentationRevision = -1;
function publishPanes(publication?: ClientState) {
  if (!backend || quitting) return;
  const frame = paneFrame(publication),
    c = frame.state.control;
  const key = JSON.stringify([
    paneModel.value.revision,
    c.snapshotStarted,
    firewallPresentation(c).label,
    c.policy?.snapshot.sequence,
    c.connected,
    c.generation,
    c.policyError,
  ]);
  if (key === panePublication) return;
  panePublication = key;
  for (const w of windows) {
    if (w.isDestroyed() || !w.isVisible() || w.isMinimized() || promptRefs.has(w.webContents.id)) continue;
    // Detached panes consume the inventory here. The main window receives
    // state separately and consumes only presentation changes on this path.
    if (w === main) {
      if (mainPresentationRevision === frame.presentation.revision) continue;
      mainPresentationRevision = frame.presentation.revision;
      // The selected row can itself contain the entire socket census.
      // Activity resolves the selection against its own state publication.
      const { row: _row, ...presentation } = frame.presentation;
      w.webContents.send('pane:frame', { presentation });
      continue;
    }
    w.webContents.send('pane:frame', frame);
  }
}
function paneWindow(kind: PaneKind) {
  const existing = detached.get(kind);
  if (existing && !existing.isDestroyed()) {
    existing.show();
    existing.focus();
    return;
  }
  const bounds = visibleGeometry(
    saved.panes?.[kind],
    screen.getAllDisplays().map((d) => d.workArea),
    { x: 40, y: 40, width: kind === 'info' ? 500 : 700, height: kind === 'info' ? 650 : 350 },
  );
  const w = new BrowserWindow({
    title: kind === 'info' ? 'FlowGate — Info View' : 'FlowGate — Traffic chart',
    icon: APP_ICON,
    ...bounds,
    minWidth: 320,
    minHeight: 220,
    backgroundColor: '#222222',
    show: false,
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'pane-preload.cjs'),
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      webviewTag: false,
      spellcheck: false,
    },
  });
  detached.set(kind, w);
  paneRoles.set(w.webContents.id, kind);
  windows.add(w);
  w.setMenu(null);
  w.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  w.webContents.on('will-navigate', (e) => e.preventDefault());
  w.webContents.on('will-attach-webview', (e) => e.preventDefault());
  const save = () => {
    if (!quitting && !w.isDestroyed()) {
      saved.panes = { ...saved.panes, [kind]: w.getBounds() };
      persist();
    }
  };
  w.on('resize', save);
  w.on('move', save);
  watchActivityWindow(w);
  w.on('show', () => {
    panePublication = '';
    publishPanes();
  });
  w.on('restore', () => {
    panePublication = '';
    publishPanes();
  });
  // Map the pane after loading even when a hidden Wayland surface cannot paint.
  w.webContents.once('did-finish-load', () => {
    if (main.isVisible()) w.show();
    panePublication = '';
    publishPanes();
  });
  const contentsID = w.webContents.id;
  w.on('closed', () => {
    paneRoles.delete(contentsID);
    windows.delete(w);
    detached.delete(kind);
    if (!quitting) {
      if (paneModel.value.panes[kind] === 'detached') paneModel.mode(kind, 'hidden');
      publishPanes();
    }
  });
  void w.loadURL('flowgate://app/pane.html?pane=' + kind);
}

function showMain(list = false, message = '') {
  if (main.isDestroyed()) return;
  main.show();
  main.restore();
  main.focus();
  main.webContents.send('state', senderState(main.webContents, backend.view()));
  if (list) main.webContents.send('navigate', { tab: 'requests', message });
}
function openFromTray() {
  if (main.isDestroyed()) return;
  const wasVisible = main.isVisible();
  showMain();
  // A closed-to-tray window is raised by mapping it. An already mapped
  // surface needs compositor activation on KDE Wayland, even if Electron
  // reports it as unminimized.
  if (wasVisible && nativeWayland && process.env.XDG_CURRENT_DESKTOP?.split(':').includes('KDE'))
    void activateKDEMain(profile, process.pid, MAIN_TITLE).catch((error) =>
      console.info('FlowGate: KWin tray activation unavailable:', String(error)),
    );
}
async function review(ref: RequestRef) {
  await backend.pollControl();
  const view = backend.view(),
    c = view.control;
  // A notification belongs to the advertised request in this daemon generation.
  const next = c.connected
      ? automaticPrompts.follow(view, { ...ref, group: ref.group ?? groupOf(view, ref.id) })
      : undefined,
    e = next && c.events.find((e) => e.id === next.id);
  if (!next || next.id !== ref.id || !e || e.state !== 'awaiting-decision' || e.remainingMs <= 0 || e.attempt) {
    showMain(
      true,
      'Request no longer pending or controller unavailable. Review the current list; no decision was sent.',
    );
    return;
  }
  openDecision(next);
}
type AuxiliarySender = 'pane' | 'prompt' | 'both';
function trusted(e: IpcMainInvokeEvent, allowed?: AuxiliarySender) {
  if (
    ![...windows].some((w) => !w.isDestroyed() && w.webContents === e.sender) ||
    e.senderFrame !== e.sender.mainFrame
  )
    throw Error('Untrusted IPC sender');
  const u = new URL(e.senderFrame.url);
  const documentPath = promptRefs.has(e.sender.id) ? '/prompt.html'
    : paneRoles.has(e.sender.id) ? '/pane.html' : '/index.html';
  if (
    u.protocol !== 'flowgate:' ||
    u.host !== 'app' ||
    u.pathname !== documentPath ||
    (documentPath === '/prompt.html' && (!promptDocumentMatches(u.href, promptRefs.get(e.sender.id)!) ||
       (allowed !== 'prompt' && allowed !== 'both'))) ||
    (documentPath === '/pane.html' && allowed !== 'pane' && allowed !== 'both')
  )
    throw Error('Unexpected IPC origin');
}
function presentationSender(e: IpcMainInvokeEvent) {
  trusted(e, 'pane');
  if (e.sender !== main.webContents && !paneRoles.has(e.sender.id))
    throw Error('Presentation operation is unavailable from a prompt');
}
function windowFor(isPrompt = false, id = '', generation = '', group?: string) {
  if (isPrompt) activePromptScale = configuredPromptScale();
  const area = screen.getPrimaryDisplay().workArea;
  // A desktop shorter than the usual main-window minimum needs room for its
  // own panel and window decorations. Let the window manager fit that frame.
  const shortMain = !isPrompt && area.height < 550;
  const initialBounds = isPrompt
    ? compactPromptBounds(area, nativeWayland, activePromptScale)
    : { width: Math.min(width, area.width), height: Math.min(height, area.height) };
  const w = new BrowserWindow({
    title: isPrompt ? PROMPT_TITLE : MAIN_TITLE,
    icon: APP_ICON,
    frame: !isPrompt,
    alwaysOnTop: isPrompt,
    ...initialBounds,
    minWidth: isPrompt ? Math.min(320, initialBounds.width) : Math.min(800, area.width),
    minHeight: isPrompt ? Math.min(Math.round(PROMPT_MIN_HEIGHT * PROMPT_SCALES[0] / 100), initialBounds.height) : shortMain ? 0 : 550,
    backgroundColor: '#222222',
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, isPrompt ? 'prompt-preload.cjs' : 'preload.cjs'),
      focusOnNavigation: !isPrompt,
      // A compositor-revealed prompt needs to measure each card and renew its
      // decision previews even when Chromium considers its page backgrounded.
      backgroundThrottling: !isPrompt,
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: false,
      spellcheck: false,
    },
  });
  if (shortMain) w.once('show', () => w.maximize());
  windows.add(w);
  if (!isPrompt) {
    activityFrames.reset();
    w.webContents.on('did-start-loading', () => activityFrames.reset());
    w.webContents.on('did-finish-load', () => activityFrames.reset());
  }
  if (isPrompt) {
    // Dismiss into the already-mapped native shell. Mapping a new Wayland
    // toplevel later would let KWin activate it before windowAdded fires.
    w.on('close', (event) => {
      if (quitting) return;
      event.preventDefault();
      void sessionExit.close(() => {
        if (quitting || w.isDestroyed()) return;
        const ref = promptRefs.get(w.webContents.id);
        if (ref && !promptIdle) automaticPrompts.dismiss(ref);
        promptDismissed = true;
        pacePrompt();
      });
    });
    promptDismissed = false;
    w.webContents.on('before-input-event', (event, input) => {
      if (!['Enter', ' ', 'Escape'].includes(input.key)) return;
      if (input.type === 'keyUp') {
        pressedPromptKeys.delete(input.key);
        if (transitionUntil) pacePrompt();
      } else if (input.type === 'keyDown') {
        if (input.isAutoRepeat) event.preventDefault();
        pressedPromptKeys.add(input.key);
      }
    });
    // On Wayland a key released after Alt+Tab belongs to the new surface.
    // Cancel only this keyboard hold. The renderer releases its own guard,
    // and a pointer press still has to finish before the card can change.
    w.on('blur', () => {
      if (!pressedPromptKeys.size) return;
      pressedPromptKeys.clear();
      if (transitionUntil) pacePrompt();
    });
    w.setTitle(promptTitle(w.id));
    const ref = { id, generation, group };
    promptRefs.set(w.webContents.id, ref);
    if (id !== '__idle__') promptOutputRefresh.add(ref);
    w.on('page-title-updated', (event) => event.preventDefault());
    const senderID = w.webContents.id;
    w.on('closed', () => {
      // Closing by the user (× / Escape / Decide later) dismisses the group: it
      // never auto-opens again. Closing because the group settled does not.
      const ref = promptRefs.get(senderID);
      if (ref && prompt === w && !promptAutoClosing) automaticPrompts.dismiss(ref);
      if (prompt === w) promptAutoClosing = false;
      promptRefs.delete(senderID);
      promptLayouts.delete(senderID);
      promptPlacement.delete(senderID);
      pressedPromptKeys.clear();
      rendererPromptKeys.clear();
      promptPointerDown = false;
      pacePrompt();
    });
  }
  w.setMenu(null);
  w.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  w.webContents.on('will-navigate', (e) => e.preventDefault());
  w.webContents.on('will-attach-webview', (e) => e.preventDefault());
  w.on('closed', () => {
    windows.delete(w);
    if (isPrompt && prompt === w) {
      prompt = undefined;
      setImmediate(automaticDecision);
    }
  });
  if (isPrompt) {
    // Retargeting can replace the idle document before ready-to-show. Start
    // compositor preparation independently of the renderer and queue reveals
    // behind it so startup QML cannot overwrite the request's visibility.
    const placement = Promise.resolve().then(async () => {
      if (w.isDestroyed() || prompt !== w) return;
      const bounds = compactPromptBounds(screen.getPrimaryDisplay().workArea, false, activePromptScale);
      await placeKDEPrompt(
        profile,
        process.pid,
        w.id,
        bounds,
        () => !w.isDestroyed() && prompt === w,
        (installed) => {
          if (w.isDestroyed() || prompt !== w) return;
          preparedPromptRoute(installed);
          if (installed) {
            // KWin may activate the surface before applying this request.
            // The startup script also minimizes it as soon as it arrives.
            w.minimize();
          } else if (!promptIdle && !background?.reviewingQuit) {
            if (nativeWayland) w.show();
            else w.showInactive();
          }
        },
        false, // Reveal only after the renderer's first measured layout.
      );
    }).catch((error) => {
      console.info('FlowGate: prompt placement unavailable', String(error));
      if (w.isDestroyed() || prompt !== w) return;
      preparedPromptRoute(false);
      if (!promptIdle && !background?.reviewingQuit) {
        if (nativeWayland) w.show();
        else w.showInactive();
      }
    });
    promptPlacement.set(w.webContents.id, placement);
  }
  const refresh = () => {
    if (backend && !w.isDestroyed()) {
      w.webContents.send('state', senderState(w.webContents, backend.view()));
      if (!isPrompt) {
        panePublication = '';
        publishPanes();
      }
    }
  };
  if (isPrompt) w.webContents.on('did-finish-load', refresh);
  else watchActivityWindow(w);
  w.on('show', refresh);
  w.on('restore', refresh);
  void w.loadURL(isPrompt ? promptURL({ id, generation }) : 'flowgate://app/index.html');
  return w;
}
app.whenReady().then(async () => {
  // webRequest/CSP do not cover Chromium's own DNS-over-HTTPS probes.
  // Configure before creating any session/window; affects this app only.
  app.configureHostResolver({ enableBuiltInResolver: false, secureDnsMode: 'off' });
  // Per-window spellcheck:false does not stop the session's dictionary
  // downloader. Every fresh UI profile otherwise fetches a Chromium .bdic.
  session.defaultSession.setSpellCheckerLanguages([]);
  session.defaultSession.setSpellCheckerEnabled(false);
  const csp =
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'";
  const icons = new ApplicationIcons();
  protocol.handle('flowgate', (request) => {
    const u = new URL(request.url);
    const name = u.pathname.slice(1);
    if (u.host !== 'app') return new Response('Not found', { status: 404 });
    if (/^icons\/[a-f0-9]{64}\.(png|svg)$/.test(name)) {
      const asset = icons.asset(name.slice(6));
      return asset
        ? new Response(new Uint8Array(asset.data), {
            headers: {
              'Content-Type': asset.type,
              'Content-Security-Policy': csp,
              'X-Content-Type-Options': 'nosniff',
            },
          })
        : new Response('Not found', { status: 404 });
    }
    const userCSS = userStylesheet(name, userConfig);
    const mime = userCSS === undefined ? bundledAsset(name) : 'text/css; charset=utf-8';
    if (!mime) return new Response('Not found', { status: 404 });
    return new Response(userCSS ?? fs.readFileSync(path.join(__dirname, name)), {
      headers: {
        'Content-Type': mime,
        'Content-Security-Policy': csp,
        'X-Content-Type-Options': 'nosniff',
        ...(userCSS === undefined ? {} : { 'Cache-Control': 'no-store' }),
      },
    });
  });
  session.defaultSession.setPermissionRequestHandler((_w, _p, callback) => callback(false));
  session.defaultSession.setPermissionCheckHandler(() => false);
  session.defaultSession.webRequest.onBeforeRequest((details, callback) =>
    callback({ cancel: !details.url.startsWith('flowgate://app/') }),
  );
  const history = new TrafficHistory();
  ipcMain.handle('graph', (e, value) => {
    trusted(e, 'pane');
    if (!backend.state.observation.activity) throw Error(backend.state.observation.message);
    return history.view(value);
  });
  let activityContext = 0;
  let hadActivity = false;
  backend = new Backend(observer!, controller, (state, clockOnly) => {
    if (clockOnly) {
      if (detached.size && (state.control.evaluation?.stops_at || state.control.enforcement?.stops_at))
        publishPanes(state);
      for (const w of windows) {
        if (!receivesBackendUpdates(w)) continue;
        const ref = cardRef(w.webContents);
        w.webContents.send('state:clock', {
          generation: state.control.generation,
          serverNow: state.control.serverNow,
          clockAnchor: state.control.clockAnchor,
          publication: state.publication,
          ...(ref ? { queue: promptQueue(state, ref) } : {}),
        });
      }
      automaticDecision(state);
      background?.update(state);
      return;
    }
    // Deliver card invalidation before building unrelated activity panes.
    if (prompt && receivesBackendUpdates(prompt))
      prompt.webContents.send('state', senderState(prompt.webContents, state));
    automaticDecision(state);
    history.observe(state.observation);
    decisionLog.observe(state);
    paneModel.observe(state);
    // Hidden documents normally receive no publications. Retire their last
    // actionable frame once on pause or loss of the observation context.
    const context = state.observation.context ?? 0;
    if (activityContext !== context || (hadActivity && !state.observation.activity)) {
      if (!main.isDestroyed() && !receivesBackendUpdates(main)) {
        activityFrames.reset();
        main.webContents.send('state', senderState(main.webContents, state));
      }
      for (const w of detached.values())
        if (!w.isDestroyed() && (!w.isVisible() || w.isMinimized()))
          w.webContents.send('pane:frame', paneFrame(state));
    }
    activityContext = context;
    hadActivity = !!state.observation.activity;
    publishPanes(state);
    icons.observe(state);
    for (const w of windows) {
      if (w === prompt || !receivesBackendUpdates(w)) continue;
      if (w === main && !w.webContents.isLoadingMainFrame())
        activityFrames.push(senderState(w.webContents, state), frame => w.webContents.send('state', frame));
      else w.webContents.send('state', senderState(w.webContents, state));
    }
    background?.update(state);
  });
  temporaryUDP = new UDPDesk(backend, (frame) => {
    if (!quitting && main && !main.isDestroyed()) main.webContents.send('udp:frame', frame);
  });
  ipcMain.handle('udp:action', (e, action) => {
    trusted(e);
    if (e.sender !== main.webContents) throw Error('Temporary UDP requires the main window');
    return temporaryUDP!.run(action);
  });
  ipcMain.handle('application:metadata', (e, value) => {
    trusted(e, 'both');
    const ref = cardRef(e.sender);
    return icons.metadata(ref ? promptMetadataKeys(promptState(backend.view(), ref), value) : value);
  });
  ipcMain.handle('application:icons', (e, value) => {
    trusted(e, 'both');
    const ref = cardRef(e.sender);
    return icons.request(ref ? promptMetadataKeys(promptState(backend.view(), ref), value) : value);
  });
  ipcMain.handle('pane:snapshot', (e) => {
    trusted(e, 'pane');
    return paneFrame();
  });
  ipcMain.handle('pane:update', (e, v) => {
    presentationSender(e);
    paneModel.update(v, e.sender === main.webContents, backend.view());
    if (v.unit !== undefined) {
      saved.ui = { ...saved.ui, displayUnit: paneModel.value.unit };
      persist();
    }
    publishPanes();
  });
  ipcMain.handle('pane:control', (e, raw, action) => {
    presentationSender(e);
    const kind = paneKind(raw);
    const role = paneRoles.get(e.sender.id);
    if (role && role !== kind) throw Error('Pane cannot control another window');
    if (!['undock', 'dock', 'close', 'open'].includes(action))
      throw Error('Unknown pane operation');
    if (action === 'open' && paneModel.value.panes[kind] === 'detached') {
      paneWindow(kind);
      publishPanes();
      return;
    }
    if (action === 'open') action = 'dock';
    if (action === 'undock') {
      paneModel.mode(kind, 'detached');
      paneWindow(kind);
    } else {
      paneModel.mode(kind, action === 'dock' ? 'docked' : 'hidden');
      detached.get(kind)?.close();
    }
    publishPanes();
  });
  ipcMain.handle('pane:rule', (e, raw) => {
    trusted(e, 'pane');
    if (paneRoles.get(e.sender.id) !== 'info')
      throw Error('Rule entry is only available from Info View');
    const action = ruleAction(raw),
      p = paneModel.value;
    if (
      action.selection !== p.selection ||
      action.generation !== p.generation ||
      !backend.view().observation.connected
    )
      throw Error('Selection changed or disconnected; reselect and review in Activity');
    showMain();
    main.webContents.send('pane:rule-open', action);
  });
  ipcMain.handle('rule:context', async (e) => {
    trusted(e, 'pane');
    return backend.refreshRuleContext();
  });
  const rules = new Rules(backend);
  // Detached Info can use only drafts/receipts issued to its frozen selection.
  // Rules remains the single main-process mutation/preview service.
  const paneDrafts = new Map<string, { owner: number; selection: string; generation: string }>();
  const paneZoneDrafts = new Map<string, string>();
  const paneReceipts = new Map<string, { owner: number; selection: string; generation: string }>();
  const paneReconciles = new Map<
    string,
    { owner: number; selection: string; generation: string }
  >();
  ipcMain.handle('pane:rule-operation', async (e, op, value, context) => {
    trusted(e, 'pane');
    if (paneRoles.get(e.sender.id) !== 'info')
      throw Error('Only Info View can request a quick action');
    const p = paneModel.value,
      state = backend.view();
    if (
      !context ||
      context.selection !== p.selection ||
      context.generation !== p.generation ||
      !state.control.connected ||
      !state.observation.connected
    )
      throw Error('Selection changed or disconnected; review the target again');
    const binding = { owner: e.sender.id, selection: p.selection, generation: p.generation };
    const owned = (map: typeof paneDrafts, token: unknown) => {
      const held = typeof token === 'string' ? map.get(token) : undefined;
      if (!held || JSON.stringify(held) !== JSON.stringify(binding))
        throw Error('Fresh selection-bound preview required');
    };
    if (op === 'draft') {
      const row = p.row;
      if (!row || !value || typeof value !== 'object') throw Error('Unsupported target');
      if (value.zone) {
        if (
          row.kind !== 'network' ||
          value.zone.zone !== (row.id === 'network:local' ? 'local' : 'internet') ||
          value.zone.generation !== p.generation
        )
          throw Error('Zone target differs from selection');
      } else if (value.observed) {
        const o = value.observed;
        if(row.applicationZone && ((o.target_scope && o.target_scope!=='application') || row.applicationZone.model!==state.control.networkZones?.model))throw Error('Application/zone creation scope differs from selection');
        if (
          o.generation !== p.generation ||
          !(row.policyRows || row.rows).some(
            (r) => r.id === o.row_id && (r.runtime_application ? runtimeWitness(r, state.observation.activity?.processes || {}) === o.process_id : r.owners.length === 1 && r.owners[0] === o.process_id),
          )
        )
          throw Error('Observed target is not the selected identity');
      } else if (value.basis || row.inactive) {
        const basis = value.basis;
        if (basis && (row.kind !== 'application' || (row.applicationZone &&
          (basis.networkZone !== row.applicationZone.zone ||
            row.applicationZone.model !== state.control.networkZones?.model))))
          throw Error('Saved rule creation scope differs from selection');
        const target = basis ? { ...row, applicationZone: undefined } : row;
        const inventory = ruleStatus(target, state);
        if (![...inventory.incoming, ...inventory.outgoing].some((r) => r.id === (basis ? basis.rule : value.id)))
          throw Error('Saved rule does not belong to selected target');
      } else {
        const rule = state.control.rules?.find((r) => r.id === value.id);
        const app = row.runtimeApplication?.application || row.process?.application;
        if(row.applicationZone && (!rule || rule.filter.process || !matchesApplicationZone(rule.filter,row.applicationZone)))throw Error('Rule belongs to a different application/zone scope');
        if (rule?.filter.all_programs && row.kind === 'network') {
          if (rule.filter.network_zone !== (row.id === 'network:local' ? 'local' : 'internet'))
            throw Error('Zone rule differs from selection');
        } else if (
          !rule ||
          !app ||
          rule.filter.application !== app.key ||
          !ruleCoversRevision(rule, app.revision) ||
          rule.filter.uid !== (row.runtimeApplication?.uid ?? row.process?.uid) ||
          (rule.filter.process &&
            !sameProcessTarget(
              rule.filter.process,
              state.control.policy?.processes?.find((p) => p.process_id === row.process?.id)
                ?.target,
            ))
        )
          throw Error('Rule does not belong to selected target');
      }
      const draft = await rules.draft(value);
      if (paneDrafts.size >= 32) paneDrafts.delete(paneDrafts.keys().next().value!);
      paneDrafts.set(draft.token, binding);
      if((value.observed || value.basis) && row.applicationZone){
        if(paneZoneDrafts.size>=32)paneZoneDrafts.delete(paneZoneDrafts.keys().next().value!);
        paneZoneDrafts.set(draft.token,row.applicationZone.zone);
      }
      return draft;
    }
    if (op === 'preview') {
      owned(paneDrafts, value?.token);
      const requiredZone=paneZoneDrafts.get(value?.token);
      if(requiredZone && value?.network_zone!==requiredZone)throw Error('Preview network zone differs from selected child row');
      const preview = await rules.preview(value);
      if (paneReceipts.size >= 32) paneReceipts.delete(paneReceipts.keys().next().value!);
      paneReceipts.set(preview.receipt, binding);
      return preview;
    }
    if (op === 'save') {
      owned(paneReceipts, value);
      paneReceipts.delete(value);
      const result = await rules.save(value);
      if (result.reconcile) {
        if (paneReconciles.size >= 32) paneReconciles.delete(paneReconciles.keys().next().value!);
        paneReconciles.set(result.reconcile, binding);
      }
      return result;
    }
    if (op === 'reconcile') {
      owned(paneReconciles, value);
      return rules.reconcile(value);
    }
    throw Error('Unsupported pane rule operation');
  });
  const upload = new UploadShapingClient(backend);
  // Both Activity and detached Info display the same units. The controller only sees bit/s.
  const withLimitUnits = (view: UploadView): UploadView => {
    const { uploadUnit, downloadUnit } = saved.ui?.shapingDefaults ?? DEFAULT_SHAPING;
    return { ...view, limitUnits: { upload: uploadUnit, download: downloadUnit } };
  };
  ipcMain.handle("upload:status", (e) => { presentationSender(e); return upload.read().then(withLimitUnits); });
  ipcMain.handle("upload:configure", (e, v) => { presentationSender(e); return upload.configure(v).then(withLimitUnits); });
  ipcMain.handle('activity:analyze-connections', async (e, mode: unknown) => {
    trusted(e);
    if (e.sender !== main.webContents || (mode !== 'recheck' && mode !== 'watch'))
      throw Error('Invalid Activity analysis request.');
    const observation = backend.state.observation;
    if (!observation.connected || !observation.capabilities?.includes(CONNECTION_ANALYSIS_CAPABILITY))
      throw Error('Connection analysis is unavailable from the Activity daemon.');

    // Allow the ten-second sampling window and the daemon's twelve-second collection grace.
    const watchMs = mode === 'watch' ? 10000 : 0;
    const reply = await call(
      backend.observer,
      { operation: 'connection-analyze', connection_analysis: { watch_ms: watchMs } },
      watchMs + 14000,
    );
    const current = backend.state.observation;
    const scope = observation.permissions?.observation_scope;
    if (
      !current.connected ||
      current.generation !== observation.generation ||
      current.permissions?.observation_scope !== scope ||
      reply.generation !== observation.generation
    )
      throw Error('The Activity connection changed. Run the analysis again.');
    if (reply.error || reply.error_code) throw Error(reply.error || reply.error_code);
    const result = parseConnectionAnalysis(reply.connection_analysis);
    if (scope && result.scope !== scope)
      throw Error('The Activity observation scope changed. Run the analysis again.');
    return result;
  });
  const decisionLog = new DecisionLogClient(backend, (revision) => {
    if (main && !main.isDestroyed()) main.webContents.send('log:access-reset', revision);
  });
  const observedUsage = new ObservedUsageClient(backend);
  const usageHistory = new UsageHistoryClient(backend);
  const connectionChecks = new ConnectionChecksClient(backend);
  ipcMain.handle('connection-checks',(e,v:unknown)=>{trusted(e);return connectionChecks.request(v);});
  ipcMain.handle('decision-timeout', (e, edit: unknown) => {
    trusted(e);
    if (e.sender !== main.webContents) throw Error('Open Settings to change the permission popup timeout.');
    return decisionTimeout(backend, edit);
  });
  ipcMain.handle('history:read', (e, q: unknown) => {
    presentationSender(e);
    return usageHistory.read(q);
  });
  ipcMain.handle('history:configure', (e, options: unknown) => {
    presentationSender(e);
    return usageHistory.configure(options);
  });
  ipcMain.handle('usage:read', (e) => {
    presentationSender(e);
    return observedUsage.read();
  });
  for (const [channel, handler] of Object.entries({
    'log:state': () => decisionLog.state(),
    'log:visible': (v: unknown) => decisionLog.setVisible(v),
    'log:filter': (v: unknown) => decisionLog.setFilter(v),
    'log:older': () => decisionLog.older(),
    'log:live': (v: unknown) => decisionLog.setLive(v),
    'log:detail': (v: unknown) => decisionLog.detail(v),
    'log:outcome': (v: unknown) => decisionLog.outcome(v),
    'log:copy': (v: unknown) => decisionLog.copy(v, (text) => clipboard.writeText(text)),
  }))
    ipcMain.handle(channel, (e, v) => {
      trusted(e);
      return handler(v);
    });
  const extended = new ExtendedMonitoring(path.resolve(__dirname, '../..'), backend, installed);
  ipcMain.handle('extended:action', (e, a) => {
    trusted(e);
    return extended.action(a);
  });
  ipcMain.handle('extended:state', (e) => {
    trusted(e);
    return extended.view(backend.view().observation.activity?.udp?.state === 'active');
  });
  const essential = new Essential(backend, {
    load: () => saved.essential?.excluded_interfaces,
    save: (excluded_interfaces) => {
      saved.essential = { excluded_interfaces };
      persist();
    },
  });
  ipcMain.handle('essential:state', (e) => {
    trusted(e);
    if (e.sender !== main.webContents) throw Error('Essential networking requires the main window');
    return essential.view();
  });
  ipcMain.handle('essential:action', (e, action, value) => {
    trusted(e);
    if (e.sender !== main.webContents) throw Error('Essential networking requires the main window');
    return essential.action(action, value);
  });
  const endpoints = new EndpointRules(backend);
  for (const [channel, action] of Object.entries({
    'endpoint:preview': (v: unknown) => endpoints.preview(v),
    'endpoint:save': (v: unknown) => endpoints.save(v),
    'endpoint:reconcile': (v: unknown) => endpoints.reconcile(v),
  })) ipcMain.handle(channel, (e, value) => {
    trusted(e);
    if (e.sender !== main.webContents) throw Error('Review endpoint permissions in the main window');
    return action(value);
  });
  const zoneMigration = new ZoneMigration(backend);
  for (const [channel, action] of Object.entries({
    'zone-migration:state': () => zoneMigration.view(),
    'zone-migration:preview': (v: unknown) => zoneMigration.preview(v),
    'zone-migration:confirm': (v: unknown) => zoneMigration.confirm(v),
    'zone-migration:reconcile': () => zoneMigration.reconcile(),
  })) ipcMain.handle(channel, (e, value) => {
    trusted(e);
    if (e.sender !== main.webContents) throw Error('Review zone migrations in the main window');
    return action(value);
  });
  protection = new Protection(backend);
  ipcMain.handle('protection:state', (e) => {
    trusted(e);
    return protection.view();
  });
  ipcMain.handle('protection:action', (e, action, tokens) => {
    trusted(e);
    if (e.sender !== main.webContents) throw Error('Protection control requires the main window');
    return protection.action(action, tokens);
  });
  evaluation = new Evaluation(
    path.resolve(__dirname, '../..'),
    backend,
    controller || '/run/flowgate-api/control.sock',
    installed,
  );
  for (const [channel, handler] of Object.entries({
    'rule:draft': (v: unknown) => rules.draft(v),
    'rule:preview': (v: unknown) => rules.preview(v),
    'rule:save': (v: unknown) => rules.save(v),
    'rule:reconcile': (v: unknown) => rules.reconcile(v),
    'rule:delete': (v: unknown) => rules.delete(v),
    'rule:delete-application': (v: unknown) => rules.deleteApplication(v),
  }))
    ipcMain.handle(channel, (e, v) => {
      trusted(e);
      return handler(v);
    });
  ipcMain.handle('evaluation:action', (e, a, p) => {
    trusted(e);
    return evaluation.action(a, p);
  });
  ipcMain.handle('evaluation:state', (e) => {
    trusted(e);
    return evaluation.view();
  });
  ipcMain.handle('background:status', (e) => {
    trusted(e);
    return background.status();
  });
  ipcMain.handle('app:quit', (e) => {
    trusted(e);
    return background.requestQuit(e.sender === main.webContents);
  });
  ipcMain.handle('account:name', (e, uid) => {
    trusted(e, 'both');
    const ref = cardRef(e.sender);
    if (ref && !promptAccountVisible(promptState(backend.view(), ref), uid)) return null;
    return accountName(uid);
  });
  ipcMain.handle('prompt:preferences', (e, value) => {
    trusted(e, 'prompt');
    if (!promptRefs.has(e.sender.id)) throw Error('Permission window required');
    if (value !== undefined) {
      if (!value || typeof value !== 'object' ||
          Object.keys(value).length !== 1 || !Object.hasOwn(value, 'forAWhileSeconds') ||
          !validForAWhileSeconds(value.forAWhileSeconds))
        throw Error('Invalid permission duration preference');
      saved.ui = { ...saved.ui, forAWhileSeconds: value.forAWhileSeconds };
      persist();
    }
    return { forAWhileSeconds: saved.ui?.forAWhileSeconds };
  });
  ipcMain.handle('preferences', (e, v) => {
    trusted(e, v === undefined ? 'pane' : undefined); // detached Info may read defaults, never change preferences
    if (v !== undefined) {
      if (
        !v ||
        typeof v !== 'object' ||
        Object.keys(v).some((k) => !['sidebar', 'columns', 'keepInTray', 'promptScale', 'displayUnit', 'forAWhileSeconds', 'shapingDefaults'].includes(k))
      )
        throw Error('Invalid preferences');
      const shapingDefaults = v.shapingDefaults !== undefined ? validateShapingDefaults(v.shapingDefaults) : undefined;
      if (v.forAWhileSeconds !== undefined && !validForAWhileSeconds(v.forAWhileSeconds))
        throw Error('Invalid For a while duration');
      if (
        v.sidebar !== undefined &&
        (!Number.isInteger(v.sidebar) || v.sidebar < 240 || v.sidebar > 600)
      )
        throw Error('Invalid sidebar');
      if (v.keepInTray !== undefined && typeof v.keepInTray !== 'boolean')
        throw Error('Invalid tray preference');
      if (v.promptScale !== undefined && (e.sender !== main.webContents || !isPromptScale(v.promptScale)))
        throw Error('Invalid permission popup scale');
      if (v.displayUnit !== undefined && !isDisplayUnit(v.displayUnit))
        throw Error('Invalid display unit');
      const columns: Record<string, number> = {};
      if (v.columns) {
        if (typeof v.columns !== 'object' || Object.keys(v.columns).length > 16)
          throw Error('Invalid columns');
        for (const [k, n] of Object.entries(v.columns)) {
          if (
            ![
              'name',
              'download_bps',
              'upload_bps',
              'count',
              'pid',
              'downloaded',
              'uploaded',
              'protocol',
              'local',
              'remote',
              'state',
            ].includes(k) ||
            !Number.isInteger(n) ||
            Number(n) < 45 ||
            Number(n) > 700
          )
            throw Error('Invalid column');
          columns[k] = Number(n);
        }
      }
      saved.ui = {
        ...saved.ui,
        ...(shapingDefaults ? {shapingDefaults} : {}),
        ...(v.sidebar !== undefined ? { sidebar: v.sidebar } : {}),
        ...(v.columns !== undefined ? { columns } : {}),
        ...(v.displayUnit !== undefined ? { displayUnit: v.displayUnit } : {}),
        ...(v.keepInTray !== undefined ? { keepInTray: v.keepInTray } : {}),
        ...(v.promptScale !== undefined ? { promptScale: v.promptScale } : {}),
        ...(v.forAWhileSeconds !== undefined ? { forAWhileSeconds: v.forAWhileSeconds } : {}),
      };
      persist();
    }
    return saved.ui || {};
  });
  let guiBuild: import('./build-info').GuiBuild | undefined;
  ipcMain.handle('app:build', (e) => {
    trusted(e);
    return (guiBuild ??= readGuiBuild(app.getAppPath()));
  });
  ipcMain.handle('host:identity', (e) => {
    trusted(e);
    return `${os.userInfo().username}@${os.hostname()}`;
  });
  ipcMain.handle('snapshot', (e) => {
    trusted(e, 'prompt');
    return senderState(e.sender, backend.view());
  });
  ipcMain.handle('decision:preview', (e, value) => {
    trusted(e, 'prompt');
    return backend.previewDecision(boundDecision(value, promptRefs.get(e.sender.id)));
  });
  ipcMain.handle('decision:reconcile', (e, value) => {
    trusted(e, 'prompt');
    if (
      !value ||
      typeof value !== 'object' ||
      Object.keys(value).sort().join(',') !== 'generation,id,preview_token' ||
      ['generation', 'id', 'preview_token'].some(
        (k) => typeof value[k] !== 'string' || !value[k] || value[k].length > 256,
      )
    )
      throw Error('Invalid decision receipt');
    const ref = promptRefs.get(e.sender.id);
    if (ref && (ref.generation !== value.generation || ref.id !== value.id))
      throw Error('Receipt belongs to another request');
    return backend.reconcileDecision(value);
  });
  // Recheck the current publication at the IPC boundary too. A click dispatched
  // just before expiry can arrive after it. Never gate receipt reconciliation.
  const requireOpenCard = ({ generation, id }: { generation: string; id: string }) => {
    const c = backend.view().control;
    if (!c.connected || c.generation !== generation) throw Error('Request session unavailable');
    const lock = requestLock(c.events.find((event) => event.id === id), c.serverNow ?? Date.now());
    if (lock) throw Error(lock);
  };
  ipcMain.handle('decide', (e, value) => {
    trusted(e, 'prompt');
    const promptRef = promptRefs.get(e.sender.id);
    if (promptRef && promptTransitioning(promptRef))
      throw Error('Permission presentation is transitioning');
    const d = boundDecision(value, promptRef);
    requireOpenCard(d);
    const carry = promptRef && queuedRemember(backend.view(), d);
    const run = backend.decide(d, carry && (() => {
      const ref = promptRefs.get(e.sender.id);
      if (ref?.id !== d.id || ref.generation !== d.generation || promptIdle || promptDismissed) return;
      nextRemember = carry;
      promptAnswered(e.sender);
    }));
    if (d.scope === 'once' || d.scope === 'for-a-while') promptAnswered(e.sender);
    else void run.then(a => {
      const ref=promptRefs.get(e.sender.id);
      if (a.phase === 'acknowledged' && ref?.id === d.id && ref.generation === d.generation) {
        promptAnswered(e.sender);
      }
    }, () => {});
    return trackResult(d.generation, d.id, run, (a) => attemptResult(a, d.action));
  });
  const requireSessionCard = (e: IpcMainInvokeEvent, d: { generation: string; id: string }) => {
    const ref = promptRefs.get(e.sender.id);
    if (ref && (promptTransitioning(ref) || ref.generation !== d.generation || ref.id !== d.id))
      throw Error('Process permission belongs to a different or transitioning request');
    requireOpenCard(d);
  };
  ipcMain.handle('scoped-temporary:preview', (e, value) => {
    trusted(e, 'prompt');
    const d = validateScopedTemporaryChoice(value);
    requireSessionCard(e, d);
    return backend.scopedTemporaryPreview(d);
  });
  ipcMain.handle('scoped-temporary:confirm', (e, value) => {
    trusted(e, 'prompt');
    const d = validateScopedTemporaryChoice(value, true);
    requireSessionCard(e, d);
    return trackResult(d.generation, d.id, backend.scopedTemporary(d), r => ({
      severity: r.phase === 'acknowledged' ? 'ok' : r.phase === 'unknown' ? 'unknown' : 'error',
      text: r.message, detail: r.permission ? scopedTemporaryScope(r.permission) + ' · ' + r.permission.description : r.message,
    }));
  });
  ipcMain.handle('scoped-temporary:revoke', (e, value) => {
    trusted(e);
    const d = validateProcessSessionRevocation(value);
    const permission = backend.view().control.scopedTemporaryPermissions?.find(p => p.id === d.id);
    return trackResult(d.generation, permission?.event_id || d.id, backend.revokeScopedTemporary(d), r => ({
      severity: r.phase === 'acknowledged' ? 'ok' : r.phase === 'unknown' ? 'unknown' : 'error',
      ...(permission && { application: permission.application_name }),
      text: r.message, detail: permission ? scopedTemporaryScope(permission) + ' · ' + permission.description +
        ' · ' + r.message : r.message,
    }));
  });
  ipcMain.handle('scoped-temporary:open', (e, generation) => {
    trusted(e, 'prompt');
    const ref = promptRefs.get(e.sender.id);
    if (!generation || generation !== backend.view().control.generation ||
        (ref && (promptTransitioning(ref) || ref.generation !== generation))) throw Error('Controller changed');
    showMain(true);
    if (!main.isDestroyed()) main.webContents.send('scoped-temporary:manage');
  });
  ipcMain.handle('process-session:preview', (e, value) => {
    trusted(e, 'prompt');
    const d = validateProcessSessionChoice(value);
    requireSessionCard(e, d);
    return backend.processSessionPreview(d);
  });
  ipcMain.handle('process-session:confirm', (e, value) => {
    trusted(e, 'prompt');
    const d = validateProcessSessionChoice(value, true);
    requireSessionCard(e, d);
    return trackResult(d.generation, d.id, backend.processSession(d), r => ({
      severity: r.phase === 'acknowledged' ? 'ok' : r.phase === 'unknown' ? 'unknown' : 'error',
      text: r.message, detail: r.session?.wine_execution ? r.session.description :
        r.session ? 'Linux PID ' + r.session.pid + ' · ' + r.session.description : r.message,
    }));
  });
  ipcMain.handle('process-session:revoke', (e, value) => {
    trusted(e);
    const d = validateProcessSessionRevocation(value, true);
    const control = backend.view().control;
    const session = (d.wine ? control.wineProcessSessions : control.processSessions)?.find(s => s.id === d.id);
    return trackResult(d.generation, session?.event_id || d.id, backend.revokeProcessSession(d), r => ({
      severity: r.phase === 'acknowledged' ? 'ok' : r.phase === 'unknown' ? 'unknown' : 'error',
      ...(session && { application: session.application_name }),
      text: r.message,
      detail: session ? session.application_name +
        (session.wine_execution ? ' · Windows PID ' + session.wine_execution.windows_pid : ' · Linux PID ' + session.pid) +
        ' · ' + processSessionScope(session) + ' · ' + r.message : r.message,
    }));
  });
  ipcMain.handle('block-group-once', (e, value) => {
    trusted(e, 'prompt');
    const choice = validateBlockGroupChoice(value);
    const ref = promptRefs.get(e.sender.id);
    if (ref && (promptTransitioning(ref) || ref.generation !== choice.generation || ref.id !== choice.id))
      throw Error('Block once belongs to a different or transitioning request');
    requireOpenCard(choice);
    // The automatic prompt stays pinned during submission. Only confirmed
    // members get an acknowledged attempt and trigger normal dismissal.
    return trackResult(choice.generation, choice.id, backend.blockGroupOnce(choice), outcome => ({
      severity: outcome.phase === 'unknown' ? 'unknown' : outcome.phase === 'rejected' ? 'error'
        : outcome.result?.skipped ? 'warning' : 'ok',
      text: outcome.message,
      detail: outcome.result?.skipped ? 'Skipped requests may still need a decision. Review Pending requests.' : outcome.message,
    }));
  });
  // local-pair-v1: a permission window may decide only the pair of its own request.
  ipcMain.handle('decide-pair', (e, value) => {
    trusted(e, 'prompt');
    const choice = validatePairChoice(value),
      ref = promptRefs.get(e.sender.id);
    if (ref) {
      if (promptTransitioning(ref))
        throw Error('Permission presentation is transitioning');
      if (ref.generation !== choice.generation || !choice.ids.includes(ref.id))
        throw Error('Pair decision belongs to another permission window');
    }
    requireOpenCard({ generation: choice.generation, id: ref?.id ?? choice.ids[0] });
    const run = backend.decidePair(choice);
    promptAnswered(e.sender);
    return trackResult(choice.generation, ref?.id ?? choice.ids[0], run, (r) => pairSubmissionOutcome(r, choice.action));
  });
  // Future application rule from a retained, ended request. The prompt window
  // may act only on its own request; saving never decides that request.
  const ownRequestRule = (e: Electron.IpcMainInvokeEvent, value: unknown, save: boolean) => {
    const choice = validateRequestRule(value, save), ref = promptRefs.get(e.sender.id);
    if (e.sender !== main.webContents && !ref) throw Error('Save application rules from a request view');
    if (ref && (ref.generation !== choice.generation || ref.id !== choice.id))
      throw Error('Rule request belongs to another permission window');
    const c = backend.view().control;
    const source = c.events.find(event => event.id === choice.id);
    // Only the separate retained-rule RPC can use an expired source. All
    // verdicts, leases and other operations still require an open card.
    if (source?.state === 'expired') {
      if (c.generation !== choice.generation || choice.remember.process || choice.action === 'ask' ||
          !retainedRuleAvailable(c, source, c.serverNow ?? Date.now()))
        throw Error('The retained rule target is no longer available');
    } else requireOpenCard(choice);
    return choice;
  };
  ipcMain.handle('request-rule:preview', (e, value) => {
    trusted(e, 'prompt');
    return backend.previewRequestRule(ownRequestRule(e, value, false));
  });
  ipcMain.handle('request-rule:save', (e, value) => {
    trusted(e, 'prompt');
    const ref = promptRefs.get(e.sender.id);
    if (ref && promptTransitioning(ref))
      throw Error('Permission presentation is transitioning');
    const choice = ownRequestRule(e, value, true);
    const run = backend.saveRequestRule(choice);
    // A failed/unknown save stays visible; clicking Remember is not a save ACK.
    void run.then(() => {
      const ref=promptRefs.get(e.sender.id);
      if (ref?.id === choice.id && ref.generation === choice.generation) promptAnswered(e.sender);
    }, () => {});
    return trackResult(choice.generation, choice.id, run, (r) => ({
      severity: 'ok',
      text: r.replayed ? 'Rule already saved for future connections' : 'Rule saved for future connections',
      detail: r.message,
    }));
  });
  // For a while from an ended request whose process still runs: creates the
  // process lease only; the ended request is never decided or delivered.
  ipcMain.handle('request:for-a-while', (e, value) => {
    trusted(e, 'prompt');
    const choice = validateEndedLease(value), ref = promptRefs.get(e.sender.id);
    if (e.sender !== main.webContents && !ref) throw Error('Use For a while from a request view');
    if (ref && (ref.generation !== choice.generation || ref.id !== choice.id))
      throw Error('Request belongs to another permission window');
    if (ref && promptTransitioning(ref))
      throw Error('Permission presentation is transitioning');
    requireOpenCard(choice);
    const run = backend.requestForAWhile(choice);
    promptAnswered(e.sender);
    return trackResult(choice.generation, choice.id, run, (r) => ({ severity: 'ok', text: endedLeaseResult(r.lease), detail: r.message }));
  });
  ipcMain.handle('request:future-application', (e, value) => {
    trusted(e, 'prompt');
    const ref = promptRefs.get(e.sender.id);
    if (e.sender !== main.webContents && !ref) throw Error('Open future rules from a request view');
    if (ref && (ref.generation !== value?.generation || ref.id !== value?.id))
      throw Error('Original request differs from this permission window');
    requireOpenCard(value);
    return backend.openFutureRule(() => {
      trusted(e, 'prompt');
      if (ref && (promptIdle || promptRefs.get(e.sender.id) !== ref ||
          ref.generation !== value.generation || ref.id !== value.id))
        throw Error('Original request differs from this permission window');
      requireOpenCard(value);
      const source = backend.futureApplicationSource(value);
      // Publish the fresh context before opening the editor in a hidden dashboard.
      if (main.isMinimized()) main.restore();
      main.show();
      main.webContents.send('request:future-application-open', source);
    });
  });
  ipcMain.handle('prompt:open', (e, id) => {
    trusted(e);
    if (e.sender !== main.webContents) throw Error('Open permissions from Activity');
    if (
      typeof id !== 'string' ||
      id.length > 256 ||
      !backend.view().control.events.some((v) => v.id === id)
    )
      throw Error('Unknown request');
    openDecision({ id, generation: backend.view().control.generation });
  });
  ipcMain.handle('prompt:layout', async (e, value) => {
    trusted(e, 'prompt');
    const w = BrowserWindow.fromWebContents(e.sender);
    if (!w || w !== prompt || !promptRefs.has(e.sender.id)) throw Error('Not a permission window');
    if (
      !value ||
      (value.height !== null &&
        (!Number.isFinite(value.height) || value.height < 0 || value.height > 100000)) ||
      typeof value.pointerDown !== 'boolean' ||
      typeof value.remember !== 'boolean' ||
      !Array.isArray(value.keysDown) ||
      value.keysDown.length > 3 ||
      value.keysDown.some((k: unknown) => !['Enter', ' ', 'Escape'].includes(String(k)))
    )
      throw Error('Invalid permission layout');
    // Input release is tracked even while hidden (a release after the answering
    // click must clear the guard); only geometry is ignored when idle.
    const released =
      (promptPointerDown && !value.pointerDown) ||
      (rendererPromptKeys.size > 0 && value.keysDown.length === 0);
    if (promptIdle) {
      if (!value.pointerDown) promptPointerDown = false;
      if (value.keysDown.length === 0) rendererPromptKeys.clear();
      if (released && transitionUntil) pacePrompt();
      return false;
    }
    const senderURL = new URL(e.senderFrame!.url),
      currentRef = promptRefs.get(e.sender.id)!;
    if (
      senderURL.searchParams.get('request') !== currentRef.id ||
      senderURL.searchParams.get('generation') !== currentRef.generation
    )
      return false;
    if (value.remember) editingPrompts.add(currentRef);
    else editingPrompts.delete(currentRef);
    rendererPromptKeys.clear();
    for (const key of value.keysDown) rendererPromptKeys.add(key);
    promptPointerDown = value.pointerDown;
    if (released && transitionUntil) pacePrompt();
    if (value.height === null) return false;
    // Layout IPC acknowledges a live document and tracks input. The renderer
    // cannot size the window. Only a hidden KWin surface needs a native reveal.
    const prior = promptLayouts.get(e.sender.id) ?? promptPlacement.get(e.sender.id) ?? Promise.resolve();
    const reveal = prior.then(async () => {
      if (w.isDestroyed() || w !== prompt || promptRefs.get(e.sender.id) !== currentRef ||
          promptIdle || background?.reviewingQuit || !promptKDEReady || !promptOutputRefresh.has(currentRef)) return;
      const live = backend.view().control;
      if (live.generation !== currentRef.generation || live.reconciling ||
          !live.events.some(event => event.id === currentRef.id && event.state === 'awaiting-decision' &&
            event.remainingMs > TRANSITION_MS && !event.attempt)) return;
      const area = screen.getDisplayMatching(w.getBounds()).workArea;
      const bounds = compactPromptBounds(area, false, activePromptScale);
      w.setIgnoreMouseEvents(true);
      try {
        const scale = activePromptScale;
        if (await resizeKDEPrompt(profile, process.pid, w.id, bounds, true, false, revealedScale.get(w) === scale)) {
          revealedScale.set(w, scale);
          promptOutputRefresh.delete(currentRef);
        }
      } finally {
        if (!w.isDestroyed()) w.setIgnoreMouseEvents(false);
      }
    });
    promptLayouts.set(e.sender.id, reveal);
    await reveal;
    if (w.isDestroyed() || w !== prompt || promptIdle || promptDismissed ||
        (promptKDEReady && promptOutputRefresh.has(currentRef)) ||
        promptRefs.get(e.sender.id) !== currentRef) return false;
    measuredPrompts.add(currentRef);
    return true;
  });
  ipcMain.handle('prompt:dismiss', (e, next?: unknown) => {
    trusted(e, 'prompt');
    if (prompt && !prompt.isDestroyed() && prompt.webContents === e.sender) {
      const ref = promptRefs.get(e.sender.id);
      if (ref) automaticPrompts.dismiss(ref);
      const advance = next === true || next === 'pointer';
      promptAdvanceInPlace = advance && !promptIdle && !promptDismissed;
      promptDismissed = true;
      pacePrompt();
    }
  });
  main = windowFor();
  main.webContents.on('did-start-loading', () => temporaryUDP?.reset());
  powerMonitor.on('suspend', () => temporaryUDP?.reset());
  powerMonitor.on('resume', () => {
    backend.resumePermissions();
    temporaryUDP?.sync();
  });
  // A hidden Wayland window may not produce the first paint needed for ready-to-show.
  main.webContents.once('did-finish-load', () => { if (launchRequested) showMain(); });
  // Warm the native shell during application startup; subsequent automatic
  // requests only reveal it and never map or activate another toplevel.
  promptIdle = true;
  prompt = windowFor(true, '__idle__', '__idle__');
  main.on('hide', () => {
    for (const w of detached.values()) if (!w.isDestroyed()) w.hide();
  });
  main.on('show', () => {
    for (const [kind, w] of detached)
      if (paneModel.value.panes[kind] === 'detached' && !w.isDestroyed()) w.show();
    publishPanes();
  });
  main.webContents.on('did-finish-load', () =>
    console.info(
      'FlowGate: main window rendered; sandbox enabled; native platform',
      app.commandLine.getSwitchValue('ozone-platform') || 'default',
    ),
  );
  main.webContents.on('render-process-gone', (_event, details) =>
    console.error('FlowGate: renderer exited', JSON.stringify(details)),
  );
  app.on('child-process-gone', (_event, details) =>
    console.error('FlowGate: child process exited', JSON.stringify(details)),
  );
  main.on('resize', () => {
    const [w, h] = main.getSize();
    saved.width = w;
    saved.height = h;
    persist();
  });
  background = new Background(
    main,
    windows,
    () => backend.view(),
    showMain,
    (ref) => void review(ref),
    () => app.quit(),
    openFromTray,
    () => notifyForAutomaticPrompt,
    () => {
      // Return the interactive request to Pending while the user reviews Quit.
      // No request is dismissed or decided. Passive presentation can resume on cancel.
      if (prompt && !prompt.isDestroyed() && !promptIdle) {
        promptIdle = true;
        promptPointerDown = false;
        pressedPromptKeys.clear();
        rendererPromptKeys.clear();
        hidePrompt(prompt);
      }
    },
    process.argv.includes('--background-login') && !launchRequested,
  );
  main.on('hide', () => {
    for (const w of detached.values()) if (!w.isDestroyed()) w.hide();
  });
  main.on('show', () => {
    for (const w of detached.values()) if (!w.isDestroyed()) w.showInactive();
  });
  main.on('close', (e) => {
    if (quitting) return;
    e.preventDefault();
    void sessionExit.close(() => {
      if (quitting || main.isDestroyed()) return;
      if (saved.ui?.keepInTray === true && background.available()) {
        main.hide();
      } else void background.requestQuit();
    });
  });
  main.on('closed', () => app.quit());
  backend.start(activityVisible());
  temporaryUDP.start();
  // Never inhibit shutdown or route it through tray/interactive Quit handling.
  powerMonitor.on('shutdown', () => sessionExit.shutdown());
});
app.on('before-quit', () => {
  quitting = true;
  temporaryUDP?.stop();
  background?.close();
  backend?.stop();
  evaluation?.close();
});
app.on('window-all-closed', () => app.quit());
process.on('SIGTERM', () => app.quit());
process.on('SIGINT', () => app.quit());
