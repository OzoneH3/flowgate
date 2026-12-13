// Read-only DOM projection and trusted Chromium keyboard dispatch.
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

// Keep placement diagnostics even when Chromium is noisy. Only stderr can
// supply the loopback debugger address, including across chunk boundaries.
export function captureOutput(child) {
  let stdout = '', stderr = '', address = '';
  child.stdout.setEncoding('utf8').on('data', chunk => {
    stdout = (stdout + chunk).slice(-32768);
  });
  child.stderr.setEncoding('utf8').on('data', chunk => {
    const text = stderr + chunk;
    address ||= text.match(/DevTools listening on ws:\/\/(127\.0\.0\.1:\d+)\//)?.[1] ?? '';
    stderr = text.slice(-32768);
  });
  return {
    address: () => address,
    log: () => '[stdout]\n' + stdout + '\n[stderr]\n' + stderr,
  };
}

// Wait only for discovery to finish. Each desktop's actual route must still
// be captured and compared, including fallback and unavailable states.
export function backgroundReady() {
  const status = document.querySelector('#backgroundStatus')?.textContent?.trim();
  const help = document.querySelector('#keepInTrayHelp')?.textContent?.trim();
  return Boolean(status && help && !status.includes('Checking how this desktop presents permission requests.') &&
    help !== 'Checking desktop tray availability.');
}

export async function until(check, message, timeout = 5000) {
  const end = Date.now() + timeout;
  do {
    const result = await check();
    if (result) return result;
    await pause(100);
  } while (Date.now() < end);
  throw Error(message);
}

class Connection {
  #next = 0;
  #pending = new Map();
  constructor(socket) {
    this.socket = socket;
    socket.addEventListener('message', event => {
      const message = JSON.parse(event.data);
      const waiting = this.#pending.get(message.id);
      if (waiting) {
        this.#pending.delete(message.id);
        waiting.resolve(message);
      }
    });
    socket.addEventListener('close', () => {
      for (const waiting of this.#pending.values()) waiting.reject(Error('Renderer connection closed'));
      this.#pending.clear();
    });
  }
  static async open(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => { socket.close(); reject(Error('DevTools connection timed out')); }, 5000);
      socket.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
      socket.addEventListener('error', () => { clearTimeout(timer); reject(Error('DevTools connection failed')); }, { once: true });
    });
    return new Connection(socket);
  }
  async send(method, params = {}) {
    const id = ++this.#next;
    const message = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        reject(Error(method + ' timed out'));
      }, 6500);
      this.#pending.set(id, {
        resolve: data => { clearTimeout(timer); resolve(data); },
        reject: error => { clearTimeout(timer); reject(error); },
      });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
    if (message.error) throw Error(method + ': ' + message.error.message);
    return message.result;
  }
  close() { this.socket.close(); }
}

export function matchesWindow(raw, window) {
  let url;
  try { url = new URL(raw); } catch { return false; }
  return url.protocol === 'flowgate:' && url.host === 'app' && !url.username && !url.password &&
    matchesDocument(url, window);
}

function matchesDocument(url, { document, query = {} }) {
  return url.pathname === '/' + document && Object.entries(query).every(([key, value]) =>
    url.searchParams.get(key) === value);
}

export async function renderer(endpoint, window) {
  const target = await until(async () => {
    const pages = await fetch(endpoint + '/json/list', { signal: AbortSignal.timeout(2000) }).then(r => r.json());
    const matches = pages.filter(page => page.type === 'page' && matchesWindow(page.url, window));
    if (matches.length > 1) throw Error('Ambiguous renderer identity ' + JSON.stringify(window));
    return matches[0];
  }, 'Window missing ' + JSON.stringify(window));
  return new Page(await Connection.open(target.webSocketDebuggerUrl), window);
}

const keyCodes = {
  Enter: 13, ' ': 32, Tab: 9, Escape: 27, ArrowUp: 38, ArrowDown: 40,
  ArrowLeft: 37, ArrowRight: 39, Home: 36, End: 35, Backspace: 8,
  PageUp: 33, PageDown: 34,
};
class Page {
  constructor(cdp, identity) { this.cdp = cdp; this.identity = identity; }
  async run(fn, args = [], byValue = true) {
    const result = await this.cdp.send('Runtime.evaluate', {
      expression: '(' + fn.toString() + ')(...' + JSON.stringify(args) + ')',
      returnByValue: byValue, awaitPromise: true,
    });
    if (result.exceptionDetails) throw Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text);
    return byValue ? result.result.value : result.result.objectId;
  }
  async assertIdentity() {
    const url = await this.run(() => location.href);
    if (!matchesWindow(url, this.identity))
      throw Error('Renderer changed before the requested action ' + JSON.stringify(this.identity));
  }
  async key(key, modifiers = 0, closesWindow = false) {
    await this.assertIdentity();
    const punctuation = { '.': ['Period', 190], ':': ['Semicolon', 186], '-': ['Minus', 189], '/': ['Slash', 191] };
    const keyCode = keyCodes[key] ?? punctuation[key]?.[1] ?? key.toUpperCase().charCodeAt(0);
    const code = key === ' ' ? 'Space' : /^[a-z]$/i.test(key) ? 'Key' + key.toUpperCase()
      : /^\d$/.test(key) ? 'Digit' + key : punctuation[key]?.[0] ?? key;
    const base = { key, code, windowsVirtualKeyCode: keyCode, nativeVirtualKeyCode: keyCode, modifiers };
    const text = !modifiers && (key === 'Enter' ? '\r' : key.length === 1 ? key : '');
    try {
      await this.cdp.send('Input.dispatchKeyEvent', { ...base, type: text ? 'keyDown' : 'rawKeyDown', ...(text ? { text } : {}) });
      await this.cdp.send('Input.dispatchKeyEvent', { ...base, type: 'keyUp' });
    } catch (error) {
      if (!closesWindow || this.cdp.socket.readyState !== WebSocket.CLOSED) throw error;
    }
  }
  async locate(locator) {
    return this.run(({ selector, text }) =>
      [...document.querySelectorAll(selector)].filter(e => {
        if (!e.checkVisibility({ checkVisibilityCSS: true, contentVisibilityAuto: false }) ||
            e.closest('[hidden],[inert]') || e.matches(':disabled') || e.getAttribute('aria-disabled') === 'true') return false;
        return text === undefined || (e.innerText ?? '').trim().replace(/\s+/g, ' ') === text;
      }).length, [locator]);
  }
  async focus(locator) {
    await this.assertIdentity();
    await this.cdp.send('Page.bringToFront');
    await until(async () => {
      const count = await this.locate(locator);
      if (count > 1) throw Error('Ambiguous control ' + JSON.stringify(locator));
      return count === 1;
    }, 'Control missing ' + JSON.stringify(locator));
    const objectId = await this.run(({ selector, text }) =>
      [...document.querySelectorAll(selector)].find(e =>
        e.checkVisibility({ checkVisibilityCSS: true, contentVisibilityAuto: false }) &&
        !e.closest('[hidden],[inert]') &&
        (text === undefined || (e.innerText ?? '').trim().replace(/\s+/g, ' ') === text)), [locator], false);
    try {
      await this.cdp.send('DOM.focus', { objectId });
      await until(async () => {
        const { result } = await this.cdp.send('Runtime.callFunctionOn', {
          objectId,
          functionDeclaration: 'function () { return this === document.activeElement && document.hasFocus() && !this.matches(":disabled") && this.getAttribute("aria-disabled") !== "true"; }',
          returnByValue: true,
        });
        return result.value;
      }, 'Control could not receive keyboard focus ' + JSON.stringify(locator), 2000);
    } finally {
      await this.cdp.send('Runtime.releaseObject', { objectId });
    }
  }
  async tabTo(locator) {
    await this.assertIdentity();
    await this.cdp.send('Page.bringToFront');
    const route = [];
    for (let i = 0; i <= 80; i++) {
      const focus = await this.run(({ selector, text }) => {
        const e = document.activeElement;
        if (!e) return {};
        const inside = e.matches(selector) && (text === undefined ||
          (e.innerText ?? '').trim().replace(/\s+/g, ' ') === text);
        return { matched: document.hasFocus() && inside && !e.matches(':disabled') &&
          e.getAttribute('aria-disabled') !== 'true', id: e.id || e.dataset.id || e.localName };
      }, [locator]);
      route.push(focus.id);
      if (focus.matched) return route;
      if (i < 80) await this.key('Tab');
    }
    throw Error('Keyboard Tab route did not focus ' + JSON.stringify(locator) + ' via ' + route.join(', '));
  }
  async verify(assertion) {
    return this.run(({ selector, text, contains, attr, value, enabled, count = 1 }) => {
      const matches = [...document.querySelectorAll(selector)].filter(e => {
        if (!e.checkVisibility({ checkVisibilityCSS: true, contentVisibilityAuto: false }) || e.closest('[hidden],[inert]')) return false;
        const displayed = (e.innerText ?? '').trim().replace(/\s+/g, ' ');
        return (text === undefined || displayed === text)
          && (contains === undefined || displayed.includes(contains))
          && (attr === undefined || Object.entries(attr).every(([name, expected]) => e.getAttribute(name) === expected))
          && (value === undefined || e.value === value)
          && (enabled === undefined || (!e.matches(':disabled') && e.getAttribute('aria-disabled') !== 'true') === enabled);
      });
      return matches.length === count;
    }, [assertion]);
  }
  async watchUdpBadge() {
    await this.run(() => {
      const badge = document.getElementById('extendedBadge');
      if (!badge) throw Error('Missing UDP badge');
      const updates = window.inventoryUdpBadgeUpdates = [];
      const read = (event) => {
        const text = badge.innerText, accessibleName = badge.getAttribute('aria-label');
        const prior = updates.at(-1);
        if (prior?.text !== text || prior?.accessibleName !== accessibleName)
          updates.push({ event, atMs: Date.now(), text, accessibleName });
      };
      read('initial');
      new MutationObserver(() => read('update')).observe(badge, {
        attributes: true, attributeFilter: ['aria-label'], childList: true, characterData: true, subtree: true,
      });
    });
  }
  async watchTooltip(anchorId) {
    await this.run((id) => {
      const probe = new AbortController(), events = [];
      const anchor = () => document.getElementById(id);
      const tip = () => document.getElementById('flowgateTooltip');
      const identify = (element) => element?.id || element?.localName || null;
      let lastAnchorId = null;
      const record = (event, details = {}) => {
        const open = tip()?.matches(':popover-open') ?? false;
        const owner = [...document.querySelectorAll('[aria-describedby]')]
          .find(element => element.getAttribute('aria-describedby').split(/\s+/).includes('flowgateTooltip'));
        if (owner) lastAnchorId = identify(owner);
        events.push({
          atMs: Date.now(), event, windowX: window.screenX, windowY: window.screenY,
          focus: identify(document.activeElement),
          anchor: identify(owner), previousAnchor: lastAnchorId, open,
          tooltipText: open ? tip().innerText : null,
          ariaDescribedBy: anchor()?.getAttribute('aria-describedby') ?? null, ...details,
        });
      };
      const options = { capture: true, signal: probe.signal };
      // A compositor can deliver an older movement after keyboard focus, or
      // change the window origin underneath the pointer. Retain the renderer
      // clock and both coordinate systems for these keyboard-only journeys.
      let moves = 0;
      for (const kind of ['focusin', 'focusout', 'pointerover', 'pointerout', 'pointermove', 'pointerdown', 'wheel', 'scroll'])
        document.addEventListener(kind, event => {
          if (kind === 'pointermove' && ++moves > 32) return;
          record(kind, {
            target: identify(event.target), related: identify(event.relatedTarget),
            timeStamp: event.timeStamp, isTrusted: event.isTrusted,
            ...(event instanceof PointerEvent ? {
              pointerType: event.pointerType, pointerId: event.pointerId,
              clientX: event.clientX, clientY: event.clientY, screenX: event.screenX, screenY: event.screenY,
              movementX: event.movementX, movementY: event.movementY,
            } : {}),
          });
        }, options);
      for (const kind of ['blur', 'resize'])
        window.addEventListener(kind, (event) => {
          if (event.target === window) record(kind);
        }, { signal: probe.signal });
      document.addEventListener('keydown', event => record('keydown', {
        target: identify(event.target), key: event.key, timeStamp: event.timeStamp, isTrusted: event.isTrusted,
      }), options);
      document.addEventListener('beforetoggle', event => {
        if (event.target === tip())
          record(event.newState === 'open' ? 'tooltip-open' : 'tooltip-dismiss', {
            open: event.newState === 'open',
            tooltipText: event.newState === 'open' ? tip().textContent : null,
          });
      }, options);
      record('start');
      window.finishInventoryTooltip = () => {
        record('capture');
        probe.abort();
        delete window.finishInventoryTooltip;
        return { anchorId: id, events, omittedMoves: Math.max(0, moves - 32) };
      };
    }, [anchorId]);
  }
  async capture(root, observe, waitForClock = false) {
    await this.assertIdentity();
    if (!await this.verify({ selector: root })) throw Error('Capture root is not displayed: ' + root);
    return readProjectedControls(this.cdp, root, observe, waitForClock);
  }
  close() { this.cdp.close(); }
}

// A result is timestamped on the client's projected server clock. Observe
// the first publication carrying it, without requesting another snapshot.
export function watchPermissionResult() {
  let first;
  const unsubscribe = window.flowgate.subscribe(({ publication, control }) => {
    if (first || !control.permissionResults?.length) return;
    const { id, eventId, generation, at, severity, text } = control.permissionResults[0];
    first = { id, eventId, generation, at, severity, text, publication,
      serverNow: control.serverNow, observedAtMs: Date.now(), currentGeneration: control.generation };
  });
  window.finishInventoryResult = (root, visible, clean) => {
    unsubscribe();
    delete window.finishInventoryResult;
    if (!root) return;
    const rows = [...root.querySelectorAll('#permissionResultRows li[data-result-id]')].filter(visible);
    const time = rows[0]?.querySelector('.result-time');
    const label = rows[0]?.querySelector('.result-text');
    if (rows.length !== 1 || !time || !label || !visible(time) || !visible(label) || !first)
      throw Error('Missing or ambiguous permission result');
    const { currentGeneration, ...clock } = first;
    const row = { id: rows[0].dataset.resultId, eventId: rows[0].dataset.event,
      time: clean(time.innerText), text: clean(label.innerText) };
    if (!row.time || row.id !== clock.id || row.eventId !== clock.eventId || row.text !== clock.text ||
        currentGeneration !== clock.generation || !Number.isFinite(clock.at) || !Number.isFinite(clock.serverNow) ||
        !Number.isSafeInteger(clock.publication) || clock.publication < 1)
      throw Error('Permission result differs from the client publication');
    return { ...clock, row };
  };
}

// A label can straddle a second boundary while the renderer waits for its
// next update. Verify it against the frame used by the selected card.
export function verifyRequestClock(observation, requireBoundary = false) {
  const { requestClock: clock, requestTimerAtStart: start, requestTimerAtEnd: end } = observation;
  if (!clock || !start || !end || typeof clock.eventId !== 'string' || !clock.eventId ||
      typeof clock.generation !== 'string' || !clock.generation || typeof clock.deadline !== 'string' ||
      !['state', 'clock'].includes(clock.source) ||
      !Number.isSafeInteger(clock.publication) || clock.publication < 1 ||
      !Number.isSafeInteger(clock.observedAtMs) || !Number.isSafeInteger(observation.projectionStartedAtMs) ||
      clock.observedAtMs > observation.projectionStartedAtMs ||
      observation.projectionStartedAtMs - clock.observedAtMs > 250 ||
      !Number.isFinite(clock.serverNow) || !Number.isFinite(clock.remainingMs) || clock.remainingMs <= 0 ||
      Date.parse(clock.deadline) - clock.serverNow !== clock.remainingMs ||
      [start, end].some(t => t.eventId !== clock.eventId || t.selectedId !== clock.eventId ||
        t.text !== Math.ceil(clock.remainingMs / 1000) + ' s left'))
    throw Error('Selected countdown differs from the rendered request clock');
  const before = observation.requestClockBoundary;
  if (requireBoundary && (!before || before.eventId !== clock.eventId ||
      before.generation !== clock.generation || before.deadline !== clock.deadline ||
      !Number.isSafeInteger(before.publication) || before.publication < 1 || before.publication >= clock.publication ||
      !Number.isSafeInteger(before.startedAtMs) || !Number.isSafeInteger(before.observedAtMs) ||
      before.observedAtMs > before.startedAtMs || before.startedAtMs > clock.observedAtMs ||
      observation.projectionStartedAtMs - before.startedAtMs > 1000))
    throw Error('Selected countdown did not advance on the same request');
}

// A newer list can be in flight while an earlier clock reaches the DOM.
// Match the exact reply the client used, even if server timestamps tie.
export function verifyRequestClockAnchor(clock, calls) {
  const { anchor } = clock;
  if (typeof anchor?.serverTime !== 'string' || typeof anchor.snapshotRevision !== 'string' ||
      !/^[1-9]\d*$/.test(anchor.snapshotRevision))
    throw Error('Missing primary countdown anchor');
  const matches = calls.filter(c => c.operation === 'list' && c.observer === false &&
    c.generation === clock.generation && c.snapshotRevision === anchor.snapshotRevision);
  const primary = matches[0];
  const time = Date.parse(anchor.serverTime);
  if (matches.length !== 1 || primary.serverTime !== anchor.serverTime ||
      !Number.isSafeInteger(primary.receivedAtMs) || !Number.isFinite(time) ||
      time > primary.receivedAtMs || primary.receivedAtMs > clock.observedAtMs || time > clock.serverNow ||
      !primary.events?.some(e => e.id === clock.eventId && e.deadline === clock.deadline && e.state === 'awaiting-decision'))
    throw Error('Selected countdown anchor does not match a primary list');
}

// Start a single projection on the next real update, in the renderer task
// that published it. Native window checks can otherwise end between ticks.
export function projectOnRequestClock(project) {
  const details = document.querySelector('#requestDetails');
  const read = () => {
    const clock = JSON.parse(details?.querySelector('#requestStatusLine')?.dataset.requestClock ?? 'null');
    const rows = document.querySelectorAll('#requestRows tr[aria-selected="true"]');
    if (!clock?.eventId || details.dataset.eventId !== clock.eventId ||
        rows.length !== 1 || rows[0].dataset.id !== clock.eventId ||
        !Number.isSafeInteger(clock.publication) || clock.publication < 1)
      throw Error('Missing selected request clock');
    return clock;
  };
  const startedAtMs = Date.now();
  const { eventId, generation, deadline, publication, observedAtMs } = read();
  return new Promise((resolve, reject) => {
    const stop = () => { observer.disconnect(); clearTimeout(timer); };
    const observer = new MutationObserver(() => {
      try {
        const next = read();
        if (next.eventId !== eventId || next.generation !== generation || next.deadline !== deadline ||
            next.publication < publication || next.observedAtMs < observedAtMs)
          throw Error('Selected request changed while waiting for the countdown');
        if (next.publication === publication) return;
        stop();
        const snapshot = project();
        snapshot.observation.requestClockBoundary = { startedAtMs, eventId, generation, deadline, publication, observedAtMs };
        resolve(snapshot);
      } catch (error) {
        stop();
        reject(error);
      }
    });
    const timer = setTimeout(() => {
      stop();
      reject(Error('Selected request countdown stopped updating'));
    }, 1000);
    observer.observe(details, { subtree: true, attributes: true, attributeFilter: ['data-request-clock', 'data-event-id'] });
  });
}

export async function readProjectedControls(cdp, selector, observe, waitForClock = false) {
  const ruleEditorReads = [];
  const maxAttempts = 3;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const { controls, observation, editorRead } = await readProjection(cdp, selector, Boolean(observe), ruleEditorReads.length > 0, waitForClock);
    if (editorRead) ruleEditorReads.push({ attempt, ...editorRead });
    const evidence = ruleEditorReads.length ? { ...observation, ruleEditorReads } : observation;
    if (!editorRead?.retryReason) {
      observe?.(evidence);
      return controls;
    }
    if (attempt === maxAttempts) {
      observe?.({ ...evidence, unstable: true });
      const error = new Error(`Unstable Rules editor capture after ${maxAttempts} attempts: ${editorRead.retryReason}`);
      error.code = 'UNSTABLE_RULE_EDITOR';
      throw error;
    }
  }
}

async function readProjection(cdp, selector, observe, trackRuleEditor, waitForClock) {
  // Capture the elements and their displayed state in one renderer evaluation.
  // An ordinal in a separately read DOM tree can point to a different element
  // when a sibling is inserted or removed between protocol calls.
  const objectGroup = 'flowgate-control-capture';
  const project = '(' + projectDOM.toString() + ')(' + JSON.stringify(selector) + ', ' +
    ruleEditorSnapshot.toString() + ', ' + trackRuleEditor + ')';
  const { result, exceptionDetails } = await cdp.send('Runtime.evaluate', {
    expression: waitForClock ? '(' + projectOnRequestClock.toString() + ')(() => ' + project + ')' : project,
    awaitPromise: waitForClock, objectGroup,
  });
  try {
    if (exceptionDetails) throw Error(exceptionDetails.exception?.description || exceptionDetails.text);
    if (!result.objectId) throw Error('Could not project ' + selector);
    const { result: properties } = await cdp.send('Runtime.getProperties', {
      objectId: result.objectId, ownProperties: true,
    });
    const property = name => properties.find(entry => entry.name === name)?.value?.objectId;
    const read = async name => (await cdp.send('Runtime.callFunctionOn', {
      objectId: property(name), functionDeclaration: 'function () { return this; }', returnByValue: true,
    })).result.value;
    const observation = observe ? await read('observation') : undefined;
    const { result: projected } = await cdp.send('Runtime.callFunctionOn', {
      objectId: property('controls'), functionDeclaration: 'function () { return this; }', returnByValue: true,
    });
    const { result: references } = await cdp.send('Runtime.getProperties', {
      objectId: property('elements'), ownProperties: true,
    });
    const handles = new Map(references.map(ref => [ref.name, ref.value?.objectId]));
    const controls = projected.value;
    const backendIds = await Promise.all(controls.map(async (_, index) => {
      const objectId = handles.get(String(index));
      if (!objectId) throw Error('Projected DOM control has no element reference');
      const { node } = await cdp.send('DOM.describeNode', { objectId });
      return node.backendNodeId;
    }));
    const projectedEditor = property('ruleEditor') ? await read('ruleEditor') : null;
    const snapshotEditor = async () => (await cdp.send('Runtime.evaluate', {
      expression: '(' + ruleEditorSnapshot.toString() + ')()', returnByValue: true,
    })).result.value;
    const beforeAX = projectedEditor && await snapshotEditor();
    const { nodes } = await cdp.send('Accessibility.getFullAXTree');
    const afterAX = projectedEditor && await snapshotEditor();
    let editorRead;
    if (projectedEditor) {
      const changes = Object.keys(projectedEditor.state ?? {}).filter(field => {
        const expected = JSON.stringify(projectedEditor.state[field]);
        return [beforeAX, afterAX].some(read => JSON.stringify(read.state?.[field]) !== expected);
      });
      editorRead = { projected: projectedEditor, beforeAX, afterAX,
        retryReason: !projectedEditor.state ? 'Rules editor is no longer open'
          : changes.length ? 'Rules editor changed during capture: ' + changes.join(', ') : null };
      if (editorRead.retryReason) return { observation, editorRead };
    }
    const names = new Map(nodes.filter(node => !node.ignored && node.backendDOMNodeId)
      .map(node => [node.backendDOMNodeId, { name: node.name?.value, role: node.role?.value }]));
    const resolved = controls.map((control, index) => {
      const ax = names.get(backendIds[index]);
      if (ax?.name && ax.name !== control.text) control.accessibleName = ax.name;
      if (ax?.role && !['generic', 'none', 'presentation'].includes(ax.role)) control.role = ax.role;
      return control;
    });
    return { controls: resolved, observation, editorRead };
  } finally {
    await cdp.send('Runtime.releaseObjectGroup', { objectGroup });
  }
}

// Read the editor phase without sampling the countdown or relying on the AX name.
function ruleEditorSnapshot(root = document) {
  const atMs = Date.now();
  const editor = document.querySelector('#ruleEditor[open]:not([hidden])');
  if (!editor || !root.contains(editor)) return { atMs, state: null };
  const selected = document.querySelector('#ruleRows tr[aria-selected="true"]');
  const version = [...document.querySelectorAll('#ruleInfo dt')].find(label => label.textContent === 'Edit version');
  const get = id => document.getElementById(id);
  const disclosure = get('editorApplication');
  return { atMs, state: {
    selected: { id: selected?.dataset.id ?? null, version: version?.nextElementSibling?.textContent ?? null },
    draft: [...editor.querySelectorAll('input, select')].map(control =>
      [control.id, control.type === 'checkbox' ? control.checked : control.value, control.disabled]),
    preview: { scope: get('scopeSummary')?.innerText, backend: get('rulePreview')?.textContent,
      feedback: get('editorFeedback')?.innerText, saveDisabled: get('saveRule')?.disabled },
    disclosure: { text: disclosure?.innerText, open: disclosure?.parentElement.open,
      identity: get('editorIdentity')?.textContent },
  } };
}

function projectDOM(selector, snapshotEditor, trackRuleEditor) {
  const projectionStartedAtMs = Date.now();
  const root = document.querySelector(selector);
  const supported = new Set(['main', 'aside', 'header', 'footer', 'section', 'nav', 'dialog',
    'details', 'summary', 'fieldset', 'legend', 'button', 'a', 'input', 'textarea',
    'select', 'output', 'table', 'caption', 'thead', 'tbody', 'tr', 'th', 'td',
    'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ol', 'ul', 'li', 'dl', 'dt', 'dd', 'pre', 'label',
    'meter', 'progress']);
  const panels = new Set(['main', 'aside', 'header', 'footer', 'section', 'nav', 'dialog', 'fieldset',
    'details', 'table', 'thead', 'tbody', 'tr', 'ol', 'ul', 'dl']);
  const roleFor = {
    input: 'textbox', select: 'combobox', textarea: 'textbox', a: 'link', p: 'paragraph',
    summary: 'disclosure', tr: 'row', td: 'cell', th: 'columnheader', dl: 'descriptionList',
    dt: 'term', dd: 'definition', aside: 'complementary', nav: 'navigation', li: 'listitem',
    ul: 'list', ol: 'list', section: 'region', header: 'banner', footer: 'contentinfo',
  };
  const clean = s => s?.replace(/\s+/g, ' ').trim() || '';
  const ids = new Set();
  const mapped = new Map();
  const counters = new Map();
  const controls = [], elements = [];
  const visible = e => {
    if (e.closest('[hidden],script,style,template,option,svg')) return false;
    for (let p = e; p; p = p.parentElement) {
      if (p.localName === 'details' && !p.open && e !== p) {
        const summary = [...p.children].find(child => child.localName === 'summary');
        if (!summary?.contains(e)) return false;
      }
      const css = getComputedStyle(p);
      if (css.display === 'none' || css.visibility === 'hidden' || css.visibility === 'collapse' || css.contentVisibility === 'hidden') return false;
    }
    return true;
  };
  // The synchronous walk blocks renderer ticks. Record the displayed timer
  // and its owner on both sides, before the asynchronous accessibility read.
  const requestTimer = () => {
    const details = document.querySelector('#requestDetails');
    const line = details?.querySelector('#requestStatusLine');
    if (!details?.dataset.eventId || !line || !root.contains(line) || !visible(line)) return null;
    const rows = document.querySelectorAll('#requestRows tr[aria-selected="true"]');
    return { clock: line.dataset?.requestClock, card: {
      eventId: details.dataset.eventId,
      selectedId: rows.length === 1 ? rows[0].dataset.id ?? null : null,
      text: clean(line.innerText),
    } };
  };
  const startTimer = requestTimer();
  for (const e of [root, ...root.querySelectorAll('*')]) {
    if (!visible(e)) continue;
    const tag = e.localName;
    const native = supported.has(tag);
    const direct = clean([...e.childNodes].filter(n => n.nodeType === Node.TEXT_NODE).map(n => n.textContent).join(' '));
    const explicit = e.getAttribute('role');
    const panel = panels.has(tag) || ['dialog', 'menu', 'menuitem', 'region', 'tabpanel', 'group', 'treegrid', 'list'].includes(explicit);
    if (!native && !explicit && !direct && !e.id && e !== root) continue;
    if (!native && !explicit && e.closest('button, label, summary, p, td, dd, dt, h1, h2, h3, h4, h5, h6')) continue;
    let parent = e.parentElement;
    while (parent && !mapped.has(parent)) parent = parent.parentElement;
    const parentId = mapped.get(parent) ?? null;
    const stable = e.id || e.dataset.id || e.dataset.field || e.dataset.pane || e.dataset.undock || e.dataset.configuredLimit || e.dataset.focus || e.dataset.direction || e.dataset.limitDirection || e.dataset.series;
    const slot = parentId ? parentId + '/' : '';
    const role = explicit || roleFor[tag] || (/^h[1-6]$/.test(tag) ? 'heading' : native ? tag : direct ? 'text' : 'group');
    const basis = e.id || (stable ? slot + tag + ':' + encodeURIComponent(stable) : slot + role);
    const sequence = (counters.get(basis) ?? 0) + 1;
    counters.set(basis, sequence);
    let id = sequence === 1 ? basis : basis + '#' + sequence;
    while (ids.has(id)) id += '#';
    ids.add(id);
    if (panel || e === root) mapped.set(e, id);
    const text = tag === 'select' ? clean(e.selectedOptions[0]?.label)
      : tag === 'input' ? (['checkbox', 'radio', 'range'].includes(e.type) ? '' : clean(e.value || e.placeholder))
        : tag === 'textarea' ? clean(e.value || e.placeholder)
          : panel ? direct
            : [...e.children].some(child => child.matches('button,input,select,a,summary')) ? direct
              : clean(e.innerText ?? direct);
    const control = { id, parentId, role, text };
    if (['select', 'input', 'textarea', 'output', 'meter', 'progress'].includes(tag) &&
        !['checkbox', 'radio'].includes(e.type)) control.value = e.type === 'password' ? null : e.value;
    if (e.type === 'password') control.text = '';
    if (e.matches('button,input,select,textarea,summary,a[href],[role^="menuitem"],[role=button]') || e.hasAttribute('aria-disabled'))
      control.enabled = !e.matches(':disabled') && e.getAttribute('aria-disabled') !== 'true' && !e.closest('[inert]');
    if (e.matches('input[type=checkbox], input[type=radio]')) control.checked = e.indeterminate ? 'mixed' : e.checked;
    for (const [attribute, key] of [['aria-checked', 'checked'], ['aria-expanded', 'expanded'], ['aria-selected', 'selected'], ['aria-pressed', 'checked']]) {
      const value = e.getAttribute(attribute);
      if (value !== null) control[key] = value === 'mixed' && key === 'checked' ? 'mixed' : value === 'true';
    }
    if (tag === 'details') control.expanded = e.open;
    if (tag === 'summary' && e.parentElement.localName === 'details') control.expanded = e.parentElement.open;
    controls.push(control);
    elements.push(e);
  }
  const active = document.activeElement;
  const localNetwork = document.querySelector('#rows tr[data-id="network:local"]');
  const tooltip = document.querySelector('#flowgateTooltip:popover-open');
  const tooltipTargets = Object.fromEntries(
    ['firewallMenuStatus', 'extendedBadge', 'allowForAWhile', 'expand'].flatMap(id => {
      const element = document.getElementById(id);
      if (!element || !visible(element)) return [];
      const ariaDescribedBy = element.getAttribute('aria-describedby');
      return [[id, {
        focused: element === active && document.hasFocus(),
        focusVisible: element.matches(':focus-visible'),
        hovered: element.matches(':hover'),
        ariaDescribedBy,
        describesTooltip: (ariaDescribedBy || '').split(/\s+/).includes('flowgateTooltip'),
      }]];
    }),
  );
  const observation = {
    projectionStartedAtMs,
    requestTimerAtStart: startTimer?.card ?? null,
    renderedAtMs: Date.now(),
    documentFocused: document.hasFocus(),
    visibility: document.visibilityState,
    focusedControlId: controls[elements.indexOf(active)]?.id ?? active?.id ?? null,
    localNetworkFocusWithin: localNetwork?.matches(':focus-within') ?? null,
    localNetworkHovered: localNetwork?.matches(':hover') ?? null,
    tooltipText: tooltip ? clean(tooltip.innerText) : null,
    tooltipTargets,
    tooltipTransition: window.finishInventoryTooltip?.(),
  };
  const ruleEditor = snapshotEditor(root);
  if (window.finishInventoryResult)
    observation.permissionResultClock = window.finishInventoryResult(root, visible, clean);
  const endTimer = requestTimer();
  observation.requestTimerAtEnd = endTimer?.card ?? null;
  if (startTimer?.clock && startTimer.clock === endTimer?.clock)
    observation.requestClock = JSON.parse(startTimer.clock);
  observation.projectionFinishedAtMs = Date.now();
  return { controls, elements, observation,
    ruleEditor: ruleEditor.state || trackRuleEditor || root.id === 'ruleEditor' ? ruleEditor : null };
}

const desktopAccountFields = new Map([
  ['group', ['text', 1]], ['app', ['text', 1]],
  ['rows/tr:overview', ['accessibleName', 3]],
  ['rows/tr:overview/cell', ['accessibleName', 2]],
  ...['rows/tr:overview/button', 'rows/tr:overview/cell#4', 'rows/tr:overview/group']
    .map(id => [id, ['accessibleName', 1]]),
]);

// Preserve every byte outside occurrences of the independently measured account.
// In particular, no fallback accepts a different syntactically valid user@host.
export function bindDesktopAccount(controls, label, requireAll = false) {
  const fields = [];
  const escaped = label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const token = new RegExp('(?<![\\w.@-])' + escaped + '(?![\\w.@-])', 'g');
  const overview = controls.some(control => control.id === 'rows/tr:overview');
  if (!overview && !requireAll) return fields;
  for (const control of controls) {
    const [key, occurrences] = desktopAccountFields.get(control.id) ?? [];
    const displayed = key && control[key];
    if (typeof displayed !== 'string') continue;
    if ([...displayed.matchAll(token)].length !== occurrences) continue;
    fields.push({ id: control.id, field: key, displayed });
  }
  if (requireAll && fields.length !== desktopAccountFields.size)
    throw Error('Desktop account does not match independently measured identity in all seven overview fields');
  for (const { id, field, displayed } of fields) {
    controls.find(control => control.id === id)[field] = displayed.replace(token, '{desktop-user@host}');
  }
  return fields;
}
