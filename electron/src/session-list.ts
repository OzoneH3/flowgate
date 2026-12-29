import type { Row } from './model';
import type { ClientState, Process } from './protocol';
import { processSessionScope, canRevokeProcessSession, PROCESS_SESSION_CAPABILITY, WINE_PROCESS_SESSION_CAPABILITY, type ProcessSession } from './process-session';

export { processSessionScope } from './process-session';

function matchesProcess(s: ProcessSession, p: Process | undefined) {
  return p && p.uid === s.uid && p.pid === s.pid && p.start_ticks === s.start &&
    p.application.key === s.application && p.application.revision === s.revision &&
    p.application.executable === s.executable &&
    p.application.kind === s.kind && (p.application.prefix || '') === (s.prefix || '');
}

// Only direct, observed processes. A launch, nested application, socket
// display association or former selection cannot lend an identity.
function matchesRow(s: ProcessSession, row: Row | null) {
  if (row?.kind === 'process') return matchesProcess(s, row.process);
  return row?.kind === 'application' &&
    row.children.some(child => child.kind === 'process' && matchesProcess(s, child.process));
}

function node<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', className = '') {
  const el = document.createElement(tag);
  el.className = className;
  el.textContent = text;
  return el;
}

// Both Pending and App details can show the same permission. A click in one
// must not allow a second submission from the other while the IPC is in flight.
const ending = new Set<string>();
// Clock frames reuse the same inventory. Never let a countdown tick turn
// an uncertain result back into an active permission or a clickable retry.
const retired = new WeakMap<ProcessSession, string>();
const lists = new WeakMap<HTMLElement, Map<string, ReturnType<typeof entry>>>();

function entry(s: ProcessSession, generation: string) {
  const box = node('details', '', 'lease');
  box.dataset.session = s.id;
  box.dataset.action = s.action;
  const name = s.application_name || s.executable;
  const wine = s.lifetime === 'windows-process';
  const owner = wine ? 'Windows PID ' + s.wine_execution!.windows_pid : 'Linux PID ' + s.pid;
  const label = [s.action === 'allow' ? 'Allow' : 'Block', name, owner,
    processSessionScope(s), 'Until this process exits'].join(' · ');
  const summary = node('summary', '', 'lease-line');
  const fields = node('dl', '', 'connection-fields');
  function field(key: string, value: string) {
    fields.append(node('dt', key), node('dd', value));
  }
  field('Executable', s.executable);
  if (s.prefix) field('Wine prefix', s.prefix);
  field('Process', `Linux PID ${s.pid} · start ${s.start} · UID ${s.uid}`);
  if (s.wine_execution) {
    field('Windows process', owner + ' · created ' + s.wine_execution.creation_time);
    field('Wine broker', 'Linux PID ' + s.wine_execution.broker_pid + ' · transport only');
    field('Verified scope', s.description);
  }
  field('Revision', s.revision);
  field('Local address', s.local_address);
  field('Network', `${s.network_zone} · interface ${s.interface_index} · revision ${s.network_revision}`);
  field('Lifetime', 'Ends on process exit or earlier if verification, policy or network changes, or the daemon restarts.');
  field('Effect', 'Saved rules take precedence. Ending this permission may leave established connections open.');
  const end = node('button', 'End now');
  end.type = 'button';
  end.setAttribute('aria-label', 'End now · ' + label);
  box.append(summary, fields, end);
  const key = JSON.stringify([generation, s.id]);
  let latest = s;
  function update(session: ProcessSession, enabled: boolean) {
    latest = session;
    const status = ending.has(key) ? 'Ending…' : retired.get(session);
    const text = (status || 'Active') + ' · ' + label;
    if (summary.textContent !== text) summary.textContent = text;
    end.disabled = !enabled || !!status;
  }
  end.onclick = async event => {
    if (end.disabled || !box.isConnected || !box.open || box.closest('[hidden]') || document.hidden ||
        event.detail > 1 || ending.has(key) || retired.has(latest)) return;
    ending.add(key);
    update(latest, false);
    const feedback = document.getElementById('feedback');
    try {
      const result = await window.flowgate.revokeProcessSession({ generation, id: s.id, ...(wine && { wine: true as const }) });
      retired.set(latest, result.phase === 'acknowledged' ? 'Ended' : 'Checking status…');
      if (feedback) feedback.textContent = result.message;
    } catch {
      retired.set(latest, 'Status unconfirmed');
      if (feedback) feedback.textContent = 'Could not confirm whether the permission ended. Check Temporary decisions.';
    } finally {
      ending.delete(key);
      update(latest, false);
    }
  };
  return { box, update };
}

// Omit the row for Pending. A missing inspector selection must pass null.
export function renderSessions(container: HTMLElement | null, state: ClientState, row?: Row | null): boolean {
  if (!container) return false;
  const c = state.control;
  const visible = c.connected && c.generation && !c.readOnly && c.permissions?.can_decide === true &&
    (c.process_session_capability === PROCESS_SESSION_CAPABILITY ||
      c.wine_process_session_capability === WINE_PROCESS_SESSION_CAPABILITY) &&
    (row === undefined || (state.observation.connected && state.observation.generation === c.generation));
  const native = visible && c.process_session_capability === PROCESS_SESSION_CAPABILITY ? c.processSessions : [];
  const windows = visible && c.wine_process_session_capability === WINE_PROCESS_SESSION_CAPABILITY ? c.wineProcessSessions : [];
  const inventory = [...(native || []), ...(windows || [])];
  const previous = lists.get(container) ?? new Map();
  const current = new Map<string, ReturnType<typeof entry>>();
  for (const s of inventory ?? []) {
    if (row !== undefined && !matchesRow(s, row)) continue;
    const key = JSON.stringify([c.generation, s]);
    const item = previous.get(key) ?? entry(s, c.generation);
    item.update(s, canRevokeProcessSession(c, s));
    if (!previous.has(key)) container.append(item.box);
    current.set(key, item);
  }
  for (const [key, item] of previous) if (!current.has(key)) item.box.remove();
  lists.set(container, current);
  const unavailable = visible && (!native || !windows) && row === undefined;
  if (unavailable && container.firstElementChild?.tagName !== 'SPAN') {
    const warning = node('span', 'Process permissions unavailable.');
    if (container.firstChild) container.prepend(warning);
    else container.append(warning);
  }
  if (!unavailable && container.firstElementChild?.tagName === 'SPAN') container.firstElementChild.remove();
  container.hidden = current.size === 0 && !unavailable;
  return !container.hidden;
}
