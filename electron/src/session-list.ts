import type { Row } from './model';
import type { ClientState, Process } from './protocol';
import { canRevokeProcessSession, PROCESS_SESSION_CAPABILITY, type ProcessSession } from './process-session';

// For incoming traffic the service belongs to the local machine. The address
// selector always controls the remote peer, independent of direction.
export function processSessionScope(session: ProcessSession): string {
  const incoming = session.direction === 'incoming';
  const port = incoming ? 'local port' : 'remote port';
  return [
    (incoming ? 'Incoming ' : 'Outgoing ') + session.protocol.toUpperCase(),
    session.remote_address === '*' ? 'Any remote address' : 'Remote ' + session.remote_address,
    session.service_port ? port + ' ' + session.service_port : 'Any ' + port,
  ].join(' · ');
}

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
  const name = s.application_name || s.executable;
  const label = [s.action === 'allow' ? 'Allow' : 'Block', name, 'PID ' + s.pid,
    processSessionScope(s), 'Until this process exits'].join(' · ');
  const summary = node('summary', '', 'lease-line');
  const fields = node('dl', '', 'connection-fields');
  function field(key: string, value: string) {
    fields.append(node('dt', key), node('dd', value));
  }
  field('Executable', s.executable);
  if (s.prefix) field('Wine prefix', s.prefix);
  field('Process', `PID ${s.pid} · start ${s.start} · UID ${s.uid}`);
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
      const result = await window.flowgate.revokeProcessSession({ generation, id: s.id });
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
    c.process_session_capability === PROCESS_SESSION_CAPABILITY &&
    (row === undefined || (state.observation.connected && state.observation.generation === c.generation));
  const inventory = visible ? c.processSessions : undefined;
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
  const unavailable = visible && !inventory && row === undefined;
  if (unavailable && !container.firstChild) container.append(node('span', 'Process permissions unavailable.'));
  if (!unavailable && container.firstElementChild?.tagName === 'SPAN') container.firstElementChild.remove();
  container.hidden = current.size === 0 && !unavailable;
  return !container.hidden;
}
