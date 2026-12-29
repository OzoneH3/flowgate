import type { Row } from './model';
import type { ClientState } from './protocol';
import {
  SCOPED_TEMPORARY_CAPABILITY, canRevokeScopedTemporary, scopedTemporaryScope,
  type ScopedTemporaryPermission as Permission,
} from './scoped-temporary';
import { temporaryDuration } from './temporary-review';

export function remainingTime(p: Permission, now: number) {
  const ms = Date.parse(p.expires_at || '') - now;
  if (!(ms > 0)) return '';
  const seconds = Math.ceil(ms / 1000);
  return (seconds >= 60 ? Math.floor(seconds / 60) + ' min ' : '') + seconds % 60 + ' s remaining';
}

// A display association (including a broker, launcher or retained socket)
// cannot identify a permission. The complete inventory is always in Pending.
export function temporaryForRow(p: Permission, row?: Row | null): boolean {
  if (row === undefined) return true;
  if (row?.kind === 'application') return row.children.some(r => r.kind === 'process' && temporaryForRow(p, r));
  if (row?.kind !== 'process' || !row.process) return false;
  const proc = row.process, app = proc.application;
  return proc.uid === p.uid && app.key === p.application && app.revision === p.revision &&
    app.kind === p.kind && app.executable === p.executable && (app.prefix || '') === (p.prefix || '') &&
    (p.identity_scope === 'application' || (proc.pid === p.pid && proc.start_ticks === p.start));
}

function node<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', className = '') {
  const el = document.createElement(tag);
  el.className = className;
  el.textContent = text;
  return el;
}

const ending = new Set<string>();
// A list read replaces the wire object. Retain the outcome for this exact
// permission across reads, including a late list after an acknowledged End.
const outcomes = new Map<string, { ended: boolean; snapshot: Permission; until: number }>();
function rememberEnd(key: string, snapshot: Permission, ended: boolean) {
  outcomes.set(key, { ended, snapshot, until: Date.parse(snapshot.expires_at!) });
  if (outcomes.size > 512) outcomes.delete(outcomes.keys().next().value!);
}
const lists = new WeakMap<HTMLElement, Map<string, ReturnType<typeof entry>>>();

function entry(p: Permission, generation: string) {
  const box = node('div', '', 'fixed-temporary');
  box.dataset.permissionId = p.id;
  box.dataset.action = p.action;
  const label = (p.action === 'allow' ? 'Allow' : 'Block') + ' · ' + (p.application_name || p.executable);
  const scope = scopedTemporaryScope(p);
  const who = p.identity_scope === 'application' ? 'All verified instances and launches'
    : p.wine_execution ? 'Windows PID ' + p.wine_execution.windows_pid : 'Linux PID ' + p.pid;
  const details = node('details');
  const summary = node('summary', label);
  const until = new Date(p.expires_at!).toLocaleString();
  const expires = node('span', 'Expires ' + until);
  details.append(summary, node('p', [p.executable, p.prefix, 'UID ' + p.uid, 'Revision ' + p.revision,
    'Interface ' + p.interface_index + ' · Local ' + p.local_address,
    p.description, 'Ending this permission may leave established connections open.']
    .filter(Boolean).join('\n')), expires);
  const time = node('span');
  time.title = 'Expires ' + until;
  const end = node('button', 'End now', 'end-temporary');
  end.type = 'button';
  end.setAttribute('aria-label', 'End now · ' + [label, who, scope, until].join(' · '));
  box.append(details, node('div', who + ' · ' + scope), time, end);
  const key = JSON.stringify([generation, p.id]);
  let latest = p;
  function update(permission: Permission, now: number, enabled: boolean) {
    latest = permission;
    const date = 'Expires ' + new Date(permission.expires_at!).toLocaleString();
    if (time.title !== date) {
      time.title = expires.textContent = date;
      end.setAttribute('aria-label', 'End now · ' + [label, who, scope, date].join(' · '));
    }
    const outcome = outcomes.get(key);
    const status = ending.has(key) ? 'Ending…' : outcome?.ended ? 'Ended · refreshing'
      : outcome?.snapshot === latest ? 'End unconfirmed · checking status…' : '';
    const text = status || 'Temporary · ' + temporaryDuration(p.duration_seconds) + ' · ' + remainingTime(permission, now);
    const display = outcome && !status ? 'Previous End unconfirmed · Still listed · ' + text : text;
    if (time.textContent !== display) time.textContent = display;
    end.disabled = !enabled || !!status;
  }
  end.onclick = async event => {
    if (end.disabled || !box.isConnected || box.closest('[hidden]') || document.hidden ||
        event.detail > 1 || ending.has(key) || outcomes.get(key)?.ended || outcomes.get(key)?.snapshot === latest) return;
    ending.add(key);
    update(latest, 0, false);
    const feedback = document.getElementById('feedback');
    try {
      const result = await window.flowgate.revokeScopedTemporary({ id: p.id, generation });
      rememberEnd(key, latest, result.phase === 'acknowledged');
      if (feedback) feedback.textContent = result.message;
    } catch {
      rememberEnd(key, latest, false);
      if (feedback) feedback.textContent = 'End permission outcome unknown. Check Temporary decisions.';
    } finally {
      ending.delete(key);
      update(latest, 0, false);
    }
  };
  return { box, update };
}

export function renderTemporary(container: HTMLElement, state: ClientState, now: number, row?: Row | null) {
  const c = state.control;
  for (const [key, result] of outcomes) if (now >= result.until) outcomes.delete(key);
  const visible = c.connected && c.generation && !c.readOnly && c.permissions?.can_decide === true &&
    c.scoped_temporary_capability === SCOPED_TEMPORARY_CAPABILITY &&
    (row === undefined || (state.observation.connected && state.observation.generation === c.generation));
  const inventory = visible ? c.scopedTemporaryPermissions : undefined;
  const previous = lists.get(container) ?? new Map();
  const current = new Map<string, ReturnType<typeof entry>>();
  for (const p of inventory || []) {
    if (!remainingTime(p, now) || !temporaryForRow(p, row)) continue;
    // The projected wall-clock deadline is derived from monotonic remaining
    // time at each read. Neither clock field identifies the permission.
    const { remaining_ms, expires_at, ...target } = p;
    const key = JSON.stringify([c.generation, target]);
    const item = previous.get(key) ?? entry(p, c.generation);
    item.update(p, now, canRevokeScopedTemporary(c, p));
    if (!previous.has(key)) container.append(item.box);
    current.set(key, item);
  }
  for (const [key, item] of previous) if (!current.has(key)) item.box.remove();
  lists.set(container, current);
  const unavailable = visible && !inventory && row === undefined;
  if (unavailable && !container.firstChild) container.append(node('span'));
  if (unavailable) container.firstElementChild!.textContent = c.reconciling || c.scopedTemporaryRefreshing
    ? 'Refreshing temporary permissions…' : 'Temporary permissions unavailable.';
  if (!unavailable && container.firstElementChild?.tagName === 'SPAN') container.firstElementChild.remove();
  container.hidden = !current.size && !unavailable;
  if (row !== undefined) return !container.hidden;
  const ends = document.getElementById('scopedTemporaryEnds')!;
  const history = visible ? [...(c.scopedTemporaryEnds || [])] : [];
  const text = history.map(e => new Date(e.ended_at).toLocaleString() + ' · ' + e.id.slice(0, 8) +
    ' · ' + e.reason.replaceAll('_', ' ')).join('\n');
  if (ends.textContent !== text) ends.textContent = text;
  ends.parentElement!.hidden = !text;
  return !!text || !container.hidden;
}
