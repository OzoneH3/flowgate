import { allRows, socketSelection, type Row } from './model';
import type { Activity } from './protocol';

const grace = 10_000;

function applicationIdentity(row: Row) {
  const a = row.runtimeApplication?.application || row.process?.application;
  const uid = row.runtimeApplication?.uid ?? row.process?.uid;
  if (a?.key && a.revision && uid !== undefined)
    return JSON.stringify([uid, a.key, a.revision, a.prefix]);
}
function processIdentity(row: Row) {
  const p = row.process;
  if (p?.id && p.start_ticks)
    return JSON.stringify([p.id, p.pid, p.start_ticks, p.uid, p.executable, applicationIdentity(row)]);
}
function identity(row: Row, activity: Activity) {
  if (row.kind === 'socket') return socketSelection(row, activity);
  if (row.kind === 'process') return processIdentity(row);
  if (row.kind === 'application' && !row.inactive && !row.applicationZone) return applicationIdentity(row);
}

// Keep only the selected binding and its original process/application path.
// Neither an adjacent row nor a launcher is a replacement for a lost target.
interface Binding { id: string; identity: string }
export class ActivitySelection {
  private target?: Binding;
  private parents: Binding[] = [];
  private until = Infinity;
  get deadline() { return this.until; }
  reset() {
    this.target = undefined;
    this.parents = [];
    this.until = Infinity;
  }
  resolve(id: string, rows: ReadonlyMap<string, Row>, activity: Activity | undefined, now: number, changedFilter = false): string {
    if (this.target?.id !== id) this.reset();
    if (!activity) return id;
    const row = rows.get(id);
    const key = row && identity(row, activity);
    if (this.target && !row) {
      if (!Number.isFinite(this.until)) this.until = now + grace;
      if (!changedFilter && now < this.until && !activity.rows.some(s => s.id === id)) return id;
      const parent = this.parents.find(p => {
        const current = rows.get(p.id);
        return current && identity(current, activity) === p.identity;
      });
      this.reset();
      return this.resolve(parent?.id || 'overview', rows, activity, now);
    }
    if (this.target && this.target.identity !== key) {
      this.reset();
      return 'overview';
    }
    if (!row) return 'overview';
    if (!key) return id;
    this.target = { id, identity: key };
    this.until = Infinity;
    this.parents = [];
    if (row.kind === 'application') return id;
    let parent = row.parent && rows.get(row.parent);
    if (parent && parent.kind === 'process') {
      const process = processIdentity(parent);
      if (process) this.parents.push({ id: parent.id, identity: process });
    }
    const owner = parent && parent.kind === 'process' ? parent : row;
    if (owner !== row) parent = owner.parent && rows.get(owner.parent);
    // A group may contain older revisions. Only the exact application,
    // account and prefix of the selected child qualify for fallback.
    if (parent && parent.kind === 'application') {
      const app = identity(parent, activity);
      if (app && app === applicationIdentity(owner)) this.parents.push({ id: parent.id, identity: app });
    }
    return id;
  }
}

// Keep only presentation data between observations. These records are never
// passed to the inspector, policy, graph, selection or traffic calculations.
type Label = Pick<Row, 'id' | 'parent' | 'kind' | 'label'> & { process?: string };
const maxMissing = 2048;
export class ActivityDisplay {
  private scope = '';
  private previous: Label[] = [];
  private missing = new Map<string, { label: Label; until: number }>();

  observe(roots: Row[], activity: Activity | undefined, scope: string, now: number, selected?: string) {
    if (!activity || scope !== this.scope) {
      this.previous = [];
      this.missing.clear();
      this.scope = scope;
    }
    if (!activity) return;
    const rows = allRows(roots);
    // An ID still present in any part of the census (even filtered, moved
    // or reattributed) supersedes a label. Never revive its old handlers.
    const present = new Set([...rows.map(r => r.id), ...activity.rows.map(s => s.id)]);
    const processes = new Map(rows.filter(r => r.kind === 'process').map(r => [r.id, processIdentity(r)]));
    for (const id of present) this.missing.delete(id);
    for (const label of this.previous) {
      if (present.has(label.id)) continue;
      this.missing.set(label.id, { label, until: now + grace });
    }
    for (const [id, { label, until }] of this.missing)
      if (now >= until || (label.process && label.parent && present.has(label.parent) &&
          processes.get(label.parent) !== label.process)) this.missing.delete(id);
    if (this.missing.size > maxMissing) {
      const pinned = new Set<string>();
      while (selected && !pinned.has(selected) && pinned.size < maxMissing) {
        pinned.add(selected);
        selected = this.missing.get(selected)?.label.parent;
      }
      for (const id of this.missing.keys()) {
        if (this.missing.size <= maxMissing) break;
        if (!pinned.has(id)) this.missing.delete(id);
      }
    }
    this.previous = rows.filter(r => !r.inactive && !r.applicationZone && (!r.requestEvent || r.process || r.rows.length) &&
      (r.kind === 'socket' || r.kind === 'process' || r.kind === 'application' || r.kind === 'launch' ||
       r.kind === 'program' || r.kind === 'shared-program' || r.kind === 'checked-holder' ||
       r.kind === 'wine-opening' || r.kind === 'unidentified' || r.kind === 'kernel-lifecycle'))
      .map(({ id, parent, kind, label }) => ({ id, parent, kind,
        label: kind === 'kernel-lifecycle' ? 'Kernel TCP lifecycle' : label,
        process: parent ? processes.get(parent) : undefined }));
  }

  project(roots: Row[], now: number) {
    let next = Infinity;
    const retained = new Set<string>();
    const children = new Map<string, Row[]>();
    const groups: Row[] = [];
    for (const [id, { label, until }] of this.missing) {
      if (now >= until) {
        this.missing.delete(id);
        continue;
      }
      next = Math.min(next, until);
      // These two observation groups are siblings of Overview. Keep their
      // last connection visible without transferring it to a new owner.
      if (!label.parent && label.kind !== 'unidentified' && label.kind !== 'kernel-lifecycle') continue;
      const list = label.parent ? children.get(label.parent) || [] : groups;
      list.push({ id, label: label.label, parent: label.parent, kind: label.kind, children: [], rows: [] });
      if (label.parent) children.set(label.parent, list);
      retained.add(id);
    }
    // Decorate a separate hierarchy for ordering only. An absent parent
    // outside this display context means its entire branch stays hidden.
    const visit = (r: Row): Row => {
      const extra = !r.inactive && children.get(r.id);
      if (!extra && !r.children.length) return r;
      return { ...r, children: [...r.children, ...(extra || [])].map(visit) };
    };
    return { roots: retained.size ? roots.concat(groups).map(visit) : roots, retained, next };
  }
}
