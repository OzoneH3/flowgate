import { allRows, type Row } from './model';
import type { Activity } from './protocol';

// Keep only presentation data between observations. These records are never
// passed to the inspector, policy, graph, selection or traffic calculations.
type Label = Pick<Row, 'id' | 'parent' | 'kind' | 'label'>;
const grace = 3000;
const maxMissing = 2048;
export class ActivityDisplay {
  private scope = '';
  private previous: Label[] = [];
  private missing = new Map<string, { label: Label; until: number }>();

  observe(roots: Row[], activity: Activity | undefined, scope: string, now: number) {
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
    for (const id of present) this.missing.delete(id);
    for (const label of this.previous) {
      if (present.has(label.id)) continue;
      this.missing.set(label.id, { label, until: now + grace });
      if (this.missing.size > maxMissing)
        this.missing.delete(this.missing.keys().next().value!);
    }
    this.previous = rows.filter(r => !r.inactive && !r.applicationZone && !r.requestEvent &&
      (r.kind === 'socket' || r.kind === 'process' || r.kind === 'application' || r.kind === 'launch' || r.kind === 'program'))
      .map(({ id, parent, kind, label }) => ({ id, parent, kind, label }));
  }

  project(roots: Row[], now: number) {
    let next = Infinity;
    const retained = new Set<string>();
    const children = new Map<string, Row[]>();
    for (const [id, { label, until }] of this.missing) {
      if (now >= until) {
        this.missing.delete(id);
        continue;
      }
      next = Math.min(next, until);
      if (!label.parent) continue;
      const list = children.get(label.parent) || [];
      list.push({ ...label, children: [], rows: [] });
      children.set(label.parent, list);
      retained.add(id);
    }
    // Decorate a separate hierarchy for ordering only. An absent parent
    // outside this display context means its entire branch stays hidden.
    const visit = (r: Row): Row => {
      const extra = !r.inactive && children.get(r.id);
      if (!extra && !r.children.length) return r;
      return { ...r, children: [...r.children, ...(extra || [])].map(visit) };
    };
    return { roots: retained.size ? roots.map(visit) : roots, retained, next };
  }
}
