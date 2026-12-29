import type { ClientState, ViewEvent } from './protocol';

export const GROUP_BLOCK_CAPABILITY = 'grouped-block-once-v1';
export interface BlockGroupChoice {
  generation: string;
  id: string;
  block_group: string;
  ids: string[];
}
type MemberStatus = 'blocked' | 'expired' | 'unavailable' | 'changed' | 'retry';
interface BlockGroupResult {
  blocked: number;
  skipped: number;
  members: { id: string; status: MemberStatus }[];
}
export interface BlockGroupSubmission {
  phase: 'acknowledged' | 'rejected' | 'unknown';
  message: string;
  result?: BlockGroupResult;
}

const eventId = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{32}$/.test(v);
const token = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{128}$/.test(v);

// Keep a malformed optional offer from breaking ordinary single decisions.
export function blockGroupOffer(group: unknown, count: unknown) {
  return token(group) && typeof count === 'number' && Number.isInteger(count) && count >= 2 && count <= 256
    ? { block_group: group, block_group_count: count } : {};
}

// The daemon alone issues groups. Reject contradictory display evidence even
// if the list claims all members have the same token. Source ports may differ.
function memberScope(e: ViewEvent) {
  const { application: app, owners, reported_wine, visibility_complete, status } = e.attribution;
  if (!app?.key || !app.revision || !visibility_complete || reported_wine || owners.length !== 1 || e.local_peer ||
      (status !== 'directly-associated' && status !== 'corroborated'))
    return;
  const owner = owners[0], f = e.flow;
  if ((f.direction !== 'incoming' && f.direction !== 'outgoing') || (f.protocol !== 'tcp' && f.protocol !== 'udp'))
    return;
  const [source, target] = f.direction === 'outgoing' ? [f.local, f.remote] : [f.remote, f.local];
  if (!(owner.pid > 0) || !owner.start_ticks || !target || !source || source.lastIndexOf(':') < 1)
    return;
  return JSON.stringify([status, app.key, app.revision, app.kind, app.prefix, app.executable, app.runtime,
    owner.uid, owner.pid, owner.start_ticks,
    f.direction, f.protocol, f.family, f.netns, source.slice(0, source.lastIndexOf(':')), target,
    f.network_scope?.zone, f.network_scope?.revision, e.ask_rule]);
}

export function blockGroup(c: ClientState['control'], e: ViewEvent): BlockGroupChoice | undefined {
  if (!c.connected || !c.generation || c.readOnly || c.reconciling || c.permissions?.can_decide !== true ||
      c.block_group_capability !== GROUP_BLOCK_CAPABILITY || !token(e.block_group)) return;
  const members = c.events.filter(x => x.block_group === e.block_group);
  const scope = memberScope(e);
  if (!scope || members.length < 2 || members.length > 256 || members.length !== e.block_group_count ||
      members.some(x => x.block_group_count !== members.length || !eventId(x.id) ||
        x.state !== 'awaiting-decision' || !(x.remainingMs > 0) || x.attempt || x.reviewFailure ||
        !(Date.parse(x.deadline) > (c.serverNow ?? Date.now())) || !x.scope_previews.once ||
        memberScope(x) !== scope)) return;
  const ids = members.map(x => x.id);
  if (new Set(ids).size !== ids.length || !ids.includes(e.id) ||
      new Set(c.events.map(x => x.id)).size !== c.events.length) return;
  return { generation: c.generation, id: e.id, block_group: e.block_group, ids };
}

// A card sees no sibling requests. Bind the exact set and its earliest
// deadline in the same frame as the representative, without leaking peers.
export function reviewedBlockGroup(c: ClientState['control'], e: ViewEvent) {
  const choice = blockGroup(c, e);
  if (!choice) return;
  const remainingMs = Math.min(...c.events.filter(x => x.block_group === choice.block_group)
    .map(x => x.remainingMs));
  return { ...choice, remainingMs };
}

// Revalidate the renderer input independently, even on a trusted IPC channel.
export function validateBlockGroupChoice(raw: unknown): BlockGroupChoice {
  const d = raw as Partial<BlockGroupChoice>;
  if (!d || typeof d !== 'object' || Object.keys(d).sort().join(',') !== 'block_group,generation,id,ids' ||
      typeof d.generation !== 'string' || !d.generation || d.generation.length > 256 ||
      !eventId(d.id) || !token(d.block_group) || !Array.isArray(d.ids) || d.ids.length < 2 || d.ids.length > 256 ||
      !Array.from(d.ids).every(eventId) || !d.ids.includes(d.id) || new Set(d.ids).size !== d.ids.length)
    throw Error('Invalid Block once selection');
  return { generation: d.generation, id: d.id, block_group: d.block_group, ids: [...d.ids] };
}

export function blockGroupResult(raw: unknown, ids: string[]): BlockGroupResult | undefined {
  const r = raw as Partial<BlockGroupResult>;
  if (!r || !Array.isArray(r.members) || r.members.length !== ids.length) return;
  const members: BlockGroupResult['members'] = [];
  for (const [i, member] of r.members.entries()) {
    if (!member || member.id !== ids[i] || !['blocked', 'expired', 'unavailable', 'changed', 'retry'].includes(member.status))
      return;
    members.push({ id: member.id, status: member.status });
  }
  const blocked = members.filter(m => m.status === 'blocked').length;
  if (r.blocked !== blocked || r.skipped !== ids.length - blocked) return;
  return { blocked, skipped: r.skipped, members };
}
