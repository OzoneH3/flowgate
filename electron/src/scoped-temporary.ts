import type { ClientState, RequestEvent, ViewEvent } from './protocol';
import { parseSessionFields, validateProcessSessionRevocation, type ProcessSession } from './process-session';

export const SCOPED_TEMPORARY_CAPABILITY = 'scoped-temporary-v1';
type Control = ClientState['control'];
type Action = 'allow' | 'block';
type Restriction = 'current' | 'any';

export interface TemporaryMatch {
  identity: 'application' | 'process';
  protocol: 'current' | 'tcp' | 'udp' | 'both';
  address: Restriction;
  port: Restriction;
  network: 'current';
}
export interface ScopedTemporaryOffer {
  identities: TemporaryMatch['identity'][];
  protocols: TemporaryMatch['protocol'][];
  addresses: Restriction[];
  ports: Restriction[];
  networks: TemporaryMatch['network'][];
  reason?: string;
}
export interface ScopedTemporaryChoice {
  generation: string;
  // Main-local binding. Not a wire field or a substitute for the daemon token.
  temporaryRevision: number;
  id: string;
  action: Action;
  duration_seconds: number;
  temporary_match: TemporaryMatch;
}
export interface ScopedTemporaryConfirmation extends ScopedTemporaryChoice {
  preview_token: string;
}
export interface WineExecution {
  windows_pid: number;
  creation_time: string;
  linux_pid: number;
  linux_start: string;
  broker_pid: number;
  broker_start: string;
  runtime: 'wine' | 'proton';
  version: string;
  provider_sha256: string;
  generation: string;
}
export interface ScopedTemporaryPermission extends Omit<ProcessSession, 'lifetime' | 'protocol'> {
  lifetime: 'fixed';
  protocol: 'tcp' | 'udp' | 'both';
  identity_scope: TemporaryMatch['identity'];
  duration_seconds: number;
  wine_execution?: WineExecution;
  policy_expires_at?: string;
  expires_at?: string;
  remaining_ms?: number;
}
export interface ScopedTemporaryPreview {
  token: string;
  expires_at: string;
  matching: number;
  permission: ScopedTemporaryPermission;
}
export interface ScopedTemporaryEnd {
  id: string;
  uid: number;
  reason: string;
  ended_at: string;
}
export interface ScopedTemporarySubmission {
  phase: 'acknowledged' | 'rejected' | 'unknown';
  message: string;
  permission?: ScopedTemporaryPermission;
  settled?: number;
  unsettled?: number;
}

const validID = (x: unknown) => typeof x === 'string' && /^[a-f0-9]{32}$/.test(x);
const token = (x: unknown) => typeof x === 'string' && /^[a-f0-9]{64}$/.test(x);
const pid = (x: unknown) => Number.isSafeInteger(x) && Number(x) > 0 && Number(x) <= 0xffffffff;
const ticks = (x: unknown) => typeof x === 'string' && /^[1-9][0-9]{0,19}$/.test(x);
const instant = (x: unknown) => typeof x === 'string' && x.length <= 64 && Number.isFinite(Date.parse(x));
const exact = (v: unknown, keys: string) =>
  !!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === keys;
const durations = [15, 30, 60, 300, 600, 1800, 3600];
const identities = ['process', 'application'];
const protocols = ['current', 'tcp', 'udp', 'both'];
const restrictions = ['current', 'any'];
function subset<T>(v: unknown, allowed: T[]): v is T[] {
  return Array.isArray(v) && v.length <= allowed.length && new Set(v).size === v.length &&
    v.every(x => allowed.includes(x));
}
export function parseScopedTemporaryDurations(v: unknown) {
  return subset(v, durations) && v.length ? [...v].sort((a, b) => a - b) : undefined;
}
export function parseScopedTemporaryOffer(raw: unknown): ScopedTemporaryOffer | undefined {
  const o = raw as ScopedTemporaryOffer;
  if (!o || !subset(o.identities, identities) || !subset(o.protocols, protocols) ||
      !subset(o.ports, restrictions) || !subset(o.addresses, restrictions) ||
      !subset(o.networks, ['current'])) return;
  if (o.identities.length && (!o.protocols.includes('current') || !o.addresses.includes('current') ||
      !o.ports.includes('current') || !o.networks.includes('current'))) return;
  return { identities: o.identities, protocols: o.protocols, addresses: o.addresses, ports: o.ports,
    networks: o.networks, reason: typeof o.reason === 'string' ? o.reason.slice(0, 4096) : undefined };
}
export function validateScopedTemporaryChoice(raw: unknown, confirm: true): ScopedTemporaryConfirmation;
export function validateScopedTemporaryChoice(raw: unknown, confirm?: false): ScopedTemporaryChoice;
export function validateScopedTemporaryChoice(raw: unknown, confirm = false) {
  const d = raw as ScopedTemporaryConfirmation;
  if (!exact(d, 'action,duration_seconds,generation,id,' + (confirm ? 'preview_token,' : '') +
      'temporaryRevision,temporary_match') || !Number.isSafeInteger(d.temporaryRevision) || d.temporaryRevision <= 0 ||
      !durations.includes(d.duration_seconds) || (d.action !== 'allow' && d.action !== 'block') ||
      (confirm && !token(d.preview_token)) || !exact(d.temporary_match, 'address,identity,network,port,protocol'))
    throw Error('Invalid temporary permission choice');
  const target = validateProcessSessionRevocation({ generation: d.generation, id: d.id });
  const { identity, protocol, address, port, network } = d.temporary_match;
  if (!identities.includes(identity) || !protocols.includes(protocol) || !restrictions.includes(address) ||
      !restrictions.includes(port) || network !== 'current') throw Error('Invalid temporary permission scope');
  return { ...target, temporaryRevision: d.temporaryRevision, action: d.action, duration_seconds: d.duration_seconds,
    temporary_match: { identity, protocol, address, port, network },
    ...(confirm ? { preview_token: d.preview_token } : {}) };
}

export function parseWineExecution(raw: unknown): WineExecution | undefined {
  const w = raw as WineExecution;
  if (!w || !pid(w.windows_pid) || !ticks(w.creation_time) || !pid(w.linux_pid) || !ticks(w.linux_start) ||
      !pid(w.broker_pid) || w.broker_pid === w.linux_pid || !ticks(w.broker_start) || !token(w.provider_sha256) ||
      !ticks(w.generation) || (w.runtime !== 'wine' && w.runtime !== 'proton') ||
      typeof w.version !== 'string' || w.version.length < 1 || w.version.length > 256) return;
  return { windows_pid: w.windows_pid, creation_time: w.creation_time, linux_pid: w.linux_pid, linux_start: w.linux_start,
    broker_pid: w.broker_pid, broker_start: w.broker_start, runtime: w.runtime, version: w.version,
    provider_sha256: w.provider_sha256, generation: w.generation };
}
export function parseScopedTemporaryPermission(raw: unknown, stage: 'preview' | 'committed' | 'active'):
    ScopedTemporaryPermission | undefined {
  const p = raw as ScopedTemporaryPermission;
  const fields = parseSessionFields(raw);
  if (!fields || p.lifetime !== 'fixed' || !identities.includes(p.identity_scope) ||
      !durations.includes(p.duration_seconds) || !['tcp', 'udp', 'both'].includes(p.protocol) ||
      (p.policy_expires_at !== undefined && !instant(p.policy_expires_at)) ||
      (stage === 'preview' ? p.expires_at !== undefined : !instant(p.expires_at)) ||
      (p.expires_at && p.policy_expires_at && Date.parse(p.expires_at) > Date.parse(p.policy_expires_at)) ||
      (stage === 'active' && p.remaining_ms === undefined) ||
      (p.remaining_ms !== undefined && (stage === 'preview' || !Number.isSafeInteger(p.remaining_ms) ||
        p.remaining_ms < 0 || p.remaining_ms > p.duration_seconds * 1000))) return;
  const wine = parseWineExecution(p.wine_execution);
  if (p.kind === 'wine' ? !wine || p.pid !== wine.linux_pid || p.start !== wine.linux_start :
      p.wine_execution !== undefined) return;
  return { ...fields, lifetime: 'fixed', protocol: p.protocol, identity_scope: p.identity_scope,
    duration_seconds: p.duration_seconds, wine_execution: wine, policy_expires_at: p.policy_expires_at,
    expires_at: p.expires_at, remaining_ms: p.remaining_ms };
}
export function parseScopedTemporaryPreview(raw: unknown): ScopedTemporaryPreview | undefined {
  const p = raw as ScopedTemporaryPreview;
  if (!p || !token(p.token) || !instant(p.expires_at) || !Number.isSafeInteger(p.matching) ||
      p.matching < 1 || p.matching > 256) return;
  const permission = parseScopedTemporaryPermission(p.permission, 'preview');
  if (permission) return { token: p.token, expires_at: p.expires_at, matching: p.matching, permission };
}
// Invalid or duplicate entries leave the inventory unconfirmed. Never provide
// an End action for a partial or ambiguous inventory.
function inventory<T extends { id: string }>(raw: unknown, parse: (entry: unknown) => T | undefined) {
  if (!Array.isArray(raw) || raw.length > 256) return;
  const out: T[] = [], seen = new Set<string>();
  for (const entry of raw) {
    const row = parse(entry);
    if (!row || seen.has(row.id)) return;
    out.push(row);
    seen.add(row.id);
  }
  return out;
}
export const parseScopedTemporaryPermissions = (raw: unknown) =>
  inventory(raw, v => parseScopedTemporaryPermission(v, 'active'));
export const parseScopedTemporaryEnds = (raw: unknown) => inventory(raw, v => {
  const e = v as ScopedTemporaryEnd;
  if (!e || !validID(e.id) || !Number.isSafeInteger(e.uid) || e.uid < 0 || e.uid > 0xffffffff ||
      !instant(e.ended_at) || typeof e.reason !== 'string' || !e.reason || e.reason.length > 4096) return;
  return { id: e.id, uid: e.uid, ended_at: e.ended_at, reason: e.reason };
});

function authorized(c: Control) {
  return c.connected && !!c.generation && !c.readOnly && !c.reconciling &&
    c.permissions?.can_decide === true && c.scoped_temporary_capability === SCOPED_TEMPORARY_CAPABILITY;
}
export function canRevokeScopedTemporary(c: Control, p: ScopedTemporaryPermission): boolean {
  return authorized(c) && !!p.expires_at && Date.parse(p.expires_at) > (c.serverNow ?? Date.now()) &&
    !!c.scopedTemporaryPermissions?.some(row => row.id === p.id && row.event_id === p.event_id &&
      row.expires_at === p.expires_at && row.uid === p.uid);
}
// A verified provider identifies the Windows process independently of Linux
// transport ownership. For TCP the broker can be the sole kernel socket holder.
export function verifiedWineExecution(e: RequestEvent) {
  const w = e.wine_execution, a = e.attribution, t = a.runtime_table;
  const holder = t?.windows_handle_holders[0];
  return !!w && !!t && !!holder && a.application?.kind === 'wine' && !!a.application.prefix &&
    a.application.prefix === t.prefix && !a.reported_wine && a.visibility_complete &&
    a.status === 'corroborated-runtime-table' && t.windows_handle_holders.length === 1 &&
    !!holder.image && w.windows_pid === holder.pid && w.creation_time === holder.creation_time &&
    t.table_generation === w.generation && t.runtime === w.version &&
    t.broker_pid === w.broker_pid && t.broker_start_ticks === w.broker_start &&
    a.owners.every(o => o.uid === t.uid) &&
    a.owners.some(o => o.pid === w.broker_pid && o.start_ticks === w.broker_start) &&
    (e.flow.protocol === 'tcp' ? a.owners.length === 1 :
      e.flow.protocol === 'udp' && a.owners.length === 2 &&
      a.owners.some(o => o.pid === w.linux_pid && o.start_ticks === w.linux_start));
}
export function scopedTemporaryOffer(c: Control, e: ViewEvent): ScopedTemporaryOffer | undefined {
  const a = e.attribution, app = a.application, f = e.flow, offer = e.scoped_temporary;
  if (!authorized(c) || !c.scopedTemporaryDurations?.length || !offer?.identities.length ||
      !e.temporaryRevision || !validID(e.id) || e.state !== 'awaiting-decision' ||
      !(e.remainingMs > 0 && Date.parse(e.deadline) > (c.serverNow ?? Date.now())) ||
      e.attempt || e.reviewFailure || e.local_peer || a.reported_wine || !a.visibility_complete ||
      !app?.key || !app.revision || !app.executable || f.network_scope?.state !== 'known' ||
      !['tcp', 'udp'].includes(f.protocol) || !['outgoing', 'incoming'].includes(f.direction) ||
      offer.protocols.some(v => v !== 'current' && v !== 'both' && v !== f.protocol)) return;
  if (app.kind === 'wine') {
    if (!verifiedWineExecution(e)) return;
  } else if (app.kind !== 'native' || a.status !== 'directly-associated' || a.owners.length !== 1 || a.runtime_table || e.wine_execution) return;
  return offer;
}
export function offeredTemporaryChoice(c: Control, e: ViewEvent, d: ScopedTemporaryChoice) {
  const o = scopedTemporaryOffer(c, e), m = d.temporary_match;
  return !!o && e.id === d.id && e.temporaryRevision === d.temporaryRevision && c.generation === d.generation &&
    c.scopedTemporaryDurations?.includes(d.duration_seconds) && o.identities.includes(m.identity) &&
    o.protocols.includes(m.protocol) && o.addresses.includes(m.address) && o.ports.includes(m.port) &&
    o.networks.includes(m.network);
}

// Verify the explicit scope against the original request as well as against
// the selected fields. Inbound services use a local port and a remote peer.
export function matchesScopedTemporary(p: ScopedTemporaryPermission, d: ScopedTemporaryChoice, e: RequestEvent) {
  const m = d.temporary_match, app = e.attribution.application, owner = e.attribution.owners[0], f = e.flow;
  const host = (address: string) => address.slice(0, address.lastIndexOf(':')).replace(/^\[|\]$/g, '');
  const target = f.direction === 'incoming' ? f.local : f.remote;
  const port = Number(target.slice(target.lastIndexOf(':') + 1));
  return !!app && !!owner && p.event_id === e.id && p.action === d.action &&
    p.identity_scope === m.identity && p.duration_seconds === d.duration_seconds &&
    p.direction === f.direction && p.protocol === (m.protocol === 'current' ? f.protocol : m.protocol) &&
    p.application === app.key && p.revision === app.revision && p.executable === app.executable &&
    p.kind === app.kind && (p.prefix || '') === (app.prefix || '') && p.uid === owner.uid &&
    (p.kind === 'wine' ? verifiedWineExecution(e) && JSON.stringify(p.wine_execution) === JSON.stringify(e.wine_execution)
      : p.pid === owner.pid && p.start === owner.start_ticks) &&
    p.rule === (e.ask_rule?.id ?? 'default-ask') && f.network_scope?.state === 'known' &&
    p.network_zone === f.network_scope.zone && p.network_revision === f.network_scope.revision &&
    p.interface_index === (f.interface_index ?? 0) && p.local_address === host(f.local) &&
    p.remote_address === (m.address === 'any' ? '*' : host(f.remote)) &&
    port > 0 && port <= 65535 && p.service_port === (m.port === 'any' ? 0 : port);
}
export function matchesCommittedTemporary(p: ScopedTemporaryPermission, reviewed: ScopedTemporaryPermission, server: string) {
  // Expiry starts at commit. Only those clock fields may differ from the
  // reviewed permission. The match count was an estimate, never a limit.
  const expiry = Date.parse(p.expires_at || '');
  return expiry <= Date.parse(server) + p.duration_seconds * 1000 &&
    JSON.stringify({ ...p, expires_at: undefined, remaining_ms: undefined }) === JSON.stringify(reviewed);
}
export function scopedTemporaryScope(p: ScopedTemporaryPermission) {
  const incoming = p.direction === 'incoming';
  const port = incoming ? 'local port' : 'remote port';
  return [
    (incoming ? 'Incoming ' : 'Outgoing ') + (p.protocol === 'both' ? 'TCP + UDP' : p.protocol.toUpperCase()),
    p.remote_address === '*' ? 'Any remote address' : 'Remote ' + p.remote_address,
    p.service_port ? port + ' ' + p.service_port : 'Any ' + port,
    p.network_zone === 'internet' ? 'Internet' : 'Local network',
  ].join(' · ');
}
