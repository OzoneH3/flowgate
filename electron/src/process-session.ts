import { type WineExecution, parseWineExecution, verifiedWineExecution } from './wine-execution';
import type { ClientState, ViewEvent } from './protocol';

export const WINE_PROCESS_SESSION_CAPABILITY = 'wine-process-session-v1';
export const PROCESS_SESSION_CAPABILITY = 'process-session-v1';
type Control = ClientState['control'];
type Action = 'allow' | 'block';
export type SessionMatch = { address: 'current' | 'any'; port: 'current' | 'any' };
export interface ProcessSessionChoice {
  // Selects a distinct preview/confirmation operation. Never sent to the daemon.
  wine?: true;
  generation: string;
  id: string;
  action: Action;
  session_match: SessionMatch;
}
export interface ProcessSessionConfirmation extends ProcessSessionChoice {
  preview_token: string;
}
export interface ProcessSessionRevocation {
  wine?: true;
  generation: string;
  id: string;
}
export interface ProcessSession {
  id: string;
  event_id: string;
  action: Action;
  direction: 'incoming' | 'outgoing';
  protocol: 'tcp' | 'udp';
  application: string;
  application_name: string;
  executable: string;
  revision: string;
  kind: 'native' | 'wine';
  prefix?: string;
  pid: number;
  start: string;
  uid: number;
  local_address: string;
  remote_address: string;
  service_port: number;
  network_zone: 'local' | 'internet';
  network_revision: string;
  interface_index: number;
  rule: string;
  lifetime: 'process' | 'windows-process';
  wine_execution?: WineExecution;
  description: string;
}
export interface ProcessSessionPreview {
  token: string;
  expires_at: string;
  matching: number;
  permission: ProcessSession;
}
export interface ProcessSessionSubmission {
  phase: 'acknowledged' | 'rejected' | 'unknown';
  message: string;
  session?: ProcessSession;
  settled?: number;
}
const id = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{32}$/.test(v);
const token = (v: unknown): v is string => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 16384;
const integer = (v: unknown, min: number, max: number): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= min && v <= max;
const action = (v: unknown): v is Action => v === 'allow' || v === 'block';
const field = (v: unknown) => v === 'current' || v === 'any';
const exact = (v: unknown, keys: string) =>
  !!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(',') === keys;

export function validateProcessSessionRevocation(raw: unknown, windowsAllowed = false): ProcessSessionRevocation {
  const d = raw as ProcessSessionRevocation;
  const wine = windowsAllowed && d?.wine === true;
  if (!exact(d, wine ? 'generation,id,wine' : 'generation,id') || !text(d.generation) || d.generation.length > 256 || !id(d.id))
    throw Error('Invalid process permission');
  return { generation: d.generation, id: d.id, ...(wine && { wine: true }) };
}
export function validateProcessSessionChoice(raw: unknown, confirm: true): ProcessSessionConfirmation;
export function validateProcessSessionChoice(raw: unknown, confirm?: false): ProcessSessionChoice;
export function validateProcessSessionChoice(raw: unknown, confirm = false) {
  const d = raw as ProcessSessionConfirmation;
  const keys = confirm ? 'action,generation,id,preview_token,session_match' : 'action,generation,id,session_match';
  if (!exact(d, d?.wine === true ? keys + ',wine' : keys) ||
      !action(d.action) || !exact(d.session_match, 'address,port') || !field(d.session_match.address) ||
      !field(d.session_match.port) || (confirm && !token(d.preview_token)))
    throw Error('Invalid process permission choice');
  const target = validateProcessSessionRevocation({ generation: d.generation, id: d.id });
  return { ...target, ...(d.wine && { wine: true as const }), action: d.action, session_match: { ...d.session_match },
    ...(confirm ? { preview_token: d.preview_token } : {}) };
}

// The fixed-duration and process-lifetime contracts share the identity and
// boundary fields. Each caller must also validate its own lifetime and protocol.
export function parseSessionFields(raw: unknown): Omit<ProcessSession, 'lifetime' | 'protocol'> | undefined {
  const s = raw as ProcessSession;
  if (!s || !id(s.id) || !id(s.event_id) || !action(s.action) ||
      (s.direction !== 'incoming' && s.direction !== 'outgoing') ||
      !text(s.application) || !text(s.application_name) || !text(s.executable) || !text(s.revision) ||
      (s.kind !== 'native' && s.kind !== 'wine') || (s.kind === 'wine' ? !text(s.prefix) : !!s.prefix) ||
      !integer(s.pid, 1, 0x7fffffff) || !text(s.start) || !integer(s.uid, 0, 0xffffffff) ||
      !text(s.local_address) || s.local_address === '*' || !text(s.remote_address) || !integer(s.service_port, 0, 65535) ||
      (s.network_zone !== 'local' && s.network_zone !== 'internet') || !text(s.network_revision) ||
      !integer(s.interface_index, 0, 0xffffffff) || !text(s.rule) || !text(s.description))
    return;
  return {
    id: s.id, event_id: s.event_id, action: s.action, direction: s.direction,
    application: s.application, application_name: s.application_name, executable: s.executable,
    revision: s.revision, kind: s.kind, prefix: s.prefix || undefined, pid: s.pid, start: s.start, uid: s.uid,
    local_address: s.local_address, remote_address: s.remote_address, service_port: s.service_port,
    network_zone: s.network_zone, network_revision: s.network_revision, interface_index: s.interface_index,
    rule: s.rule, description: s.description,
  };
}
export function parseProcessSession(raw: unknown, wine = false): ProcessSession | undefined {
  const s = raw as ProcessSession;
  if (s?.lifetime !== (wine ? 'windows-process' : 'process') || (s.protocol !== 'tcp' && s.protocol !== 'udp')) return;
  const fields = parseSessionFields(raw);
  if (!fields) return;
  if (wine) {
    const w = parseWineExecution(s.wine_execution);
    if (!w || fields.kind !== 'wine' || fields.pid !== w.linux_pid || fields.start !== w.linux_start) return;
    return { ...fields, lifetime: s.lifetime, protocol: s.protocol, wine_execution: w };
  }
  if (s.wine_execution === undefined) return { ...fields, lifetime: s.lifetime, protocol: s.protocol };
}
// Undefined means unconfirmed. Never turn a truncated or malformed inventory
// into an authoritative empty list, or expose an ambiguous revocation target.
export function parseProcessSessions(raw: unknown, wine = false): ProcessSession[] | undefined {
  if (!Array.isArray(raw) || raw.length > 256) return;
  const sessions: ProcessSession[] = [];
  const ids = new Set<string>();
  for (const item of raw) {
    const s = parseProcessSession(item, wine);
    if (!s || ids.has(s.id)) return;
    ids.add(s.id);
    sessions.push(s);
  }
  return sessions;
}
export function parseProcessSessionPreview(raw: unknown, wine = false): ProcessSessionPreview | undefined {
  const p = raw as ProcessSessionPreview;
  if (!p || !token(p.token) || !text(p.expires_at) || !Number.isFinite(Date.parse(p.expires_at)) ||
      !integer(p.matching, 1, 256)) return;
  const permission = parseProcessSession(p.permission, wine);
  if (permission) return { token: p.token, expires_at: p.expires_at, matching: p.matching, permission };
}
const authorized = (c: Control, wine = false) => c.connected && !!c.generation && !c.readOnly && !c.reconciling &&
  c.permissions?.can_decide === true && (wine ? c.wine_process_session_capability === WINE_PROCESS_SESSION_CAPABILITY
    : c.process_session_capability === PROCESS_SESSION_CAPABILITY);
export function canRevokeProcessSession(c: Control, s: ProcessSession): boolean {
  const wine = s.lifetime === 'windows-process';
  const sessions = wine ? c.wineProcessSessions : c.processSessions;
  return authorized(c, wine) && !!sessions?.some(row => row.id === s.id && row.event_id === s.event_id);
}
export function processSessionOffer(c: Control, e: ViewEvent): boolean {
  const a = e.attribution;
  const wine = e.wine_process_session === 'process';
  return authorized(c, wine) && id(e.id) && e.state === 'awaiting-decision' &&
    e.remainingMs > 0 && Date.parse(e.deadline) > (c.serverNow ?? Date.now()) &&
    !e.attempt && !e.reviewFailure && !e.local_peer && !a.reported_wine && a.visibility_complete &&
    !!a.application?.key && !!a.application.revision &&
    (wine ? verifiedWineExecution(e) : e.process_session === 'process' && a.owners.length === 1 && !a.runtime_table);
}

// Do not show a preview that is broader than the selected scope or identifies
// a different principal. The daemon still checks all live evidence at confirm.
export function matchesProcessSession(s: ProcessSession, d: ProcessSessionChoice, e: ViewEvent) {
  const app = e.attribution.application, owner = e.attribution.owners[0], f = e.flow;
  const host = (address: string) => address.slice(0, address.lastIndexOf(':')).replace(/^\[|\]$/g, '');
  const target = f.direction === 'incoming' ? f.local : f.remote;
  const port = Number(target.slice(target.lastIndexOf(':') + 1));
  return !!app && !!owner && s.event_id === e.id && s.action === d.action &&
    s.direction === f.direction && s.protocol === f.protocol && s.application === app.key &&
    s.revision === app.revision && s.executable === app.executable && s.kind === app.kind &&
    (s.prefix || '') === (app.prefix || '') && s.uid === owner.uid &&
    (d.wine ? s.lifetime === 'windows-process' && verifiedWineExecution(e) &&
      JSON.stringify(s.wine_execution) === JSON.stringify(e.wine_execution) && s.interface_index === (f.interface_index ?? 0)
      : s.lifetime === 'process' && s.pid === owner.pid && s.start === owner.start_ticks) &&
    s.rule === (e.ask_rule?.id ?? 'default-ask') &&
    f.network_scope?.state === 'known' && s.network_zone === f.network_scope.zone &&
    s.network_revision === f.network_scope.revision &&
    s.local_address === host(f.local) &&
    s.remote_address === (d.session_match.address === 'any' ? '*' : host(f.remote)) &&
    s.service_port === (d.session_match.port === 'any' ? 0 : port);
}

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
