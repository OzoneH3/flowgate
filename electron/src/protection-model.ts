import type { ClientState } from './protocol';
import { evaluationLabel } from './evaluation-model';
export const PROTECTION_CAPABILITY = 'continuous-firewall-v1';
export type ProtectionProfile = 'incoming' | 'both';
export interface ProtectionStatus {
  id: string;
  request_id: string;
  desired_mode: 'monitoring' | ProtectionProfile;
  state: 'stopped' | 'starting' | 'active' | 'stopping' | 'failed' | 'degraded';
  profile: ProtectionProfile;
  cleanup: 'not_needed' | 'pending' | 'confirmed' | 'unconfirmed';
  reason_code: string;
  reason: string;
  readiness: {
    state: 'not_checked' | 'checking' | 'ready' | 'blocked';
    checked_at: string;
    checks: { id: string; status: string; code: string; detail: string; next: string }[];
  };
  existing_connections: string;
  failure_policy: string;
  gui_required: false;
}
export interface ProtectionTokens {
  generation: string;
  protectionId: string;
  profile: ProtectionProfile;
}
export interface ProtectionView {
  supported: boolean;
  label: string;
  message: string;
  connected: boolean;
  status?: ProtectionStatus;
  tokens?: ProtectionTokens;
  busy: boolean;
  canCheck: boolean;
  canStart: boolean;
  canStop: boolean;
}
const text = (v: unknown, limit = 4096) => (typeof v === 'string' ? v.slice(0, limit) : '');
export function parseProtection(raw: unknown): ProtectionStatus | undefined {
  const p = raw as ProtectionStatus;
  if (
    !p ||
    typeof p !== 'object' ||
    Array.isArray(p) ||
    !['monitoring', 'incoming', 'both'].includes(p.desired_mode) ||
    !['stopped', 'starting', 'active', 'stopping', 'failed', 'degraded'].includes(p.state) ||
    !['incoming', 'both'].includes(p.profile) ||
    !['not_needed', 'pending', 'confirmed', 'unconfirmed'].includes(p.cleanup) ||
    !p.readiness ||
    !['not_checked', 'checking', 'ready', 'blocked'].includes(p.readiness.state) ||
    (p.readiness.checks != null && !Array.isArray(p.readiness.checks)) ||
    (p.readiness.checks?.length || 0) > 128 ||
    typeof p.id !== 'string' ||
    (p.id !== '' && !/^[a-f0-9]{32}$/.test(p.id)) ||
    typeof p.request_id !== 'string' ||
    (p.request_id !== '' && !/^[a-f0-9]{32}$/.test(p.request_id)) ||
    p.gui_required !== false
  )
    return;
  return {
    id: p.id,
    request_id: p.request_id,
    desired_mode: p.desired_mode,
    state: p.state,
    profile: p.profile,
    cleanup: p.cleanup,
    reason_code: text(p.reason_code, 128),
    reason: text(p.reason),
    existing_connections: text(p.existing_connections),
    failure_policy: text(p.failure_policy),
    gui_required: false,
    readiness: {
      state: p.readiness.state,
      checked_at: text(p.readiness.checked_at, 64),
      checks: (p.readiness.checks || []).map((c) => ({
        id: text(c?.id, 128),
        status: text(c?.status, 64),
        code: text(c?.code, 128),
        detail: text(c?.detail),
        next: text(c?.next),
      })),
    },
  };
}
export function protectionTokens(raw: unknown): ProtectionTokens {
  const p = raw as ProtectionTokens;
  if (
    !p ||
    typeof p !== 'object' ||
    Object.keys(p).sort().join(',') !== 'generation,profile,protectionId' ||
    typeof p.generation !== 'string' ||
    !p.generation ||
    p.generation.length > 128 ||
    typeof p.protectionId !== 'string' ||
    (p.protectionId !== '' && !/^[a-f0-9]{32}$/.test(p.protectionId)) ||
    !['incoming', 'both'].includes(p.profile)
  )
    throw Error('Invalid protection session');
  return { ...p };
}
export function protectionLabel(p: ProtectionStatus | undefined, connected: boolean) {
  if (!connected) return 'Controller disconnected · protection unknown';
  if (!p) return 'Protection unconfirmed';
  if (p.state === 'active')
    return p.profile === 'both'
      ? 'Incoming + outgoing protection · active'
      : 'Incoming protection · active';
  if (p.state === 'stopped') {
    if (p.reason_code === 'evaluation_active') return 'Continuous protection stopped · evaluation in progress';
    if (p.cleanup === 'unconfirmed' || p.cleanup === 'pending') return 'Cleanup incomplete';
    return p.desired_mode === 'monitoring'
      ? 'Monitoring only · protection stopped'
      : 'Protection stopped · restart requested';
  }
  return `Protection ${p.state}${p.cleanup === 'unconfirmed' ? ' · cleanup incomplete' : ''}`;
}

type Control = ClientState['control'];

// Continuous protection has no expiry. Its cleanup is normally pending while
// active. A missing or contradictory report cannot be repaired by using the
// generic enforcement field, which may instead describe a bounded evaluation.
export function continuousStatus(c: Control) {
  if (!c.connected || !c.capabilities?.includes(PROTECTION_CAPABILITY)) return;
  const p = c.protection, e = c.enforcement;
  if (p?.state === 'active' && (p.cleanup === 'unconfirmed' ||
      (e && (e.state !== 'active' || (e.profile && e.profile !== p.profile))))) return;
  return p;
}

export function firewallPresentation(c?: Control) {
  const view = (status: string, label: string, detail = label, active = false, countdown = '') =>
    ({ status, label, detail, active, countdown });
  if (!c) return view('Connecting', 'Waiting for the firewall controller.');
  if (!c.connected)
    return view('Offline', protectionLabel(undefined, false),
      'The firewall controller is disconnected. Current enforcement could not be confirmed.');
  const p = continuousStatus(c), e = c.enforcement;
  const unknown = (detail: string) => view('Unconfirmed', 'Protection unconfirmed', detail);
  if (c.capabilities?.includes(PROTECTION_CAPABILITY) && !p)
    return unknown('Protection unconfirmed. The continuous protection status is missing or inconsistent.');

  // A stopped continuous consumer can coexist with a five-minute evaluation.
  // Never label that combination "Monitoring only" or extend its deadline.
  const evaluation = c.evaluation;
  const bounded = p?.state === 'stopped' && p.desired_mode === 'monitoring' &&
    (p.reason_code === 'evaluation_active' || (evaluation && evaluation.state !== 'stopped'));
  if (p && !bounded) {
    if (p.state === 'stopped' && e && e.state !== 'stopped')
      return unknown('Protection unconfirmed. The controller reported inconsistent enforcement.');
    const status = p.state === 'active' ? (p.profile === 'both' ? 'Both' : 'Incoming')
      : p.state === 'stopped'
        ? ['pending', 'unconfirmed'].includes(p.cleanup) ? 'Cleanup incomplete'
          : p.desired_mode === 'monitoring' ? 'Monitoring' : 'Stopped'
        : p.state.charAt(0).toUpperCase() + p.state.slice(1);
    const label = protectionLabel(p, true);
    return view(status, label, [label, p.reason].filter(Boolean).join('\n'), p.state === 'active');
  }
  if (bounded && (!evaluation || evaluation.state === 'stopped' ||
      (e && (e.state !== evaluation.state || (e.profile && e.profile !== evaluation.profile)))))
    return unknown('Protection unconfirmed. The current evaluation could not be verified.');
  const ev = !e?.state || evaluation?.state === e.state ? evaluation : undefined;
  const state = e?.state || ev?.state;
  if (state === 'active') {
    const profile = ev?.profile || e?.profile;
    const status = profile === 'both' ? 'Both' : profile === 'incoming' ? 'Incoming' : 'Active';
    const label = profile === 'both' ? 'Incoming + outgoing protection · active'
      : profile === 'incoming' ? 'Incoming protection · active' : 'Enforcement active · profile unknown';
    if (ev || e?.stops_at) {
      const remaining = Date.parse(ev?.stops_at ?? e!.stops_at) - (c.serverNow ?? Date.now());
      if (!Number.isFinite(remaining) || remaining <= 0)
        return view('Unconfirmed', 'Protection unconfirmed · awaiting expiry confirmation',
          'Waiting for the controller to confirm enforcement after the deadline.', false, 'confirming expiry');
      const seconds = Math.ceil(remaining / 1000);
      if (ev) return view(status, label, evaluationLabel(ev, remaining), true,
        `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`);
    }
    return view(status, label, [label, e?.detail].filter(Boolean).join('\n'), true);
  }
  if (state === 'stopped' && ev && ['pending', 'unconfirmed'].includes(ev.cleanup))
    return view('Cleanup incomplete', 'Cleanup incomplete');
  if (state && ['starting', 'stopping', 'failed', 'degraded', 'stopped'].includes(state)) {
    const status = state === 'stopped' ? 'Off' : state.charAt(0).toUpperCase() + state.slice(1);
    const label = ev ? evaluationLabel(ev, 0) : `Firewall ${state}`;
    return view(status, label, [label, ev?.reason || e?.detail].filter(Boolean).join('\n'));
  }
  return unknown(state ? 'Unsupported enforcement status. Protection could not be confirmed.'
    : 'Connected to the daemon, but no enforcement status was reported.');
}

export function stateProtection(state: ClientState) {
  return firewallPresentation(state.control).label;
}
export function protectionActive(state: ClientState): boolean {
  return firewallPresentation(state.control).active;
}
