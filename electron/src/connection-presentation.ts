import type { PacketEffect, RequestEvent, Scope, SocketRow } from './protocol';
import type { DecisionPreview } from './decision-remember';
import { durationLabel } from './process-lease';
import { zoneLabel } from './network-zones';
// Known zone with its classification basis; a custom prefix override is never
// presented as if the automatic classifier had chosen it.
export function scopeZoneText(scope: SocketRow['network_scope']) {
  if (scope?.state !== 'known') return scope?.reason || 'Classification unavailable';
  return (
    zoneLabel(scope.zone) +
    (scope.basis === 'custom'
      ? ' · custom classification'
      : scope.basis === 'automatic'
        ? ' · automatic'
        : ' · configured policy zone')
  );
}
// Presentation only. Zone classification never changes the decision's permission scope.
export function connectionPresentation(flow: RequestEvent['flow']) {
  const direction =
    flow.direction === 'incoming'
      ? 'Incoming'
      : flow.direction === 'outgoing'
        ? 'Outgoing'
        : 'Unknown direction';
  const zone =
    flow.network_scope?.state === 'known'
      ? zoneLabel(flow.network_scope.zone) +
        (flow.network_scope.basis === 'custom' ? ' (custom)' : '')
      : 'Zone unavailable';
  return {
    direction,
    zone,
    relation:
      flow.direction === 'incoming'
        ? 'Remote peer → this program'
        : flow.direction === 'outgoing'
          ? 'This program → remote peer'
          : 'Initiation direction unavailable',
  };
}

// Duration, packet disposition and decision deadline are independent. The
// underlying decision path validates previews and retains all authority.
export interface UDPDecisionInfo {
  title: string;
  scope: string;
  allow: string;
  block: string;
  legacy?: string;
}
export function packetEffect(effect?: PacketEffect) {
  switch (effect) {
    case 'recheck':
      return 'Queued packets may proceed after checks. Delivery unconfirmed.';
    case 'discard_future_only':
      return 'Future sends only. Queued packets discarded. The app must retry.';
    case 'discard_may_reprompt':
      return 'Queued packets discarded. The next packet may prompt again.';
    case 'discard':
      return 'Queued packets discarded.';
    default:
      return 'Queued packet effect unavailable.';
  }
}
function actionLine(duration: string, effect?: PacketEffect) {
  return (
    (effect === 'discard_may_reprompt' ? 'Held packets only' : duration) + ' · ' + packetEffect(effect)
  );
}

export function udpOnce(event: RequestEvent): UDPDecisionInfo | undefined {
  if (
    event.flow.protocol !== 'udp' ||
    event.attribution.reported_wine ||
    !event.scope_previews.once
  )
    return;
  const d = event.decision_effects;
  const lifetime = d?.once_window_seconds
    ? durationLabel(d.once_window_seconds)
    : 'Duration unavailable';
  const complete = d?.once_window_seconds && d.once_scope && d.allow_once && d.block_once;
  return {
    title: 'Once · no saved rule',
    scope: d?.once_scope ?? 'Scope details unavailable',
    allow: actionLine(lifetime, d?.allow_once),
    block: actionLine(lifetime, d?.block_once),
    legacy: complete ? undefined : event.scope_previews.once,
  };
}

function ruleLifetime(p: DecisionPreview) {
  if (p.scope === 'persistent' && p.rule.expires.startsWith('0001-'))
    return p.rule.filter.process ? 'Until exit or restart' : 'Permanent';
  if (p.duration_seconds && p.duration_seconds > 0) return durationLabel(p.duration_seconds);
  if (!p.rule.expires.startsWith('0001-') && Number.isFinite(Date.parse(p.rule.expires)))
    return 'Until ' + new Date(p.rule.expires).toLocaleString();
  return 'Duration unavailable';
}
function reviewedScope(p: DecisionPreview) {
  const f = p.rule.filter;
  const incoming = f.direction === 'incoming';
  const port = incoming ? f.local_port : f.remote_port;
  const who = f.process ? `PID ${f.process.pid} until exit or restart` : 'This app';
  return [
    who + ' · UID ' + f.uid + (p.rule.share_with_root ? ' and root' : ''),
    (incoming ? 'Incoming ' : 'Outgoing ') +
      (f.protocol === '*' ? 'any protocol' : f.protocol.toUpperCase()),
    f.remote_address === '*' ? 'Any remote address' : f.remote_address || 'Address unavailable',
    (incoming ? 'Local port ' : 'Remote port ') + (port || 'any'),
    ...(f.local_address ? ['Local address ' + f.local_address] : []),
    ...(f.interface_name || f.interface_index
      ? ['Interface ' + (f.interface_name || f.interface_index)]
      : []),
    p.network_zone === 'any' ? 'Any network' : zoneLabel(p.network_zone),
  ].join(' · ');
}

export function udpRemember(
  event: RequestEvent,
  reviews: Partial<Record<'allow' | 'block', DecisionPreview>>,
  now: number,
): UDPDecisionInfo | undefined {
  if (event.flow.protocol !== 'udp' || event.attribution.reported_wine) return;
  const valid = (action: 'allow' | 'block') => {
    const p = reviews[action];
    return p?.event_id === event.id && p.action === action && Date.parse(p.expires_at) > now
      ? p
      : undefined;
  };
  const yes = valid('allow'),
    no = valid('block');
  if (!yes && !no) return;
  const selected = (yes ?? no)!;
  // Never label two different proposed filters as one shared rule.
  const different = yes && no && reviewedScope(yes) !== reviewedScope(no);
  const describe = (p: DecisionPreview | undefined, effect?: PacketEffect) =>
    p
      ? (p.replaces ? 'Update existing rule · ' : '') +
        actionLine(ruleLifetime(p), effect) +
        (different ? ' ' + reviewedScope(p) : '')
      : 'Review unavailable';
  return {
    title:
      'Remember · ' +
      (different || (yes && no && yes.scope !== no.scope)
        ? 'review each rule'
        : selected.rule.filter.process
          ? 'process rule'
          : selected.scope === 'persistent'
            ? 'permanent rule'
            : 'temporary rule'),
    scope: different ? '' : reviewedScope(selected),
    allow: describe(yes, event.decision_effects?.allow_remember),
    block: describe(no, event.decision_effects?.block_remember),
  };
}

export function permissionTarget(
  scope: Scope,
  protocol: string,
  zone: 'any' | 'local' | 'internet' = 'any',
) {
  return scope === 'once'
    ? protocol === 'udp'
      ? 'UDP · see daemon scope'
      : protocol === 'tcp'
        ? 'Once · this TCP connection · 30s admission'
        : 'Once · backend-defined scope'
    : `Application + peer/service · ${zone === 'local' ? 'Local Network' : zone === 'internet' ? 'Internet' : 'Any network'} · ${scope === 'application' ? (protocol === 'udp' ? 'see rule expiry' : '1 hour') : 'persistent'}`;
}
export function parseConnectionZone(value: unknown): SocketRow['network_scope'] {
  if (value === undefined) return;
  if (!value || typeof value !== 'object') throw Error('Invalid network scope');
  const n = value as Record<string, unknown>;
  if (
    !['known', 'unavailable'].includes(String(n.state)) ||
    (n.state === 'known' && !['local', 'internet'].includes(String(n.zone)))
  )
    throw Error('Invalid network scope');
  return {
    legacy_state: typeof n.legacy_state === 'string' ? n.legacy_state.slice(0, 256) : undefined,
    legacy_zone: typeof n.legacy_zone === 'string' ? n.legacy_zone.slice(0, 256) : undefined,
    legacy_revision:
      typeof n.legacy_revision === 'string' ? n.legacy_revision.slice(0, 256) : undefined,
    state: n.state as 'known' | 'unavailable',
    zone: n.state === 'known' ? (n.zone as 'local' | 'internet') : undefined,
    revision: typeof n.revision === 'string' ? n.revision : '',
    source: typeof n.source === 'string' ? n.source : '',
    reason: typeof n.reason === 'string' ? n.reason : '',
    basis: n.basis === 'custom' || n.basis === 'automatic' ? n.basis : undefined,
  };
}
