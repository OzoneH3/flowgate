import { accountLabel } from './accounts';
import { zoneLabel, zoneRuleLabel } from './network-zones';
import { targetLabel } from './process-rules';
import type { Rule } from './protocol';
// The two actions share a scope, but only Deny can close established TCP.
export function tcpBlockWarning(rule?: {action: string; disabled?: boolean; filter: {protocol: string}}): string {
  return rule?.action === 'block' && !rule.disabled && ['*', 'tcp'].includes(rule.filter.protocol)
    ? 'During active protection, a newly winning Deny can disconnect verified TCP connections.'
    : '';
}
// Display only, based on structured fields in the reviewed backend rule.
export function reviewedScope(rule: Rule): string {
  const f = rule.filter;
  const address = f.remote_address || f.remote || '*';
  const summary = `${f.all_programs ? 'All programs · ' + (f.all_uids ? 'all users' : accountLabel(f.uid)) : targetLabel(f.process)} · ${zoneRuleLabel(rule)} · ${rule.action === 'allow' ? 'Allow' : rule.action === 'ask' ? 'Ask' : 'Deny'} ${f.direction} ${f.protocol.toUpperCase()} connections · ${address === '*' ? 'any remote address' : 'remote ' + address} · ${f.local_port ? 'local port ' + f.local_port : 'any local port'} · ${f.remote_port ? 'remote port ' + f.remote_port : 'any remote port'}${rule.disabled ? ' · saved disabled' : ''}.`;
  return [summary, tcpBlockWarning(rule)].filter(Boolean).join(' ');
}
export function previewSeconds(expiry: number, now: number) {
  return Number.isFinite(expiry) && Number.isFinite(now)
    ? Math.max(0, Math.ceil((expiry - now) / 1000))
    : 0;
}
