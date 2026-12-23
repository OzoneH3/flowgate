import { actionWord } from './rule-chip';
import { accountLabel } from './accounts';
import { zoneLabel, zoneRuleLabel } from './network-zones';
import { targetLabel } from './process-rules';
import type { Rule } from './protocol';
export function ruleErrorText(error: unknown): string {
  const message = String((error as Error)?.message ?? error)
    .replace(/^Error invoking remote method '[^']*': /, '')
    .replace(/^Error: /, '');
  if (/^rule capacity reached$/i.test(message))
    return 'This daemon has reached its saved rule limit. You can still edit an existing rule in Rules.';
  if (message.includes('saved rules exceed the 4 MiB storage budget'))
    return 'This change would exceed the 4 MiB storage budget for saved rules. Review existing entries in Rules.';
  return message;
}

// The two actions share a scope, but only Block can close established TCP.
export function tcpBlockWarning(rule?: {action: string; disabled?: boolean; filter: {protocol: string}}): string {
  return rule?.action === 'block' && !rule.disabled && ['*', 'tcp'].includes(rule.filter.protocol)
    ? 'During active protection, a newly winning Block can disconnect verified TCP connections.'
    : '';
}
// Display only, based on structured fields in the reviewed backend rule.
export function reviewedScope(rule: Rule): string {
  const f = rule.filter;
  const address = f.remote_address || f.remote || '*';
  const summary = `${f.all_programs ? 'All programs · ' + (f.all_uids ? 'all users' : accountLabel(f.uid)) : targetLabel(f.process)} · ${zoneRuleLabel(rule)} · ${actionWord(rule.action)} ${f.direction} ${f.protocol.toUpperCase()} connections · ${address === '*' ? 'any remote address' : 'remote ' + address} · ${f.local_port ? 'local port ' + f.local_port : 'any local port'} · ${f.remote_port ? 'remote port ' + f.remote_port : 'any remote port'}${rule.disabled ? ' · saved disabled' : ''}.`;
  return [summary, tcpBlockWarning(rule)].filter(Boolean).join(' ');
}
export function previewSeconds(expiry: number, now: number) {
  return Number.isFinite(expiry) && Number.isFinite(now)
    ? Math.max(0, Math.ceil((expiry - now) / 1000))
    : 0;
}
