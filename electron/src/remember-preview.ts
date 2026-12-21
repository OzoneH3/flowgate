import { packetEffect } from './connection-presentation';
import type { DecisionPreview } from './decision-remember';
import { tcpBlockWarning } from './editor-presentation';
import { zoneLabel } from './network-zones';
import { durationLabel } from './process-lease';
import { compactName } from './prompt-card';
import type { RequestEvent } from './protocol';
import type { RequestRulePreview } from './request-rule';

type Preview = DecisionPreview | RequestRulePreview;
type Field = [label: string, value: string, detail?: string];
export interface RuleSummary {
  title: string;
  duration: string;
  fields: Field[];
  changes: string[];
  effects: Field[];
  impact: string;
  matches?: number;
  broad: boolean;
  notice: string;
}

// The two buttons have distinct tokens. Don't describe different scopes or
// two different snapshots of the pending set as one common permission.
export function checkReviewPair(allow: Preview, block: Preview) {
  const key = (p: Preview) => JSON.stringify([
    p.event_id, p.rule.filter, p.rule.schema, p.rule.executable, p.rule.share_with_root, p.rule.follows_updates,
    p.rule.expires.startsWith('0001-'), p.replaces,
    'network_zone' in p ? [p.generation, p.zone_revision, p.network_zone, p.scope] : undefined,
    'matching_pending' in p ? p.matching_pending : undefined,
    'duration_seconds' in p ? p.duration_seconds : undefined,
  ]);
  if (allow.action !== 'allow' || block.action !== 'block' || allow.token === block.token || key(allow) !== key(block))
    throw Error('Allow and Block previews changed during review. Refresh to check both again.');
}

export function describeRemember(event: RequestEvent, allow: Preview, block: Preview): RuleSummary {
  checkReviewPair(allow, block);
  const rule = allow.rule, f = rule.filter;
  const incoming = f.direction === 'incoming';
  const process = f.process;
  const permanent = rule.expires.startsWith('0001-');
  const application = event.attribution.application;
  const lifetime = 'duration_seconds' in allow && allow.duration_seconds
    ? durationLabel(allow.duration_seconds) : '';
  const until = (p: Preview) => new Date(p.rule.expires).toLocaleString();
  const expiry = until(allow) === until(block) ? 'Until ' + until(allow)
    : 'Allow until ' + until(allow) + ' · Block until ' + until(block);
  const title = process ? 'Process rule' : permanent ? 'Permanent rule' : 'Temporary rule';
  const duration = permanent ? (process ? 'Until exit or restart' : 'No expiry')
    : (lifetime ? lifetime + ' · ' + expiry : expiry) + (process ? ' or until exit or restart' : '');
  const zone = 'network_zone' in allow ? allow.network_zone : f.network_zone || 'any';
  const name = application?.name || rule.executable || f.application;
  const target = process ? 'PID ' + process.pid + ' · ' + name : name;
  const fields: Field[] = [
    [process ? 'Process' : 'Application', target, rule.executable],
    ['Account', f.all_uids ? 'All users' : 'UID ' + f.uid + (rule.share_with_root ? ' + root' : '')],
    ['Direction', incoming ? 'Incoming' : 'Outgoing'],
    ['Protocol', f.protocol === '*' ? 'Any (TCP or UDP)' : f.protocol.toUpperCase()],
  ];
  if (f.remote) fields.push(['Remote endpoint', f.remote]);
  else fields.push(['Remote address', f.remote_address === '*' ? 'Any' : f.remote_address || 'Unavailable']);
  if (incoming || f.local_port) fields.push(['Local port', f.local_port ? String(f.local_port) : 'Any']);
  // The legacy remote endpoint already includes its service port.
  if ((!incoming && !f.remote) || f.remote_port) fields.push(['Remote port', f.remote_port ? String(f.remote_port) : 'Any']);
  if (f.local_address) fields.push(['Local address', f.local_address]);
  if (f.interface_name || f.interface_index) fields.push(['Interface', f.interface_name || String(f.interface_index)]);
  fields.push(['Network', zone === 'any' ? 'Any' : zoneLabel(zone)]);
  if (application?.prefix) fields.push(['Wine prefix', application.prefix]);
  if (process) fields.push(['Instance', 'Start ' + process.start_ticks, process.executable]);
  else if (rule.follows_updates !== undefined)
    fields.push(['Updates', rule.follows_updates ? 'Follow verified updates' : 'This revision only', 'Revision ' + f.revision]);
  else fields.push(['Revision', compactName(f.revision, v => v.length <= 20) || 'Unknown',
    'Revision ' + f.revision + '\nUpdate behavior unavailable in this preview.']);

  const changes: string[] = [];
  const sameID = allow.replaces && allow.replaces.id === event.ask_rule?.id;
  if (sameID && allow.replaces?.version === event.ask_rule?.version) changes.push('Replaces the Ask rule');
  else {
    if (event.ask_rule && !sameID) changes.push('Keeps the Ask rule');
    if (allow.replaces) changes.push('Updates an existing rule');
  }
  const effects: Field[] = [];
  const future = !('connection_network' in allow);
  if (future) changes.push('Original connection stays closed');
  if (!future && event.flow.protocol === 'udp') {
    effects.push(['Allow', packetEffect(event.decision_effects?.allow_remember)],
      ['Block', packetEffect(event.decision_effects?.block_remember)]);
  }
  const tcp = tcpBlockWarning(block.rule);
  if (tcp) {
    const warning = 'Can disconnect verified TCP connections during protection.';
    const existing = effects.find(([action]) => action === 'Block');
    if (existing) existing[1] += ' ' + warning;
    else effects.push(['Block', warning, tcp]);
  }
  const count = 'matching_pending' in allow ? allow.matching_pending : undefined;
  const impact = future ? '' : count === undefined ? 'Match count unavailable'
    : count === 1 ? '1 pending request matches' : count + ' pending requests match';
  // Use only the paired previews. Never infer breadth from the local queue,
  // the current user's role, or unchecked controls while a review is stale.
  const scope = [
    f.all_programs && 'machine-wide',
    f.all_uids ? 'all users' : rule.share_with_root && 'includes root',
    process && 'this process',
    f.protocol === '*' && 'TCP + UDP',
    !f.remote && f.remote_address === '*' && 'any address',
    (incoming ? !f.local_port : !f.remote && !f.remote_port) && 'any port',
    zone === 'any' ? 'any network' : zoneLabel(zone),
    rule.follows_updates && 'follows updates',
  ].filter(Boolean);
  const notice = [
    scope.length && 'Rule · ' + scope.join(', '),
    ...changes,
    tcp && 'Block may disconnect TCP',
    !future && event.flow.protocol === 'udp' &&
      (!event.decision_effects?.allow_remember || !event.decision_effects?.block_remember) &&
      'Rule packet effect unavailable',
    count === undefined && impact,
  ].filter(Boolean).join(' · ');
  return { title, duration, fields, changes, effects, impact, matches: count, broad: (count ?? 0) > 1, notice };
}

export function paintRemember(panel: HTMLElement, summary?: RuleSummary, message = '') {
  const key = JSON.stringify([summary, message]);
  if (panel.dataset.content === key) return;
  panel.dataset.content = key;
  panel.hidden = !summary && !message;
  panel.replaceChildren();
  if (!summary) {
    panel.textContent = message;
    return;
  }
  const head = document.createElement('div');
  head.className = 'review-title';
  const title = document.createElement('strong');
  title.textContent = 'Remember · ' + summary.title;
  const duration = document.createElement('span');
  duration.textContent = summary.duration;
  head.append(title, duration);
  panel.append(head);
  const pending = document.createElement('span');
  pending.className = 'review-renewal';
  pending.textContent = 'Refreshing rule preview…';
  panel.append(pending);
  for (const [kind, fields] of [['scope', summary.fields], ['effects', summary.effects]] as const) {
    if (!fields.length) continue;
    const list = document.createElement('dl');
    list.className = 'review-' + kind;
    for (const [name, value, detail] of fields) {
      const row = document.createElement('div');
      const label = document.createElement('dt');
      const text = document.createElement('dd');
      label.textContent = name;
      const identity = name === 'Process' || name === 'Application';
      text.textContent = identity ? compactName(value, v => v.length <= 48) : value;
      text.dir = 'auto';
      if (text.textContent !== value) text.setAttribute('aria-label', value);
      if (detail || identity) text.title = [value, detail].filter(Boolean).join('\n');
      if (value === 'Any' || value === 'Any (TCP or UDP)') text.className = 'unrestricted';
      if (kind === 'effects') label.className = name === 'Allow' ? 'allow-effect' : 'block-effect';
      row.append(label, text);
      list.append(row);
    }
    panel.append(list);
  }
  if (summary.changes.length) {
    const changes = document.createElement('p');
    changes.textContent = summary.changes.join(' · ');
    panel.append(changes);
  }
  if (summary.impact) {
    const impact = document.createElement('p');
    impact.className = 'review-impact' + (summary.broad ? ' multiple' : '');
    impact.textContent = summary.impact;
    if (summary.broad) {
      const note = document.createElement('span');
      note.textContent = ' Includes this request. Others still need final checks.';
      impact.append(note);
    }
    panel.append(impact);
  }
}
