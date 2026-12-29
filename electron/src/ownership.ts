import type { Application, Process, RequestEvent, RuntimeApplication, RuntimeTable } from './protocol';
import type { Row } from './model';

type Attribution = RequestEvent['attribution'];
type Field = [string, string];

function singleWindowsHolder(table: RuntimeTable) {
  const holders = table.windows_handle_holders;
  return holders?.length === 1 && !!holders[0].image && !!holders[0].creation_time &&
    Number.isSafeInteger(holders[0].pid) && holders[0].pid > 0;
}

// Display evidence only. Windows handle holders and Linux file descriptor
// holders inhabit different PID spaces. Neither grants a process permission.
export function corroboratedWindows(a: Attribution): Application | undefined {
  const app = a.application;
  if (a.reported_wine || !a.visibility_complete || app?.kind !== 'wine' ||
      !app.key || !app.revision || !app.executable || !app.prefix) return;
  const table = a.runtime_table;
  if (!table) return a.status === 'corroborated' ? app : undefined;
  if (a.status !== 'corroborated-runtime-table' || app.prefix !== table.prefix ||
      !singleWindowsHolder(table) ||
      !a.owners.length || a.owners.some(owner => owner.uid !== table.uid)) return;
  return app;
}

export function windowsName(a: Attribution): string | undefined {
  const app = corroboratedWindows(a);
  return app && (app.name || app.executable.split('/').pop());
}

export function runtimeProcessLabel(e: Pick<RequestEvent, 'attribution'>): string | undefined {
  const a = e.attribution;
  if (!a.runtime_table) return;
  return corroboratedWindows(a) ? 'Windows PID ' + a.runtime_table.windows_handle_holders[0].pid
    : 'Windows PID unavailable';
}

export function requestProcessLabel(e: Pick<RequestEvent, 'attribution'>): string {
  const a = e.attribution;
  if (a.runtime_table || a.status === 'corroborated-runtime-table')
    return runtimeProcessLabel(e) || 'Windows PID unavailable';
  if (a.status === 'corroborated-broker-client') return 'Broker association';
  if (!a.visibility_complete || !a.owners.length) return 'Owner unverified';
  if (a.owners.length > 1) return 'Multiple Linux holders';
  return 'Linux PID ' + a.owners[0].pid;
}

export function identityWarning(a: Attribution): string {
  if (a.reported_wine) return '';
  if (corroboratedWindows(a)) return 'Windows app corroborated';
  if (a.status === 'corroborated-broker-client') return 'Broker association only';
  if (a.runtime_table || a.status === 'corroborated-runtime-table') return 'Windows owner unresolved';
  return a.visibility_complete && a.status === 'directly-associated' && a.application?.key
    ? '' : 'Unverified identity';
}

function isBroker(p: Process, table?: RuntimeTable) {
  return table && table.broker_pid === p.pid && table.broker_start_ticks &&
    table.broker_start_ticks === p.start_ticks && table.uid === p.uid;
}

export function linuxHolder(p: Process, table?: RuntimeTable): string {
  const broker = isBroker(p, table);
  return (broker ? 'Wine broker · ' : '') + 'Linux PID ' + p.pid + ' · start ' + p.start_ticks;
}

export function socketHolders(a: Attribution): string {
  if (!a.visibility_complete || !a.owners.length) return 'Ownership unresolved';
  if (a.owners.length > 1) return 'Shared by multiple Linux processes';
  if (isBroker(a.owners[0], a.runtime_table)) return 'Wine broker is the only observed Linux holder';
  return a.status === 'directly-associated' || a.status === 'corroborated'
    ? 'One verified Linux holder at observation' : 'One visible Linux holder';
}

export function runtimeFields(table: RuntimeTable): Field[] {
  const fields: Field[] = [
    ['Runtime', ['Wine/Proton', table.runtime].filter(Boolean).join(' · ')],
    ['Windows handle holders', table.windows_handle_holders.map(h =>
      `${h.image} · Windows PID ${h.pid} · creation ${h.creation_time}`).join('\n') || 'Unavailable'],
  ];
  if (table.broker_pid > 0) fields.push(['Wine broker', `Linux PID ${table.broker_pid} · start ${table.broker_start_ticks} · transport only`]);
  fields.push(['Socket cookie', table.socket_cookie], ['Verification', table.method]);
  return fields;
}

function currentObservation(r?: RuntimeApplication) {
  return r && !r.display_source && r.application.kind === 'wine' && r.application.key &&
    r.application.revision && r.application.prefix && r.application.prefix === r.evidence.prefix &&
    r.evidence.uid === r.uid && singleWindowsHolder(r.evidence);
}

// An application row may span unrelated socket owners. Never use the last
// socket's broker, PID or observation time to describe the entire group.
export function activityRuntimeFields(row: Row, processes?: Record<string, Process>): Field[] {
  const runtime = row.runtimeApplication;
  if (!runtime) return [];
  const fields: Field[] = [
    ['Windows application', runtime.application.executable],
    ['Wine prefix', runtime.application.prefix || runtime.evidence.prefix],
  ];
  if (!row.rows.length) {
    fields.push(['Identity observation', 'No current socket evidence for this row.']);
    return fields;
  }
  if (row.rows.length > 1) {
    const current = row.rows.filter(s => currentObservation(s.runtime_application)).length;
    fields.push(['Identity observation', `Windows app corroborated on ${current} of ${row.rows.length} listed sockets. Select a connection for its holders and observation details.`]);
    return fields;
  }
  const socket = row.rows[0];
  const observed = socket.runtime_application;
  if (!observed) return fields;
  const source = observed.display_source;
  const at = observed.display_verified_at ? ' · ' + observed.display_verified_at : '';
  if (source) {
    const origin = source === 'established-grant' ? 'Initial authorization'
      : source === 'last-verified-partial-snapshot' ? 'Previously corroborated · incomplete observation'
      : 'Earlier observation';
    fields.push(['Identity observation', origin + at + ' · display only'],
      ['Ownership', 'Earlier evidence below. Current ownership is unconfirmed.']);
  } else {
    fields.push(['Identity observation', currentObservation(observed) ? 'Windows app corroborated' : 'Windows owner unresolved']);
    if (socket.owners.length > 1) fields.push(['Socket ownership', 'Shared by multiple Linux processes']);
  }
  fields.push(...runtimeFields(observed.evidence));
  const holders = socket.owners.map(id => processes?.[id]).filter((p): p is Process => !!p);
  if (holders.length) fields.push(['Visible Linux holders', holders.map(p =>
    linuxHolder(p, observed.evidence)).join('\n')]);
  return fields;
}
