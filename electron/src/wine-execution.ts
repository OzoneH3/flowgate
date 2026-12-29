import type { RequestEvent } from './protocol';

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

const pid = (x: unknown) => Number.isSafeInteger(x) && Number(x) > 0 && Number(x) <= 0xffffffff;
const ticks = (x: unknown) => typeof x === 'string' && /^[1-9][0-9]{0,19}$/.test(x);
export function parseWineExecution(raw: unknown): WineExecution | undefined {
  const w = raw as WineExecution;
  if (!w || !pid(w.windows_pid) || !ticks(w.creation_time) || !pid(w.linux_pid) || !ticks(w.linux_start) ||
      !pid(w.broker_pid) || w.broker_pid === w.linux_pid || !ticks(w.broker_start) || typeof w.provider_sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(w.provider_sha256) ||
      !ticks(w.generation) || (w.runtime !== 'wine' && w.runtime !== 'proton') ||
      typeof w.version !== 'string' || w.version.length < 1 || w.version.length > 256) return;
  return { windows_pid: w.windows_pid, creation_time: w.creation_time, linux_pid: w.linux_pid, linux_start: w.linux_start,
    broker_pid: w.broker_pid, broker_start: w.broker_start, runtime: w.runtime, version: w.version,
    provider_sha256: w.provider_sha256, generation: w.generation };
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
