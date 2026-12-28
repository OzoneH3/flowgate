// Queue diagnostics never grant permission or alter protection state.
export interface QueueHealth {
  state: 'inactive' | 'ready' | 'pressure' | 'unavailable';
  malformed?: true;
  sampled_at?: string;
  sessions?: {
    generation: string; direction: string; queue: number; started_at: string; stopped_at?: string;
    last_issue_at?: string; counters: Record<string, string>; recent_counters?: Record<string, string>;
    kernel?: { sampled_at: string; packets: number; queue_drops: number; user_drops: number };
    last_admission_mask?: number; saturated: boolean; gauges: Record<string, number | string>;
  }[];
  counter_units?: Record<string, string>;
}
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const stamp = (v: unknown): v is string => typeof v === 'string' && v.length <= 64 && Number.isFinite(Date.parse(v));
const decimal = (v: unknown): v is string => typeof v === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(v) && BigInt(v) <= 18446744073709551615n;
const unavailable: QueueHealth = { state: 'unavailable', malformed: true };
// These cumulative first-proof totals are uint64 decimal strings on the wire.
const decimalGauges = new Set([
  'handoff_recoveries', 'handoff_refusals', 'receive_pauses', 'receive_pause_total_ns',
  'receive_pause_max_ns', 'admission_waits', 'admitted_after_wait', 'endpoint_refusals', 'global_refusals',
  'first_proof_admissions', 'first_proof_denied_tails_reclaimed',
  'first_proof_history_evictions', 'first_proof_history_full_observations',
]);
const counterLabels: Record<string, string> = {
  attribution_capacity_rejections: 'Owner lookup capacity reached before a rule decision',
  census_capacity_rejections: 'Ownership census queue full',
  fairness_displacement_rejections: 'Older work displaced to make room',
  deadline_rejections: 'Packet decision deadline elapsed',
  shutdown_rejections: 'Packets rejected during shutdown',
  retention_capacity_rejections: 'Could not hold packets pending a decision',
  retained_deadline_rejections: 'Held-packet deadline elapsed',
  retained_shutdown_rejections: 'Held packets rejected during shutdown',
  parse_rejections: 'Packets that could not be parsed',
  missing_payload_rejections: 'Queue messages missing packet data',
  netlink_overflow_notifications: 'Netlink overflow notifications',
  receive_failures: 'Queue receive failures',
  verdict_failures: 'Failures submitting a packet verdict',
  self_tracking_failures: 'Local connection tracking failures',
  verdict_write_retries: 'Retries submitting a packet verdict',
  verdict_target_gone: 'Packet gone before verdict submission',
};
export function parseQueueHealth(raw: unknown): QueueHealth | undefined {
  if (raw === undefined) return undefined;
  if (!object(raw) || typeof raw.state !== 'string' || !['inactive', 'ready', 'pressure', 'unavailable'].includes(raw.state) || !stamp(raw.sampled_at)) return unavailable;
  const out: QueueHealth = { state: raw.state as QueueHealth['state'], sampled_at: raw.sampled_at };
  if (raw.sessions === undefined) return out; // ordinary peers: no machine counters
  if (!Array.isArray(raw.sessions) || raw.sessions.length > 8 || !object(raw.counter_units) || Object.keys(raw.counter_units).length > 32) return unavailable;
  const units: Record<string, string> = {};
  for (const [key, value] of Object.entries(raw.counter_units)) {
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(key) || typeof value !== 'string' || !['packets', 'notifications', 'operations'].includes(value)) return unavailable;
    units[key] = value as string;
  }
  out.counter_units = units;
  out.sessions = [];
  for (const s of raw.sessions) {
    if (!object(s) || typeof s.generation !== 'string' || !/^[a-f0-9]{32}$/.test(s.generation) || typeof s.direction !== 'string' || !['incoming', 'outgoing', 'both'].includes(s.direction) || !Number.isInteger(s.queue) || Number(s.queue) < 0 || Number(s.queue) > 65535 || !stamp(s.started_at) || (s.stopped_at !== undefined && !stamp(s.stopped_at)) || (s.last_issue_at !== undefined && !stamp(s.last_issue_at)) || !object(s.counters) || Object.keys(s.counters).length > 32 || typeof s.saturated !== 'boolean' || !object(s.gauges) || Object.keys(s.gauges).length > 48) return unavailable;
    const counters: Record<string,string> = {}, gauges: Record<string,number | string> = {};
    for (const [key, value] of Object.entries(s.counters)) { if (!Object.hasOwn(units, key) || !decimal(value)) return unavailable; counters[key] = value; }
    let recent: Record<string, string> | undefined;
    if (s.recent_counters !== undefined) {
      if (!object(s.recent_counters) || Object.keys(s.recent_counters).length > 32) return unavailable;
      recent = {};
      for (const [key, value] of Object.entries(s.recent_counters)) {
        if (!Object.hasOwn(counters, key) || !decimal(value) || BigInt(value) > BigInt(counters[key])) return unavailable;
        recent[key] = value;
      }
    }
    const mask = s.last_admission_mask;
    if (mask !== undefined && (typeof mask !== 'number' || !Number.isInteger(mask) || mask < 0 || mask > 31)) return unavailable;
    let kernel: Session['kernel'];
    for (const [key, value] of Object.entries(s.gauges)) {
      if (!/^[a-z][a-z0-9_]{0,63}$/.test(key)) return unavailable;
      if (key === 'kernel') {
        if (!object(value) || !stamp(value.sampled_at) ||
            ![value.packets, value.queue_drops, value.user_drops, value.sequence].every(
              n => typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= 0xffffffff,
            )) return unavailable;
        kernel = { sampled_at: value.sampled_at, packets: Number(value.packets),
          queue_drops: Number(value.queue_drops), user_drops: Number(value.user_drops) };
      } else if (key === 'mixed_lanes' || key === 'reserved_mixed') {
        if (typeof value !== 'boolean') return unavailable;
      } else if (decimalGauges.has(key)) {
        if (!decimal(value)) return unavailable;
        gauges[key] = value;
      } else {
        if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > 1073741824) return unavailable;
        gauges[key] = value;
      }
    }
    out.sessions.push({ generation: s.generation, direction: String(s.direction), queue: Number(s.queue), started_at: s.started_at, stopped_at: s.stopped_at as string | undefined, last_issue_at: s.last_issue_at as string | undefined, counters, recent_counters: recent, last_admission_mask: mask, gauges, kernel, saturated: s.saturated });
  }
  return out;
}
function localTime(stamp: string): string {
  return new Date(stamp).toLocaleString();
}

function backlog(gauges: Record<string, number | string>): string | undefined {
  const lookup = gauges.attribution_packets;
  const held = gauges.retained_packets;
  if (typeof lookup !== 'number' || typeof held !== 'number') return undefined;
  if (lookup === 0 && held === 0) return 'No packets in owner lookup or held for a decision.';
  return `${lookup} in owner lookup, ${held} held for a decision.`;
}

type Session = NonNullable<QueueHealth['sessions']>[number];

// Only a Both-mode 101/102 pair has dedicated TCP. Shared workers and
// retention are reported once on 101, including work for the other binding.
function pairedPrimary(active: Session[]) {
  if (active.length === 2 && active.every(s => s.direction === 'both') &&
      active.some(s => s.queue === 102)) return active.find(s => s.queue === 101);
}

export function queueHealthNow(connected: boolean, health?: QueueHealth): string {
  if (!connected) return 'Controller disconnected. Live queue status unavailable.';
  if (!health || health.state === 'unavailable') return 'Live queue status unavailable.';
  if (health.state === 'inactive') return 'No active queue.';
  const state = health.state === 'ready' ? 'No queue rejections or I/O issues in the last 30 seconds.'
    : 'The queue recorded an issue in the last 30 seconds.';
  const active = (health.sessions ?? []).filter((s) => !s.stopped_at);
  const shared = pairedPrimary(active);
  const primary = shared ?? (active.length === 1 ? active[0] : undefined);
  const work = primary && backlog(primary.gauges);
  return work ? state + (shared ? ' Shared: ' : ' ') + work : state;
}

// The daemon alone decides whether to warn. Recent counts are bucketed,
// so describe what was recorded without inferring ongoing congestion.
function recentLabel(key: string, count: string): string {
  switch (key) {
    case 'retained_deadline_rejections': return count === '1' ? 'Held packet expired' : 'Held packets expired';
    case 'retention_capacity_rejections': return 'Packet hold refused';
    case 'deadline_rejections': return 'Queue deadline elapsed';
    case 'netlink_overflow_notifications': return 'Recent netlink overflow';
    case 'attribution_capacity_rejections':
    case 'census_capacity_rejections':
    case 'fairness_displacement_rejections': return 'Recent queue limit';
    default: return 'Recent queue issue';
  }
}

export function queueHealthWarning(connected: boolean, health?: QueueHealth): { text: string; title: string; tooltip: string } | undefined {
  if (!connected || !health || health.state === 'ready' || health.state === 'inactive') return undefined;
  const lines = [health.state === 'pressure' ? 'Queue snapshot from when you opened this dialog'
    : health.malformed ? 'The GUI could not read the queue diagnostics returned by the daemon.'
    : 'The daemon reports that queue diagnostics are unavailable.'];
  if (health.sampled_at) lines.push('Sample taken: ' + localTime(health.sampled_at));
  if (!health.sessions?.length) lines.push('This response did not include per-queue counters.');
  const counterLines = (counters: Record<string, string>) => Object.entries(counters).filter(([, value]) => value !== '0').map(([key, value]) => {
    const label = Object.hasOwn(counterLabels, key) ? counterLabels[key] : key.replaceAll('_', ' ');
    const unit = health.counter_units?.[key] ?? '';
    return `${label}: ${BigInt(value).toLocaleString()} ${value === '1' ? unit.slice(0, -1) : unit}`.trimEnd();
  });
  const sessions = health.sessions ?? [];
  const active = sessions.filter(s => !s.stopped_at);
  const shared = pairedPrimary(active);
  for (const s of [...sessions].reverse().sort((a, b) => Number(!!a.stopped_at) - Number(!!b.stopped_at))) {
    lines.push('');
    lines.push(`Queue ${s.queue} · ${s.direction}${s.stopped_at ? ' · ended ' + localTime(s.stopped_at) : ''}`);
    if (s.last_issue_at) lines.push('Last issue: ' + localTime(s.last_issue_at));
    const work = backlog(s.gauges);
    if (work && !s.stopped_at && (!shared || shared === s))
      lines.push((shared ? 'Shared at sample: ' : 'At sample: ') + work);
    if (s.kernel && !s.stopped_at) {
      const k = s.kernel;
      lines.push(`Kernel sample at ${localTime(k.sampled_at)}: ${k.packets} queued.`,
        `Kernel counters (can wrap): ${k.queue_drops} queue drops, ${k.user_drops} userspace delivery drops.`);
    }
    if (s.recent_counters) {
      const recent = counterLines(s.recent_counters);
      lines.push('', 'About the last 30 seconds', ...(recent.length ? recent : ['No recent issues in this queue.']));
      const mask = s.last_admission_mask;
      if (mask !== undefined) {
        const limits = ['per-endpoint limit', 'shared queue limit', 'census queue limit', 'queue stopping', 'reserved capacity for other flows'];
        const hit = limits.filter((_, i) => (mask & (1 << i)) !== 0);
        lines.push('Latest owner lookup rejection: ' + (hit.join(', ') || 'specific limit unavailable'));
      }
    } else {
      lines.push('This daemon supplies session totals only. The recent count by cause is unavailable.');
    }
    const totals = counterLines(s.counters);
    if (totals.length) lines.push('', 'Recorded totals since this queue started (' + localTime(s.started_at) + ')', ...totals);
    if (s.saturated) lines.push('At least one session total has reached its reporting limit.');
  }
  lines.push('', 'Rejections count packet attempts, not confirmed kernel drops. Netlink overflow notifications do not give a lost-packet count. Accounting coverage gaps are separate.');
  const title = lines.join('\n');
  if (health.state !== 'pressure') {
    return { text: 'Queue health unavailable', title, tooltip: 'Queue health unavailable. Open queue diagnostics for details.' };
  }

  // Never infer a recent cause from totals, gauges or an ended session.
  const reporting = shared ? active : active.length === 1 ? active : [];
  const causes = reporting.flatMap(session => Object.entries(session.recent_counters ?? {})
    .filter(([, count]) => count !== '0').map(([key, count]) => ({ session, key, count })));
  const hints = [queueHealthNow(true, health)];
  if (health.sampled_at) hints.push('Sample taken: ' + localTime(health.sampled_at));
  for (const session of reporting) {
    if (shared) hints.push(session === shared ? 'Queue 101 · UDP and shared work' : 'Queue 102 · TCP');
    if (session.last_issue_at) hints.push('Last issue: ' + localTime(session.last_issue_at));
    const recent = counterLines(session.recent_counters ?? {});
    if (recent.length) hints.push('About the last 30 seconds', ...recent.slice(0, 3));
    if (recent.length > 3) hints.push('More causes in queue diagnostics.');
  }
  const expired = causes.find(c => c.key === 'retained_deadline_rejections');
  if (expired) hints.push('Expired packets cannot be released. The app may need to retry.');
  hints.push('Open queue diagnostics');
  const primary = shared && expired ? expired : causes.length === 1 ? causes[0] : undefined;
  let text = causes.length > 1 ? 'Recent queue issues' : 'Recent queue issue';
  if (primary) {
    const { session, key, count } = primary;
    const label = shared && ['receive_failures', 'verdict_failures', 'verdict_write_retries'].includes(key)
      ? 'Queue I/O issue' : recentLabel(key, count);
    text = (shared ? session === shared ? 'Q101 · ' : 'TCP · ' : '') + label;
  }
  return { text, title, tooltip: hints.join('\n') };
}
