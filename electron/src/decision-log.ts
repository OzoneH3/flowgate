// decision-log-v1 consumer: parsing, bounded paging and presentation labels.
// Pure (no Electron/Node APIs) so main, renderer and tests share it. The backend owns
// capture, persistence, authorization and historical truth; nothing here recomputes
// outcomes, infers direction or substitutes current process identity.
import { parseAttributionReasonCode } from './attribution-reason';
export const DECISION_LOG_CAPABILITY = 'decision-log-v1';

export interface LogApplication {
  key: string;
  name: string;
  kind: string;
  executable: string;
  revision: string;
}
// Display evidence only. In particular there is no application key to feed to
// a rule, an application filter or an icon lookup.
interface LogWineReport {
  name: string;
  executable: string;
  prefix: string;
  revision: string;
  pid: number;
}
export interface LogRuleSnapshot {
  target_scope?: string;
  id: string;
  version: string;
  action: string;
  priority: number;
  expires: string;
  disabled: boolean;
  filter: unknown;
}
export interface LogRecord {
  id: string;
  sequence: string;
  time: string;
  generation: string;
  mode: string;
  kind: 'pending' | 'final' | 'gap';
  request_id: string;
  related_request_id?: string;
  aggregation?: {
    observations: number;
    first_seen: string;
    last_seen: string;
    window_ms: number;
  };
  flow?: {
    direction: string;
    protocol: string;
    family: string;
    local: string;
    remote: string;
    interface_index?: number;
  };
  application: LogApplication | null;
  principal_uid: number | null;
  attribution?: { status: string; reason: string; reason_code?: string; wineReport?: LogWineReport };
  decision?: {
    action: string;
    source: string;
    scope: string | null;
    reason: string;
    rule: LogRuleSnapshot | null;
    matching_rules: string[];
    decided_by_uid: number | null;
  };
  verdict?: { state: string; detail: string };
  delivery: string;
  gap?: { dropped?: number; reason: string };
}
export interface LogHealth {
  state: string;
  recording: boolean;
  buffered: number;
  dropped: number;
  write_failures: number;
  last_error: string;
  last_write: string;
  durability_window_ms: number;
  retention: {
    max_records: number;
    max_age_days: number;
    removed?: number;
    removed_through: string;
  };
  counts_withheld: boolean;
  lost_in_failures: number;
  log_id: string;
  oldest: string;
  newest: string;
}
export interface LogPage {
  records: LogRecord[];
  next_before: string;
  newest: string;
  has_more?: boolean;
  log_id: string;
  scope: string;
  health?: LogHealth;
  limitations: string[];
}

const obj = (v: unknown): Record<string, unknown> =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
const str = (v: unknown, max = 4096) => (typeof v === 'string' ? v.slice(0, max) : '');
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
const count = (v: unknown) =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : undefined;
const uid = (v: unknown) => (typeof v === 'number' && Number.isInteger(v) && v >= 0 ? v : null);
const cursor = (v: unknown) => {
  const s = str(v, 32);
  if (s && !/^\d{1,20}$/.test(s)) throw Error('Invalid decision-log cursor');
  return s;
};
export const compareSequence = (a: string, b: string) => {
  const x = BigInt(a),
    y = BigInt(b);
  return x === y ? 0 : x > y ? 1 : -1;
};

// The daemon serializes IPv4-mapped IPv6 sockets with unmapped endpoints.
// Compare the recorded addresses only. Never resolve a name or use the latest
// process with the same PID to fill in a historical record.
function rowEndpoint(address: unknown, port: unknown, family: unknown) {
  if (typeof address !== 'string' || address.length > 45 ||
      typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) return '';
  if (family === 4 && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(address) &&
      address.split('.').every(n => Number(n) <= 255 && String(Number(n)) === n))
    return address + ':' + port;
  if (family !== 6 || !/^[0-9a-fA-F:.]+$/.test(address)) return '';
  try {
    const host = new URL('http://[' + address + ']').hostname;
    const mapped = /^\[::ffff:([a-f0-9]+):([a-f0-9]+)\]$/.exec(host);
    if (!mapped) return host + ':' + port;
    const words = mapped.slice(1).map(s => parseInt(s, 16));
    return words.flatMap(n => [n >> 8, n & 255]).join('.') + ':' + port;
  } catch {
    return '';
  }
}

function logWineReport(r: LogRecord, raw: unknown): LogWineReport | undefined {
  const f = r.flow, w = obj(raw), a = obj(w.application), row = obj(w.row);
  if (r.application || !f || f.direction !== 'outgoing' || f.protocol !== 'tcp' ||
      !f.local || !f.remote || r.principal_uid === null || r.principal_uid !== w.uid ||
      !count(w.broker_pid) || !str(w.broker_start) || !str(w.generation) ||
      !/^[a-f0-9]{16}$/i.test(str(w.cookie)) || !count(row.pid) ||
      !Number.isInteger(row.created) || num(row.created) <= 0 || !str(row.image) ||
      row.state !== 3 || row.scope_id !== 0 || (row.detail_error ?? 0) !== 0 ||
      rowEndpoint(row.address, row.port, row.family) !== f.local ||
      rowEndpoint(row.remote_address, row.remote_port, row.family) !== f.remote ||
      a.kind !== 'wine' || !str(a.key) || !str(a.prefix) || !str(a.revision) || !str(a.executable))
    return undefined;
  return {
    name: str(a.name, 256) || str(a.executable).split('/').pop() || 'Wine program',
    executable: str(a.executable), prefix: str(a.prefix), revision: str(a.revision, 256),
    pid: num(row.pid),
  };
}

export function parseRecord(raw: unknown): LogRecord {
  const r = obj(raw);
  const id = str(r.id, 256),
    sequence = cursor(r.sequence),
    kind = str(r.kind);
  if (!id || !sequence || !['pending', 'final', 'gap'].includes(kind))
    throw Error('Invalid decision-log record');
  const record: LogRecord = {
    id,
    sequence,
    time: str(r.time, 64),
    generation: str(r.generation, 64),
    mode: str(r.mode, 64),
    kind: kind as LogRecord['kind'],
    request_id: str(r.request_id, 256),
    application: null,
    principal_uid: uid(r.principal_uid),
    delivery: str(r.delivery, 64),
  };
  if (kind === 'gap') {
    const g = obj(r.gap);
    const dropped = count(g.dropped);
    record.gap = { reason: str(g.reason), ...(dropped === undefined ? {} : { dropped }) };
    return record;
  }
  const related = str(r.related_request_id, 256);
  if (related) record.related_request_id = related;
  const aggregation = obj(r.aggregation);
  const observations = count(aggregation.observations);
  const window = count(aggregation.window_ms);
  const first = str(aggregation.first_seen, 64);
  const last = str(aggregation.last_seen, 64);
  if (observations !== undefined && window !== undefined && first && last)
    record.aggregation = { observations, first_seen: first, last_seen: last, window_ms: window };
  const f = obj(r.flow);
  record.flow = {
    direction: str(f.direction, 32),
    protocol: str(f.protocol, 16),
    family: str(f.family, 16),
    local: str(f.local, 128),
    remote: str(f.remote, 128),
    interface_index: typeof f.interface_index === 'number' ? f.interface_index : undefined,
  };
  if (r.application) {
    const a = obj(r.application);
    record.application = {
      key: str(a.key, 512),
      name: str(a.name, 256),
      kind: str(a.kind, 64),
      executable: str(a.executable),
      revision: str(a.revision, 256),
    };
  }
  if (r.attribution) {
    const a = obj(r.attribution);
    record.attribution = { status: str(a.status, 64), reason: str(a.reason), reason_code: parseAttributionReasonCode(a.reason_code) };
    const report = logWineReport(record, a.reported_wine);
    if (report) record.attribution.wineReport = report;
  }
  if (r.decision) {
    const d = obj(r.decision);
    let rule: LogRuleSnapshot | null = null;
    if (d.rule) {
      const s = obj(d.rule);
      rule = {
        target_scope: typeof s.target_scope === 'string' ? s.target_scope.slice(0,64) : undefined,
        id: str(s.id, 256),
        version: str(typeof s.version === 'number' ? String(s.version) : s.version, 32),
        action: str(s.action, 32),
        priority: num(s.priority),
        // Zero time means no expiry.
        expires: str(s.expires, 64).startsWith('0001-01-01') ? '' : str(s.expires, 64),
        disabled: s.disabled === true,
        filter: s.filter ?? null,
      };
    }
    record.decision = {
      action: str(d.action, 32),
      source: str(d.source, 64),
      scope: typeof d.scope === 'string' ? d.scope.slice(0, 32) : null,
      reason: str(d.reason),
      rule,
      matching_rules: (Array.isArray(d.matching_rules) ? d.matching_rules : [])
        .slice(0, 64)
        .map((v) => str(v, 256)),
      decided_by_uid: uid(d.decided_by_uid),
    };
  }
  if (r.verdict) {
    const v = obj(r.verdict);
    record.verdict = { state: str(v.state, 64), detail: str(v.detail) };
  }
  return record;
}

export function parseHealth(raw: unknown): LogHealth | undefined {
  if (!raw) return undefined;
  const h = obj(raw),
    retention = obj(h.retention);
  return {
    state: str(h.state, 32),
    recording: h.recording === true,
    buffered: num(h.buffered),
    dropped: num(h.dropped),
    write_failures: num(h.write_failures),
    last_error: str(h.last_error),
    last_write: str(h.last_write, 64),
    durability_window_ms: num(h.durability_window_ms),
    counts_withheld: h.counts_withheld === true,
    lost_in_failures: num(h.lost_in_failures),
    log_id: str(h.log_id, 128),
    retention: {
      max_records: num(retention.max_records),
      max_age_days: num(retention.max_age_days),
      removed: typeof retention.removed === 'number' ? retention.removed : undefined,
      removed_through: cursor(retention.removed_through),
    },
    oldest: cursor(h.oldest),
    newest: cursor(h.newest),
  };
}

export function parsePage(raw: unknown): LogPage {
  const p = obj(raw);
  if (!Array.isArray(p.records) || p.records.length > 100) throw Error('Invalid decision-log page');
  if (p.scope !== 'machine' && p.scope !== 'self') throw Error('Invalid decision-log scope');
  return {
    records: p.records.map(parseRecord),
    next_before: cursor(p.next_before),
    newest: cursor(p.newest),
    has_more: typeof p.has_more === 'boolean' ? p.has_more : undefined,
    log_id: str(p.log_id ?? obj(p.health).log_id, 128),
    scope: p.scope,
    health: parseHealth(p.health),
    limitations: (Array.isArray(p.limitations) ? p.limitations : [])
      .slice(0, 16)
      .map((v) => str(v, 512)),
  };
}

// Only filters the backend implements server-side.
export interface LogFilter {
  since?: string;
  until?: string;
  direction?: 'incoming' | 'outgoing';
  action?: 'allow' | 'block' | 'pending';
  source?: string;
  application?: { key: string; name: string };
}
export const LOG_SOURCES = [
  'rule',
  'user',
  'timeout',
  'attribution',
  'capacity',
  'policy_change',
  'identity_changed',
  'default_ask',
  'rule_edit',
  'shutdown',
];
export function validateFilter(v: unknown): LogFilter {
  const f = obj(v),
    out: LogFilter = {};
  for (const k of Object.keys(f))
    if (!['since', 'until', 'direction', 'action', 'source', 'application'].includes(k))
      throw Error('Invalid decision-log filter');
  for (const k of ['since', 'until'] as const)
    if (f[k] !== undefined) {
      if (typeof f[k] !== 'string' || !Number.isFinite(Date.parse(f[k] as string)))
        throw Error('Invalid time range');
      out[k] = new Date(f[k] as string).toISOString();
    }
  if (f.direction !== undefined) {
    if (!['incoming', 'outgoing'].includes(f.direction as string)) throw Error('Invalid direction');
    out.direction = f.direction as LogFilter['direction'];
  }
  if (f.action !== undefined) {
    if (!['allow', 'block', 'pending'].includes(f.action as string)) throw Error('Invalid action');
    out.action = f.action as LogFilter['action'];
  }
  if (f.source !== undefined) {
    if (!LOG_SOURCES.includes(f.source as string)) throw Error('Invalid source');
    out.source = f.source as string;
  }
  if (f.application !== undefined) {
    const a = obj(f.application);
    if (typeof a.key !== 'string' || !a.key || a.key.length > 512)
      throw Error('Invalid application');
    out.application = { key: a.key, name: str(a.name, 256) };
  }
  return out;
}
export const filterQuery = (f: LogFilter) => ({
  ...(f.since ? { since: f.since } : {}),
  ...(f.until ? { until: f.until } : {}),
  ...(f.direction ? { direction: f.direction } : {}),
  ...(f.action ? { action: f.action } : {}),
  ...(f.source ? { source: f.source } : {}),
  ...(f.application ? { application: f.application.key } : {}),
});
export const isFiltered = (f: LogFilter) => Object.keys(filterQuery(f)).length > 0;

export type LogRequest = (query: Record<string, unknown>) => Promise<LogPage>;
export class LogError extends Error {
  constructor(
    message: string,
    public code: string,
  ) {
    super(message);
  }
}
export interface LogView {
  session: number;
  accessRevision: number;
  status: 'idle' | 'loading' | 'ready' | 'disconnected' | 'error';
  error?: { code: string; message: string };
  records: LogRecord[];
  health?: LogHealth;
  scope: string;
  limitations: string[];
  live: boolean;
  newAvailable: boolean;
  hasOlder: boolean;
  busy: boolean;
  retainedLimit: boolean;
  filter: LogFilter;
  filtered: boolean;
  notice: string;
}

// One query session per filter. Responses carry their session and are dropped when stale.
// Rows are deduplicated by stable ID, ordered by backend sequence and bounded.
export class DecisionLogStore {
  private session = 0;
  private accessRevision = 0;
  private records = new Map<string, LogRecord>();
  private order: LogRecord[] = [];
  private nextBefore = '';
  private newest = '';
  private logId = '';
  private filter: LogFilter = {};
  private inFlight = false;
  private runToken = 0;
  private state: Pick<LogView, 'status' | 'error' | 'health' | 'scope' | 'limitations'> = {
    status: 'idle',
    scope: '',
    limitations: [],
  };
  private live = true;
  private newAvailable = false;
  private retainedLimit = false;
  private notice = '';
  constructor(
    private request: LogRequest,
    private maxRows = 1000,
    private pageSize = 100,
    private catchUpPages = 5,
    private accessReset?: (revision: number) => void,
  ) {}
  view(): LogView {
    return {
      session: this.session,
      accessRevision: this.accessRevision,
      ...this.state,
      records: this.order,
      live: this.live,
      newAvailable: this.newAvailable,
      hasOlder: !!this.nextBefore && !this.retainedLimit,
      busy: this.inFlight,
      retainedLimit: this.retainedLimit,
      filter: this.filter,
      filtered: isFiltered(this.filter),
      notice: this.notice,
    };
  }
  get(id: string) {
    return this.records.get(id);
  }
  resetAccess(scope = '') {
    this.logId = '';
    this.reset({});
    this.state = { status: 'loading', scope, limitations: [] };
    this.inFlight = false;
    this.runToken++;
    this.accessRevision++;
    this.accessReset?.(this.accessRevision);
  }
  private reset(filter: LogFilter, notice = '') {
    this.session++;
    this.filter = filter;
    this.records.clear();
    this.order = [];
    this.nextBefore = '';
    this.newest = '';
    this.newAvailable = false;
    this.retainedLimit = false;
    this.notice = notice;
    this.state = { ...this.state, status: 'loading', error: undefined };
  }
  setFilter(filter: LogFilter) {
    this.reset(filter);
    this.inFlight = false;
    this.runToken++;
    return this.tick();
  }
  disconnected(message: string) {
    // Retain already-loaded historical rows; they remain backend-recorded history.
    this.state = {
      ...this.state,
      status: 'disconnected',
      error: { code: 'disconnected', message },
    };
  }
  private merge(records: LogRecord[]) {
    let added = 0;
    for (const r of records)
      if (!this.records.has(r.id)) {
        this.records.set(r.id, r);
        added++;
      }
    if (!added) return 0;
    this.order = [...this.records.values()].sort((a, b) => compareSequence(b.sequence, a.sequence));
    if (this.order.length > this.maxRows) {
      for (const r of this.order.slice(this.maxRows)) this.records.delete(r.id);
      this.order = this.order.slice(0, this.maxRows);
      this.nextBefore = this.order.at(-1)!.sequence;
    }
    const top = this.order[0]?.sequence;
    if (top && (!this.newest || compareSequence(top, this.newest) > 0)) this.newest = top;
    return added;
  }
  private apply(page: LogPage) {
    if (this.state.scope && page.scope !== this.state.scope) {
      // The page may use a cursor from a different visibility scope.
      this.resetAccess(page.scope);
      return false;
    }
    if (page.log_id && this.logId && page.log_id !== this.logId) {
      // A different/recreated log: cursors are meaningless; restart without mixing sequences.
      this.logId = page.log_id;
      this.reset(this.filter, 'The decision log was replaced; the view restarted.');
      return false;
    }
    if (page.log_id) this.logId = page.log_id;
    this.state = {
      status: 'ready',
      health: page.health,
      scope: page.scope,
      limitations: page.limitations,
    };
    return true;
  }
  private async run(fn: (session: number) => Promise<void>) {
    if (this.inFlight) return;
    this.inFlight = true;
    // Internal restarts change the session but not the run; setFilter abandons the run.
    const token = ++this.runToken,
      session = this.session;
    try {
      await fn(session);
    } catch (e) {
      // A catch-up restart can change the session within the same run.
      // A filter or access change invalidates the run itself.
      if (token !== this.runToken) return;
      const code = e instanceof LogError ? e.code : 'disconnected';
      if (code === 'invalid_cursor') {
        this.reset(this.filter, 'Saved position is no longer valid; the view restarted.');
        return;
      }
      if (code === 'disconnected') this.disconnected((e as Error).message);
      else
        this.state = {
          ...this.state,
          status: 'error',
          error: { code, message: (e as Error).message },
        };
    } finally {
      if (token === this.runToken) this.inFlight = false;
    }
  }
  private query(extra: Record<string, unknown>) {
    // Cursor requests carry log_id so the backend rejects cursors from a replaced log.
    const scoped = (extra.before || extra.after) && this.logId ? { log_id: this.logId } : {};
    return this.request({ limit: this.pageSize, ...filterQuery(this.filter), ...scoped, ...extra });
  }
  // Periodic refresh: initial page, live catch-up, or (paused) new-record detection only.
  tick() {
    return this.run(async (session) => {
      if (!this.order.length && this.state.status !== 'ready') {
        const page = await this.query({});
        if (session !== this.session || !this.apply(page)) return;
        this.merge(page.records);
        this.nextBefore = page.next_before;
        return;
      }
      if (!this.live) {
        const page = await this.query({ limit: 1 });
        if (session !== this.session || !this.apply(page)) return;
        const top = page.records[0]?.sequence;
        this.newAvailable = !!top && (!this.newest || compareSequence(top, this.newest) > 0);
        return;
      }
      await this.catchUp(session);
    });
  }
  private async catchUp(session: number) {
    if (!this.newest) {
      const page = await this.query({});
      if (session !== this.session || !this.apply(page)) return;
      this.merge(page.records);
      this.nextBefore ||= page.next_before;
      return;
    }
    for (let i = 0; i < this.catchUpPages; i++) {
      const page = await this.query({ after: this.newest });
      if (session !== this.session || !this.apply(page)) return;
      this.merge(page.records);
      const more = page.has_more ?? page.records.length === this.pageSize;
      if (!more) {
        this.newAvailable = false;
        return;
      }
    }
    // Too far behind to follow page by page: restart at the newest page instead of
    // pretending the intervening records were displayed.
    this.reset(
      this.filter,
      'Many new records arrived; showing the newest. Older ones remain available below.',
    );
    const restartedSession = this.session;
    const page = await this.query({});
    if (restartedSession !== this.session || !this.apply(page)) return;
    this.merge(page.records);
    this.nextBefore = page.next_before;
  }
  loadOlder() {
    return this.run(async (session) => {
      if (!this.nextBefore || this.retainedLimit) return;
      if (this.order.length >= this.maxRows) {
        this.retainedLimit = true;
        return;
      }
      const page = await this.query({ before: this.nextBefore });
      if (session !== this.session || !this.apply(page)) return;
      this.merge(page.records);
      this.nextBefore = page.next_before;
      if (this.order.length >= this.maxRows && this.nextBefore) this.retainedLimit = true;
    });
  }
  setLive(live: boolean) {
    this.live = live;
    if (live) return this.tick();
  }
}

// The user grants retry permission separately from any per-connection verdict.
export function isRetryGrant(r: LogRecord) {
  return r.kind === 'final' && !!r.related_request_id && !r.request_id &&
    r.decision?.source === 'user' && r.decision.action === 'allow' &&
    (r.decision.scope === 'wine-process' || r.decision.scope === 'wine-retries') &&
    r.verdict?.state === 'none';
}

const SOURCE_LABELS: Record<string, string> = {
  rule: 'Rule',
  user: 'User decision',
  temporary_wine_consent: 'Retry permission',
  timeout: 'No answer (timeout)',
  attribution: 'Attribution failure',
  capacity: 'Capacity limit',
  policy_change: 'Policy change',
  identity_changed: 'Identity changed',
  default_ask: 'Default: ask',
  rule_edit: 'Rule saved while pending',
  shutdown: 'Daemon stopped while pending',
};
export const sourceLabel = (s: string) => SOURCE_LABELS[s] || s || '—';
export function logApplicationName(r: LogRecord) {
  const report = r.attribution?.wineReport;
  return r.application?.name || r.application?.executable.split('/').pop() ||
    (report ? 'Wine · ' + report.name : 'Unidentified');
}
export const dropAfterAllow = (r: LogRecord) =>
  r.kind === 'final' && r.decision?.action === 'allow' && r.verdict?.state === 'drop_submitted';
export function outcomeLabel(r: LogRecord) {
  if (r.kind === 'gap') return 'Records lost';
  if (r.kind === 'pending') return 'Pending record';
  if (isRetryGrant(r)) return 'Retry grant';
  if (dropAfterAllow(r)) return 'Drop submitted';
  const a = r.decision?.action;
  return a === 'allow' ? 'Allowed' : a === 'block' ? 'Blocked' : a || 'Unknown';
}
export function scopeLabel(s: string | null | undefined) {
  if (!s) return '';
  return (
    {
      once: 'Once',
      'wine-always': 'Always allow (Wine)',
      'wine-remember': 'Remember for holder checks (Wine)',
      'wine-process': 'Until this program exits',
      'wine-retries': '5 minutes',
      application: 'Remembered for application',
      persistent: 'Remembered (saved rule)',
    }[s] || s
  );
}
const VERDICTS: Record<string, string> = {
  accept_submitted: 'Accept verdict submitted to kernel',
  drop_submitted: 'Drop verdict submitted to kernel',
  submission_failed: 'Verdict submission failed',
  held: 'Packets held awaiting an answer',
  deferred: 'Verdict deferred',
  none: 'No kernel verdict',
};
export const verdictLabel = (s: string | undefined) => (s ? VERDICTS[s] || s : '—');
export const directionLabel = (d: string | undefined) =>
  d === 'incoming' ? 'Incoming' : d === 'outgoing' ? 'Outgoing' : d || '—';
export function reasonSummary(r: LogRecord) {
  if (r.kind === 'gap') return r.gap?.reason || 'Records were not recorded';
  const d = r.decision;
  if (!d) return '—';
  const parts = [sourceLabel(d.source)];
  if (d.scope) parts.push(scopeLabel(d.scope));
  if (d.rule) parts.push(`rule v${d.rule.version}`);
  if (r.verdict?.state === 'submission_failed') parts.push('verdict failed');
  return parts.join(' · ');
}
export function healthSummary(h: LogHealth | undefined) {
  if (!h) return { level: 'unknown', text: 'Logging health not reported' };
  const notes: string[] = [];
  if (h.counts_withheld) notes.push('loss counters withheld on this connection');
  if (h.dropped) notes.push(`${h.dropped} records dropped`);
  if (h.lost_in_failures) notes.push(`${h.lost_in_failures} lost in write failures`);
  if (h.write_failures) notes.push(`${h.write_failures} write failures`);
  if (h.last_error) notes.push(h.last_error);
  const level =
    h.state === 'ok' && h.recording && !h.dropped && !h.write_failures && !h.lost_in_failures
      ? 'ok'
      : h.state === 'unavailable'
        ? 'error'
        : 'warning';
  const head =
    h.state === 'ok'
      ? h.recording
        ? 'Recording'
        : 'Not recording'
      : h.state === 'read_only'
        ? 'History read-only (not recording)'
        : h.state === 'degraded'
          ? 'Logging degraded'
          : h.state === 'unavailable'
            ? 'Log unavailable'
            : h.state;
  const retention = h.retention.max_records
    ? `retention ${h.retention.max_records.toLocaleString('en-US')} records / ${h.retention.max_age_days} days`
    : '';
  const removed = h.retention.removed
    ? `${h.retention.removed} older records removed by retention`
    : '';
  return { level, text: [head, ...notes, removed, retention].filter(Boolean).join(' · ') };
}

export function logCopyRequest(value: unknown): { id: string; endpoint?: 'local' | 'remote'; outcomeOf?: string } {
  const v = typeof value === 'string' ? { id: value } : obj(value);
  if (
    typeof v.id !== 'string' ||
    !v.id ||
    v.id.length > 256 ||
    Object.keys(v).some((k) => !['id', 'endpoint', 'outcomeOf'].includes(k)) ||
    (v.outcomeOf !== undefined && (typeof v.outcomeOf !== 'string' || !v.outcomeOf || v.outcomeOf.length > 64)) ||
    (v.endpoint !== undefined && v.endpoint !== 'local' && v.endpoint !== 'remote')
  )
    throw Error('Invalid log copy request');
  return { id: v.id, endpoint: v.endpoint as 'local' | 'remote' | undefined, ...(v.outcomeOf ? { outcomeOf: v.outcomeOf as string } : {}) };
}
