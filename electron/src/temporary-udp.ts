// Main-process client only. Never hand a renderer the socket, preview token,
// an unrestricted IPC method or a way to assert identity or packet delivery.
import { call, type Backend } from './backend';
import type { Reply } from './protocol';
import { performance } from 'node:perf_hooks';

export const TEMPORARY_UDP = 'temporary-udp-v1';
export const TEMPORARY_UDP_AUTO = 'temporary-udp-auto-review-v1';
export const TEMPORARY_UDP_INTERACTIVE = 'temporary-udp-interactive-preview-v1';
export const TEMPORARY_UDP_WAKE = 'temporary-udp-wakeup-v1';
export const defaults = Object.freeze({
  decision: 'block',
  target: 'exact',
  duration_ms: 120000,
  reply: 'same-socket',
  autoApprove: false,
});
export const disclosure =
  'This permission applies to every account on this computer. An unidentified app could have a hidden Block or Ask rule. Confirmed restrictions still apply. Replies require the same socket after a permitted send. Ending permission cannot recall packets already released.';
type Policy = 'positive-clearance' | 'informed';
type Choice = 'exact' | 'one-port';
type Zone = 'internet' | 'local';
type Acknowledgement =
  | 'machine_acknowledged'
  | 'hidden_risk_acknowledged'
  | 'changing_acknowledged'
  | 'duration_chosen'
  | 'future_acknowledged';
export type Consent = Partial<Record<Acknowledgement, boolean>>;
type Attachment = { network: string; interface: string; attachment: string };
type Service = { zone: Zone; policy: Policy; port: number };
export type Scope = Attachment &
  Service & {
    protocol: 'udp4';
    machine_wide: true;
    target: Choice;
    peer?: string;
    reply: 'same-socket';
    reply_idle_ms: number;
    duration_ms: number;
  };
export type Permission = Scope & {
  permission_id: string;
  epoch: string;
  start_ns: string;
  end_ns: string;
  review_id?: string;
};
export type AutoReview = Attachment &
  Pick<Service, 'zone' | 'policy'> & {
    auto_id: string;
    mode: 'retained' | 'retry-only';
  };
export type Review = Attachment &
  Service & {
    review_id: string;
    created_ns: string;
    end_ns: string;
    state: string;
    automatic?: boolean;
    decision: 'block';
    protocol: 'udp4';
    mode: 'retained' | 'retry-only';
    flow_count: number;
    peers: string[];
    flows: { local: string; remote: string; reason: string }[];
    retained: number;
    original: string;
    first_cutoff_ns: string;
    retry_required: boolean;
    actions: string[];
    reason?: string;
  };
export type Preview = {
  review_id?: string;
  kind: 'answer' | 'advance';
  expires_ns: string;
  scope: Scope;
  notice: string;
  requires: Acknowledgement[];
  warnings: string[];
  original: string;
  first_cutoff_ns: string;
  retained: number;
  retry_required: boolean;
  future: string;
};
export type Outcome = {
  sequence: string;
  at_ns: string;
  code: string;
  reason?: string;
  direction?: string;
  review_id?: string;
  permission_id?: string;
  epoch?: string;
  item_id?: string;
};
export type State = {
  version: 1;
  supported: boolean;
  authorized: boolean;
  available: boolean;
  state: string;
  reason?: string;
  actions: string[];
  session?: string;
  revision?: string;
  at_ns?: string;
  sequence?: string;
  attachments?: Attachment[];
  features?: {
    protocol: 'udp4';
    reply: 'same-socket';
    default_decision: 'block';
    machine_wide: true;
    policies: Policy[];
    zones: Zone[];
    targets: Choice[];
    watch_modes: Review['mode'][];
    max_flows: number;
    max_permissions: number;
    watch_duration_ms: number;
    preview_lifetime_ms: number;
    interactive_preview_ms?: number;
    auto_cooldown_ms?: number;
    default_duration_ms: number;
    min_duration_ms: number;
    max_duration_ms: number;
    reply_idle_ms: number;
    outcome_limit: number;
  };
  auto_review?: AutoReview;
  inspection?: Review;
  review?: Review;
  permissions: Permission[];
  preview?: Preview;
  receipt?: {
    at_ns: string;
    code: string;
    reason?: string;
    permission?: Permission;
    review_id?: string;
  };
  notification?: Outcome;
  outcomes?: Outcome[];
  next?: string;
  gap?: boolean;
  more?: boolean;
};
export type Stamp = Pick<Required<State>, 'session' | 'revision' | 'at_ns'> &
  Pick<Attachment, 'interface' | 'attachment'>;
export type AutoReviewRequest = Stamp & Pick<AutoReview, 'zone' | 'policy' | 'mode'>;
export type Watch = Stamp &
  Pick<Service, 'zone' | 'policy'> & { mode: 'retained' | 'retry-only' } & (
    { port: number; first_observed_port?: never } | { port?: never; first_observed_port: true }
  );
export type Selection = Stamp &
  Service & { duration_ms?: number; interactive?: boolean } & (
    { kind: 'advance'; review_id?: never } | { kind: 'answer'; review_id: string }
  ) &
  ({ target: 'one-port'; peer?: never } | { target?: 'exact'; peer: string });

function check(condition: unknown): asserts condition {
  if (!condition) throw Error('Invalid temporary UDP v1 state');
}
function decimal(s: unknown, zero = false): bigint {
  check(typeof s === 'string' && /^(0|[1-9]\d{0,19})$/.test(s));
  const n = BigInt(s);
  check(n <= 18446744073709551615n && (zero || n !== 0n));
  return n;
}
const bounded = (x: unknown, a: number, b: number) =>
  typeof x === 'number' && Number.isSafeInteger(x) && x >= a && x <= b;
const strings = (x: unknown, n: number) =>
  Array.isArray(x) &&
  x.length <= n &&
  x.every((s) => typeof s === 'string' && s.length > 0 && s.length <= 96);
const ipv4 = (s: unknown) =>
  typeof s === 'string' &&
  s.split('.').length === 4 &&
  s.split('.').every((n) => /^(0|[1-9]\d{0,2})$/.test(n) && Number(n) <= 255);
function attachment(a: Attachment) {
  check(
    typeof a.network === 'string' &&
      a.network === a.interface &&
      /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/.test(a.interface),
  );
  decimal(a.attachment);
}
function service(s: Service, waiting = false) {
  check(
    bounded(s.port, waiting ? 0 : 1, 65535) &&
      ['positive-clearance', 'informed'].includes(s.policy) &&
      ['internet', 'local'].includes(s.zone),
  );
}
function scope(s: Scope) {
  attachment(s);
  service(s);
  check(
    s.protocol === 'udp4' &&
      s.reply === 'same-socket' &&
      s.machine_wide === true &&
      s.reply_idle_ms === 30000,
  );
  check(
    bounded(s.duration_ms, 1000, 900000) &&
      ((s.target === 'exact' && ipv4(s.peer)) || (s.target === 'one-port' && s.peer === undefined)),
  );
}
function permission(l: Permission) {
  scope(l);
  check(/^s[0-7]$/.test(l.permission_id));
  decimal(l.epoch);
  if (l.review_id !== undefined) decimal(l.review_id);
  check(decimal(l.end_ns) - decimal(l.start_ns) === BigInt(l.duration_ms) * 1000000n);
}
function outcome(e: Outcome) {
  decimal(e.at_ns);
  decimal(e.sequence);
  if (e.review_id !== undefined) decimal(e.review_id);
  if (e.item_id !== undefined) decimal(e.item_id);
  if (e.epoch !== undefined) decimal(e.epoch);
  check(typeof e.code === 'string' && /^[a-z0-9_-]{1,64}$/.test(e.code));
}
function parseReview(q: Review) {
  attachment(q);
  service(q, q.state !== 'pending');
  check(q.automatic === undefined || typeof q.automatic === 'boolean');
  decimal(q.review_id);
  check(decimal(q.end_ns) > decimal(q.created_ns));
  check(
    ['retained', 'retry-only'].includes(q.mode) && q.protocol === 'udp4' && q.decision === 'block',
  );
  check(strings(q.actions, 12) && strings(q.peers, 32) && q.peers.every(ipv4));
  check(Array.isArray(q.flows) && bounded(q.flow_count, 0, 32) && q.flow_count === q.flows.length);
  check(
    q.flows.every(
      (f) =>
        typeof f.local === 'string' && typeof f.remote === 'string' && typeof f.reason === 'string',
    ),
  );
  check(
    bounded(q.retained, 0, 64) &&
      typeof q.retry_required === 'boolean' &&
      typeof q.original === 'string',
  );
  const cutoff = decimal(q.first_cutoff_ns, true);
  check(cutoff <= decimal(q.end_ns) && (q.mode !== 'retry-only' || (q.retained === 0 && !cutoff)));
}
function parsePreview(p: Preview) {
  scope(p.scope);
  decimal(p.expires_ns);
  decimal(p.first_cutoff_ns, true);
  check(
    (p.kind === 'answer' && decimal(p.review_id) > 0n) ||
      (p.kind === 'advance' && p.review_id === undefined),
  );
  check(
    typeof p.notice === 'string' &&
      p.notice.length > 0 &&
      strings(p.warnings, 16) &&
      strings(p.requires, 5),
  );
  check(
    p.requires.includes('machine_acknowledged') &&
      p.requires.includes('hidden_risk_acknowledged') === (p.scope.policy === 'informed'),
  );
  check(
    p.requires.includes('changing_acknowledged') === (p.scope.target === 'one-port') &&
      p.requires.includes('duration_chosen') === (p.scope.duration_ms !== defaults.duration_ms),
  );
  check(
    bounded(p.retained, 0, 64) &&
      typeof p.retry_required === 'boolean' &&
      p.requires.includes('future_acknowledged') === p.retry_required,
  );
}
export function parseTemporaryUDP(raw: unknown): State {
  const s = raw as State;
  check(
    s &&
      s.version === 1 &&
      typeof s.supported === 'boolean' &&
      typeof s.authorized === 'boolean' &&
      typeof s.available === 'boolean',
  );
  check(
    strings(s.actions, 24) &&
      ['unavailable', 'idle', 'waiting', 'pending', 'active'].includes(s.state),
  );
  check(Array.isArray(s.permissions) && s.permissions.length <= 8);
  if (!s.authorized || !s.supported)
    check(
      !s.available &&
        !s.review &&
        !s.auto_review &&
        !s.permissions.length &&
        !s.preview &&
        !s.receipt &&
        !s.inspection &&
        !s.attachments &&
        !s.actions.length &&
        !s.outcomes &&
        !s.notification,
    );
  if (s.features) {
    const f = s.features;
    check(
      s.supported &&
        f.protocol === 'udp4' &&
        f.reply === 'same-socket' &&
        f.default_decision === 'block' &&
        f.machine_wide === true &&
        f.default_duration_ms === defaults.duration_ms &&
        f.min_duration_ms === 1000 &&
        f.max_duration_ms === 900000 &&
        f.watch_duration_ms === 120000 &&
        f.reply_idle_ms === 30000 &&
        f.preview_lifetime_ms === 3000 &&
        (f.interactive_preview_ms === undefined || f.interactive_preview_ms === 30000) &&
        (f.auto_cooldown_ms === undefined || f.auto_cooldown_ms === 30000) &&
        f.max_flows === 32 &&
        f.max_permissions === 8 &&
        f.outcome_limit === 256,
    );
    for (const [choices, supported] of [
      [f.policies, ['positive-clearance', 'informed']],
      [f.zones, ['local', 'internet']],
      [f.targets, ['exact', 'one-port']],
      [f.watch_modes, ['retained', 'retry-only']],
    ] as const) {
      check(
        strings(choices, 2) &&
          choices.length === 2 &&
          supported.every((option) => (choices as string[]).includes(option)),
      );
    }
  }
  check(s.available === (s.state !== 'unavailable'));
  if (s.available) {
    check(
      s.review
        ? s.review.state === s.state && ['waiting', 'pending'].includes(s.state)
        : s.state === (s.permissions.length ? 'active' : 'idle'),
    );
    check(
      s.authorized &&
        s.supported &&
        s.state !== 'unavailable' &&
        Array.isArray(s.attachments) &&
        s.attachments.length >= 1 &&
        s.attachments.length <= 2,
    );
    decimal(s.at_ns);
    decimal(s.session);
    decimal(s.revision);
    decimal(s.sequence, true);
  }
  s.attachments?.forEach(attachment);
  if (s.auto_review) {
    const a = s.auto_review;
    decimal(a.auto_id);
    attachment(a);
    service({ ...a, port: 0 }, true);
    check(['retained', 'retry-only'].includes(a.mode));
    if (s.available)
      check(
        s.attachments?.some((n) => n.interface === a.interface && n.attachment === a.attachment),
      );
  }
  if (s.review?.automatic) {
    const a = s.auto_review;
    check(
      a &&
        a.interface === s.review.interface &&
        a.attachment === s.review.attachment &&
        a.zone === s.review.zone &&
        a.policy === s.review.policy &&
        a.mode === s.review.mode &&
        s.review.state === 'pending',
    );
  }
  s.permissions.forEach(permission);
  if (s.inspection) parseReview(s.inspection);
  if (s.review) parseReview(s.review);
  if (s.preview) {
    parsePreview(s.preview);
    check(
      s.preview.kind === 'answer'
        ? s.review?.state === 'pending' && s.review.review_id === s.preview.review_id
        : !s.review,
    );
    const v = s.preview;
    check(v.future === 'eligible_unidentified_sends_only' && typeof v.original === 'string');
    if (
      v.scope.target === 'exact' &&
      s.review &&
      s.review.peers.length > 1 &&
      s.review.mode === 'retained'
    )
      check(v.original === 'peer-window-unknown' && v.first_cutoff_ns === '0' && v.retry_required);
  }
  if (s.receipt) {
    decimal(s.receipt.at_ns);
    if (s.receipt.review_id !== undefined) decimal(s.receipt.review_id);
    if (s.receipt.permission) {
      check(s.receipt.code === 'permission_activated');
      permission(s.receipt.permission);
    } else check(s.receipt.code === 'permission_refused' && typeof s.receipt.reason === 'string');
  }
  if (s.notification) outcome(s.notification);
  if (s.outcomes) {
    check(Array.isArray(s.outcomes) && s.outcomes.length <= 32);
    s.outcomes.forEach(outcome);
  }
  if (s.next !== undefined) decimal(s.next, true);
  if (s.more !== undefined) check(typeof s.more === 'boolean');
  if (s.gap !== undefined) check(typeof s.gap === 'boolean');
  return s;
}

// Call on the main process. Elapsed time starts before writing the request,
// charging transport delay to every clock. Never synthesize a reply timer.
export function display(s: State, elapsedMs: number, target: Choice = 'exact') {
  const elapsed = Math.ceil(elapsedMs);
  if (!s.available || elapsedMs < 0 || !bounded(elapsed, 0, 2999))
    return { refresh: true as const, decision: 'block' as const };
  const at = decimal(s.at_ns) + BigInt(elapsed) * 1000000n;
  function left(end: string) {
    const n = decimal(end, true) - at;
    return n > 0n ? Number(n / 1000000n) : 0;
  }
  const q = s.review;
  const live = q?.state === 'pending' || q?.state === 'waiting';
  const watchMs = live ? left(q.end_ns) : 0;
  const unknown = live && q.mode === 'retained' && q.peers.length > 1 && target === 'exact';
  const firstMs =
    live && !unknown && q.retained > 0 && q.original === 'first-window-open'
      ? Math.min(watchMs, left(q.first_cutoff_ns))
      : 0;
  const original = unknown
    ? 'peer-window-unknown'
    : q?.original === 'first-window-open' && !firstMs
      ? 'original-window-ended'
      : (q?.original ?? 'no-live-question');
  return {
    refresh: false as const,
    decision: 'block' as const,
    watchMs,
    firstMs,
    original,
    previewMs: s.preview ? left(s.preview.expires_ns) : 0,
    permissions: s.permissions.map((l) => ({
      permission_id: l.permission_id,
      epoch: l.epoch,
      remainingMs: left(l.end_ns),
    })),
  };
}

export type TemporaryUDPReply = {
  state: State;
  generation: string;
  requestedAt: number;
  previewToken?: string;
  replayed: boolean;
};
// Keep the reviewed token only in trusted memory. A fresh status can
// update its countdown without requesting a new preview or renewing consent.
// Return zero whenever the preview cannot safely be offered for confirmation.
export function previewRemaining(
  reviewed: TemporaryUDPReply,
  current: TemporaryUDPReply,
  now = performance.now(),
): number {
  const before = reviewed.state;
  const live = current.state;
  const age = Math.ceil(now - current.requestedAt);
  if (
    !before.preview ||
    !before.available ||
    !live.available ||
    reviewed.generation !== current.generation ||
    before.session !== live.session ||
    before.revision !== live.revision ||
    before.review?.review_id !== live.review?.review_id ||
    !bounded(age, 0, 2999) ||
    current.requestedAt < reviewed.requestedAt ||
    decimal(live.at_ns) < decimal(before.at_ns)
  )
    return 0;
  const remaining =
    decimal(before.preview.expires_ns) - decimal(live.at_ns) - BigInt(age) * 1000000n;
  return remaining > 0n && remaining <= 30000000000n ? Number(remaining / 1000000n) : 0;
}
export class TemporaryUDPError extends Error {
  constructor(
    readonly code: string,
    readonly state?: State,
  ) {
    super('Temporary UDP ' + code);
  }
}

type Link = Pick<Backend, 'controller' | 'view'>;

export function availability(backend: Link) {
  const c = backend.view().control;
  if (!backend.controller || !c.connected) return 'disconnected';
  if (!c.capabilities?.includes(TEMPORARY_UDP)) return 'unsupported';
  if (
    c.readOnly ||
    c.permissions?.role !== 'administrator' ||
    !c.permissions.can_manage_machine_rules ||
    !c.permissions.can_control_protection
  )
    return 'forbidden';
  return 'query-status';
}

// Do not carry this object across connection changes. A lost acknowledgement
// may be queried by token. Confirm is always one-shot, including on timeout.
export class TemporaryUDPClient {
  private issued = new Set<string>();
  private readonly generation: string;
  private readonly socket: string;

  constructor(private backend: Link) {
    const control = backend.view().control;
    if (!backend.controller || !control.connected || !control.generation)
      throw new TemporaryUDPError('disconnected');
    if (!control.capabilities?.includes(TEMPORARY_UDP)) throw new TemporaryUDPError('unsupported');
    this.generation = control.generation;
    this.socket = backend.controller;
  }
  private checkTarget(op: string, fields: object) {
    const c = this.backend.view().control;
    if (
      !c.connected ||
      this.backend.controller !== this.socket ||
      c.generation !== this.generation
    ) {
      this.issued.clear();
      throw new TemporaryUDPError('stale_generation');
    }
    if (
      ((op === 'auto-review' || op === 'stop-auto-review') &&
        !c.capabilities?.includes(TEMPORARY_UDP_AUTO)) ||
      (op === 'preview' &&
        'interactive' in fields &&
        !c.capabilities?.includes(TEMPORARY_UDP_INTERACTIVE)) ||
      (op === 'wait' && !c.capabilities?.includes(TEMPORARY_UDP_WAKE))
    )
      throw new TemporaryUDPError('unsupported');
    const a = availability(this.backend);
    if (op !== 'status' && a !== 'query-status') throw new TemporaryUDPError(a);
  }
  private async request(
    op: string,
    fields: object = {},
    token?: string,
    signal?: AbortSignal,
  ): Promise<TemporaryUDPReply> {
    this.checkTarget(op, fields);
    const requestedAt = performance.now();
    const r: Reply = await call(
      this.socket,
      {
        operation: 'temporary-udp-' + op,
        generation: this.generation,
        temporary_udp: { ...fields, version: 1 },
        preview_token: token,
      },
      4000,
      signal,
    );
    this.checkTarget(op, fields);
    if (r.generation !== this.generation) throw new TemporaryUDPError('stale_generation');
    if (!r.capabilities?.includes(TEMPORARY_UDP)) throw new TemporaryUDPError('unsupported');
    if (r.error)
      throw new TemporaryUDPError(
        r.error_code || 'refused',
        r.temporary_udp ? parseTemporaryUDP(r.temporary_udp) : undefined,
      );
    const state = parseTemporaryUDP(r.temporary_udp);
    if (op === 'preview') {
      check(
        state.preview &&
          state.authorized &&
          state.available &&
          typeof r.preview_token === 'string' &&
          /^[a-zA-Z0-9._-]{24,96}$/.test(r.preview_token),
      );
      if (this.issued.size >= 64) this.issued.delete(this.issued.values().next().value!);
      this.issued.add(r.preview_token);
    }
    return {
      state,
      requestedAt,
      generation: r.generation,
      replayed: r.replayed === true,
      previewToken: op === 'preview' ? r.preview_token : undefined,
    };
  }
  status() {
    return this.request('status');
  }
  wait(after: string, signal?: AbortSignal) {
    return this.request('wait', { after }, undefined, signal);
  }
  autoReview(q: AutoReviewRequest) {
    return this.request('auto-review', q);
  }
  stopAutoReview(auto_id: string) {
    return this.request('stop-auto-review', { auto_id });
  }
  watch(q: Watch) {
    return this.request('watch', q);
  }
  review(review_id: string) {
    return this.request('review', { review_id });
  }
  preview(q: Selection) {
    return this.request('preview', { ...q, reply: 'same-socket' });
  }
  confirm(token: string, consent: Consent) {
    if (!this.issued.delete(token)) throw new TemporaryUDPError('preview_unavailable');
    return this.request('confirm', consent, token);
  }
  receipt(token: string) {
    return this.request('receipt', {}, token);
  }
  decline(review_id: string) {
    return this.request('decline', { review_id });
  }
  permissions() {
    return this.request('permissions');
  }
  end(permission_id: string, epoch: string) {
    return this.request('end', { permission_id, epoch });
  }
  outcomes(after: string) {
    return this.request('outcomes', { after });
  }
}
