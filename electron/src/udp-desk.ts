// Main process only. The renderer describes user choices. All authority,
// timestamps, preview tokens and receipt recovery stay on this side of IPC.
import { isIPv4 } from 'node:net';
import type { Backend } from './backend';
import {
  availability,
  display,
  previewRemaining,
  TemporaryUDPClient,
  TemporaryUDPError,
  TEMPORARY_UDP_AUTO,
  TEMPORARY_UDP_INTERACTIVE,
  TEMPORARY_UDP_WAKE,
  type Consent,
  type Review,
  type Scope,
  type Selection,
  type State,
  type TemporaryUDPReply,
} from './temporary-udp';

type Link = Pick<Backend, 'controller' | 'view'>;
type Adapter = Pick<
  TemporaryUDPClient,
  | 'status'
  | 'wait'
  | 'watch'
  | 'autoReview'
  | 'stopAutoReview'
  | 'preview'
  | 'review'
  | 'confirm'
  | 'receipt'
  | 'permissions'
  | 'outcomes'
  | 'decline'
  | 'end'
>;
type Operation =
  | { op: 'status' | 'permissions' | 'outcomes' | 'more' }
  | {
      op: 'watch' | 'auto-review';
      link: string;
      zone: Scope['zone'];
      policy: Scope['policy'];
      mode: Review['mode'];
      port?: number;
    }
  | { op: 'stop-auto-review'; id: string }
  | {
      op: 'preview';
      link: string;
      zone: Scope['zone'];
      policy: Scope['policy'];
      port: number;
      target: Scope['target'];
      peer?: string;
      duration: number;
      review?: string;
    }
  | { op: 'confirm'; handle: number; checks: Consent }
  | { op: 'decline'; id: string }
  | { op: 'end'; id: string; epoch: string };
export type UDPIntent = Operation & { version: number };
export type UDPFrame = {
  version: number;
  problem?: string;
  state?: State;
  auto: boolean;
  clocks?: ReturnType<typeof display>;
  firstAllMs?: number;
  previewMs: number;
  sent: number;
};
export type UDPResult = {
  frame: UDPFrame;
  problem?: string;
  handle?: number;
  preview?: State['preview'];
  receipt?: Pick<NonNullable<State['receipt']>, 'code' | 'reason'>;
  events?: State['outcomes'];
  gap?: boolean;
  more?: boolean;
};

function ensure(ok: unknown, code = 'invalid_selection'): asserts ok {
  if (!ok) throw new TemporaryUDPError(code);
}
function service(s: State, raw: Extract<Operation, { link: string }>) {
  const match = s.attachments?.find((a) => a.attachment === raw.link);
  ensure(s.authorized && s.available && match && s.session && s.revision && s.at_ns && s.features);
  ensure(s.features.zones.includes(raw.zone) && s.features.policies.includes(raw.policy));
  return {
    session: s.session,
    revision: s.revision,
    at_ns: s.at_ns,
    interface: match.interface,
    attachment: match.attachment,
    zone: raw.zone,
    policy: raw.policy,
  };
}
function port(value: unknown): asserts value is number {
  ensure(
    typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 65535,
    'invalid_port',
  );
}
function selection(
  s: State,
  a: Extract<Operation, { op: 'preview' }>,
  interactive: boolean,
): Selection {
  const stamp = service(s, a),
    r = s.review,
    f = s.features;
  port(a.port);
  ensure(
    f &&
      Number.isInteger(a.duration) &&
      a.duration >= f.min_duration_ms &&
      a.duration <= f.max_duration_ms,
    'invalid_duration',
  );
  ensure(f.targets.includes(a.target));
  if (r) {
    ensure(
      r.state === 'pending' &&
        r.decision === 'block' &&
        r.actions.includes('preview') &&
        r.review_id === a.review &&
        r.interface === stamp.interface &&
        r.attachment === a.link &&
        r.zone === a.zone &&
        r.policy === a.policy &&
        r.port === a.port,
      'review_changed',
    );
  } else ensure(a.review === undefined, 'review_changed');
  if (a.target === 'one-port') ensure(a.peer === undefined);
  else
    ensure(
      typeof a.peer === 'string' && isIPv4(a.peer) && (!r || r.peers.includes(a.peer)),
      'invalid_peer',
    );
  return {
    ...stamp,
    port: a.port,
    duration_ms: a.duration,
    ...(interactive ? { interactive: true } : {}),
    ...(r ? { kind: 'answer' as const, review_id: r.review_id } : { kind: 'advance' as const }),
    ...(a.target === 'one-port'
      ? { target: a.target }
      : { target: 'exact' as const, peer: a.peer! }),
  };
}

function binding(s: State) {
  return JSON.stringify([
    s.session,
    s.revision,
    s.authorized,
    s.available,
    s.attachments,
    s.review,
    s.auto_review,
    s.permissions.map((p) => [p.permission_id, p.epoch]),
  ]);
}

export class UDPDesk {
  private client?: Adapter;
  private identity = '';
  private serial = 0;
  private version = 0;
  private last?: TemporaryUDPReply;
  private reviewed?: { handle: number; reply: TemporaryUDPReply };
  private cursor = '';
  private wake?: AbortController;
  private nextWake = 0;
  private nextRead = 0;
  private inspecting = '';
  private timer?: ReturnType<typeof setInterval>;
  private reading?: Promise<void>;
  private writing = false;
  private problem?: string;
  constructor(
    private backend: Link,
    private publish: (f: UDPFrame) => void,
    private create: (b: Link) => Adapter = (b) => new TemporaryUDPClient(b),
  ) {}

  start() {
    this.sync();
    this.timer = setInterval(() => this.sync(), 250);
  }
  reset() {
    this.wake?.abort();
    this.wake = undefined;
    this.identity = '';
    this.last = this.reviewed = this.client = this.reading = undefined;
    this.cursor = this.inspecting = '';
    this.version++;
    this.nextRead = this.nextWake = 0;
  }
  stop() {
    clearInterval(this.timer);
    this.reset();
  }
  private supports(cap: string) {
    return this.backend.view().control.capabilities?.includes(cap) === true;
  }
  private connect() {
    const access = availability(this.backend),
      control = this.backend.view().control;
    const id = JSON.stringify([
      access,
      control.generation,
      this.backend.controller,
      this.supports(TEMPORARY_UDP_WAKE),
      this.supports(TEMPORARY_UDP_AUTO),
      this.supports(TEMPORARY_UDP_INTERACTIVE),
    ]);
    if (this.identity === id) return;
    this.reset();
    this.identity = id;
    this.problem = access === 'query-status' ? undefined : access;
    if (!this.problem && control.generation) this.client = this.create(this.backend);
    this.publish(this.frame());
  }
  private frame(): UDPFrame {
    const last = this.last,
      now = performance.now();
    const base = {
      version: this.version,
      sent: Date.now(),
      auto: this.supports(TEMPORARY_UDP_AUTO),
      problem: this.problem,
      previewMs: 0,
    };
    if (!last) return base;
    // Do not expose a preview, a receipt or historical inspection as current
    // authority. Only the requesting surface gets the confirmation handle.
    const { preview, receipt, outcomes, inspection, notification, ...state } = last.state;
    const clocks = display(last.state, now - last.requestedAt);
    const all = display(last.state, now - last.requestedAt, 'one-port');
    return {
      ...base,
      state,
      clocks,
      firstAllMs: all.refresh ? undefined : all.firstMs,
      previewMs: this.reviewed ? previewRemaining(this.reviewed.reply, last, now) : 0,
    };
  }
  private observe(reply: TemporaryUDPReply, fullStatus = false) {
    const before = this.last?.state,
      s = reply.state;
    // Bounds are status-only metadata. Always take actions, review and
    // attachment eligibility from the actual response.
    if (!fullStatus && !s.features && before?.session === s.session && before?.features)
      reply = { ...reply, state: { ...s, features: before.features } };
    if (!before || binding(before) !== binding(s)) {
      this.version++;
      this.reviewed = undefined;
      if (before?.session !== s.session) this.cursor = '';
    }
    this.last = reply;
    this.problem = undefined;
    this.nextRead = performance.now() + 1000;
  }
  // Wait is a hint, never a competing snapshot. Follow it with an inspection
  // or a current status, on the same connection only.
  sync() {
    this.connect();
    const c = this.client,
      s = this.last?.state,
      now = performance.now();
    if (!c) return;
    if (
      !this.wake &&
      now >= this.nextWake &&
      this.supports(TEMPORARY_UDP_WAKE) &&
      s?.sequence &&
      s.actions.includes('wait')
    ) {
      const wake = (this.wake = new AbortController());
      c.wait(s.sequence, wake.signal)
        .then(({ state }) => {
          if (c !== this.client || wake.signal.aborted) return;
          if (state.sequence !== s.sequence) {
            this.nextRead = 0;
            if (state.notification?.code === 'review_created' && state.review)
              this.inspecting = state.review.review_id;
          }
        })
        .catch(() => {
          if (c === this.client) this.nextWake = performance.now() + 5000;
        })
        .finally(() => {
          if (this.wake === wake) this.wake = undefined;
        });
    }
    if (this.reading || this.writing || now < this.nextRead) return;
    const id = this.inspecting;
    this.inspecting = '';
    const read: Promise<void> = (id ? c.review(id) : c.status())
      .then((reply) => {
        if (c === this.client && read === this.reading) this.observe(reply, !id);
      })
      .catch((e: unknown) => {
        if (c !== this.client || read !== this.reading) return;
        this.nextRead = performance.now() + 2000;
        this.problem = e instanceof TemporaryUDPError ? e.code : 'status_unavailable';
        this.reviewed = undefined;
      })
      .finally(() => {
        if (c === this.client && read === this.reading) {
          this.reading = undefined;
          this.publish(this.frame());
        }
      });
    this.reading = read;
  }

  async run(a: UDPIntent): Promise<UDPResult> {
    this.connect();
    if (this.writing || !a || typeof a !== 'object')
      return { frame: this.frame(), problem: 'busy' };
    const c = this.client;
    if (!c) return { frame: this.frame(), problem: this.problem ?? 'disconnected' };
    this.writing = true;
    try {
      // Discard a superseded background read so it can neither delay End
      // nor republish the old permission after revocation.
      if (a.op === 'end' || a.op === 'decline') this.reading = undefined;
      else await this.reading;
      ensure(this.client === c, 'stale_generation');
      // Revocation uses the displayed ID and epoch even when timers are
      // stale. The server verifies both against the live slot.
      if (
        a.op !== 'end' &&
        a.op !== 'decline' &&
        (!this.last ||
          performance.now() - this.last.requestedAt >= 2500 ||
          a.op === 'status' ||
          this.problem)
      ) {
        const updated = await c.status();
        ensure(this.client === c, 'stale_generation');
        this.observe(updated, true);
      }
      if (a.op === 'status') return { frame: this.frame() };
      ensure(
        this.last &&
          a.version === this.version &&
          (a.op === 'end' ||
            a.op === 'decline' ||
            performance.now() - this.last.requestedAt < 3000),
        'review_changed',
      );
      const s = this.last.state;
      ensure(s.authorized, 'forbidden');
      if (a.op !== 'confirm')
        ensure(s.actions.includes(a.op === 'more' ? 'outcomes' : a.op), 'unavailable');
      let reply: TemporaryUDPReply;
      switch (a.op) {
        case 'auto-review':
        case 'watch': {
          const stamp = service(s, a);
          ensure(!s.review && s.features?.watch_modes.includes(a.mode));
          const q = { ...stamp, mode: a.mode };
          if (a.op === 'auto-review') {
            ensure(this.supports(TEMPORARY_UDP_AUTO) && a.port === undefined && !s.auto_review);
            reply = await c.autoReview(q);
          } else if (a.port === undefined)
            reply = await c.watch({ ...q, first_observed_port: true });
          else {
            port(a.port);
            reply = await c.watch({ ...q, port: a.port });
          }
          break;
        }
        case 'stop-auto-review':
          ensure(
            this.supports(TEMPORARY_UDP_AUTO) && s.auto_review && s.auto_review.auto_id === a.id,
            'review_changed',
          );
          reply = await c.stopAutoReview(s.auto_review.auto_id);
          break;
        case 'preview': {
          const q = selection(s, a, this.supports(TEMPORARY_UDP_INTERACTIVE));
          this.reviewed = undefined;
          reply = await c.preview(q);
          ensure(this.client === c, 'stale_generation');
          const v = reply.state.preview,
            scope = v?.scope;
          ensure(
            binding(reply.state) === binding(s) &&
              reply.state.actions.includes('confirm') &&
              reply.previewToken &&
              v &&
              scope &&
              v.kind === q.kind &&
              v.review_id === q.review_id &&
              scope.interface === q.interface &&
              scope.attachment === q.attachment &&
              scope.target === q.target &&
              scope.peer === q.peer &&
              scope.duration_ms === q.duration_ms &&
              scope.port === q.port &&
              scope.zone === q.zone &&
              scope.policy === q.policy,
            'review_changed',
          );
          this.observe(reply);
          this.reviewed = { handle: ++this.serial, reply };
          return { frame: this.frame(), handle: this.serial, preview: v };
        }
        case 'confirm': {
          const held = this.reviewed;
          ensure(
            held && a.handle === held.handle && held.reply.previewToken && held.reply.state.preview,
            'preview_unavailable',
          );
          ensure(previewRemaining(held.reply, this.last) > 0, 'preview_expired');
          const required = held.reply.state.preview.requires;
          ensure(
            a.checks &&
              typeof a.checks === 'object' &&
              !Array.isArray(a.checks) &&
              Object.keys(a.checks).length === required.length &&
              required.every((k) => Object.hasOwn(a.checks, k) && a.checks[k] === true),
            'acknowledgement_required',
          );
          const token = held.reply.previewToken;
          this.reviewed = undefined;
          try {
            reply = await c.confirm(token, a.checks);
          } catch (e) {
            if (this.client !== c || e instanceof TemporaryUDPError) throw e;
            try {
              reply = await c.receipt(token);
            } catch {
              throw new TemporaryUDPError('unknown_receipt');
            }
          }
          ensure(reply.state.receipt, 'unknown_receipt');
          break;
        }
        case 'decline':
          ensure(
            s.review && s.review.review_id === a.id && s.review.actions.includes('decline'),
            'review_changed',
          );
          reply = await c.decline(s.review.review_id);
          break;
        case 'end': {
          const found = s.permissions.find((p) => p.permission_id === a.id && p.epoch === a.epoch);
          ensure(found, 'permission_changed');
          reply = await c.end(found.permission_id, found.epoch);
          ensure(
            !reply.state.permissions.some(
              (p) => p.permission_id === found.permission_id && p.epoch === found.epoch,
            ),
            'end_unconfirmed',
          );
          break;
        }
        case 'permissions':
          reply = await c.permissions();
          break;
        case 'outcomes':
        case 'more': {
          const cursor = a.op === 'outcomes' ? '0' : this.cursor;
          ensure(cursor, 'history_changed');
          reply = await c.outcomes(cursor);
          ensure(this.client === c && s.session === reply.state.session, 'stale_generation');
          this.observe(reply);
          const { outcomes, next, gap, more } = reply.state;
          this.cursor = more && next && next !== cursor ? next : '';
          return { frame: this.frame(), events: outcomes ?? [], gap, more: Boolean(this.cursor) };
        }
        default:
          throw new TemporaryUDPError('unavailable');
      }
      ensure(this.client === c, 'stale_generation');
      this.observe(reply);
      const receipt = reply.state.receipt;
      return {
        frame: this.frame(),
        receipt: receipt ? { code: receipt.code, reason: receipt.reason } : undefined,
      };
    } catch (e) {
      this.nextRead = 0;
      if (c === this.client && e instanceof TemporaryUDPError && e.state) {
        // A refusal is explanatory only. Read authoritative state again.
        this.reviewed = undefined;
      }
      return {
        frame: this.frame(),
        problem:
          e instanceof TemporaryUDPError
            ? e.code
            : a.op === 'end'
              ? 'end_unconfirmed'
              : 'status_unavailable',
      };
    } finally {
      this.writing = false;
    }
  }
}
