import { acknowledgedRetryGrant, attemptResult, eventLabel, pushResult, type PermissionResult } from './permission-results';
import { verifiedLaunch } from './provenance';
import { inventoryStamp } from './inventory-coherence';
import {
  REMEMBER_ZONE_CAPABILITY,
  REMEMBER_FIELDS_CAPABILITY,
  REVIEW_BUSY,
  REMEMBER_REVIEW_CHANGED,
  DECISION_IMPACT_CAPABILITY,
  parseDecisionPreview,
  agreesWithDecision,
  sameRememberedRule,
  terminalReviewFailure,
  freshApplicationRuleSource,
  reviewFailureOf,
  type DecisionReviewFailure,
  type DecisionPreview,
} from './decision-remember';
import { POLICY_CAPABILITY } from './policy';
import net from 'node:net';
import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import {
  isWineConsentSchema,
  isSavedWineScope,
  isWineAllowScope,
  parseReply,
  canDecide,
  validateDecision,
  type Reply,
  type ClientState,
  type Decision,
  type Attempt,
  type RequestEvent,
  type Rule,
  canManageRules,
} from './protocol';
import {
  matchesRetainedRule,
  parseRequestRulePreview,
  requestRuleAvailable,
  requestRuleKey,
  validateRequestRule,
  type RequestRuleChoice,
  type RequestRulePreview,
} from './request-rule';
import { forAWhileDurations, forAWhileSupported, type ProcessLease } from './process-lease';
import { wineRetryOffer, endedLeaseAvailable, validateEndedLease, type EndedLeaseChoice } from './prompt-decision';
import { LOCAL_PAIR_CAPABILITY, pairResultText, validatePairChoice, type PairChoice, type PairSubmission } from './local-pair';
import { blockGroup, blockGroupResult, validateBlockGroupChoice, type BlockGroupChoice, type BlockGroupSubmission } from './block-group';
import {
  canRevokeProcessSession, matchesProcessSession, processSessionOffer, validateProcessSessionChoice,
  validateProcessSessionRevocation, type ProcessSessionChoice, type ProcessSessionConfirmation,
  type ProcessSessionPreview, type ProcessSessionRevocation, type ProcessSessionSubmission,
} from './process-session';
import {
  canRevokeScopedTemporary, matchesScopedTemporary, matchesCommittedTemporary, offeredTemporaryChoice,
  validateScopedTemporaryChoice, type ScopedTemporaryChoice, type ScopedTemporaryConfirmation,
  type ScopedTemporaryPreview, type ScopedTemporarySubmission,
} from './scoped-temporary';
// The exact saved scope must be acknowledged. An unrelated or narrower
// permission is not confirmation of the user's Always allow choice.
function matchesWineAlways(e: RequestEvent, rule: Rule) {
  const report = e.attribution.reported_wine;
  const zone = e.flow.network_scope;
  return !!report && !!rule.id && !rule.disabled && !!rule.version && rule.action === 'allow' &&
    (!rule.expires || rule.expires === '0001-01-01T00:00:00Z') &&
    rule.executable === report.application.executable && rule.filter.uid === report.uid &&
    rule.filter.direction === e.flow.direction && rule.filter.protocol === e.flow.protocol &&
    zone?.state === 'known' && rule.filter.network_zone === zone.zone &&
    rule.filter.zone_model === (zone.source === 'automatic-peer-v1' ? zone.source : undefined) &&
    e.flow.remote.endsWith(':' + rule.filter.remote_port);
}
export class BackendCallError extends Error {
 constructor(error:Error,readonly requestMayHaveBeenSent:boolean){super(error.message,{cause:error});this.name="BackendCallError";if("code" in error)Object.assign(this,{code:error.code});}
}
export function call(
  path: string,
  request: { operation: string; [key: string]: unknown },
  timeoutMs = 3500,
  signal?: AbortSignal,
): Promise<Reply> {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 24000)
    throw Error('Invalid backend timeout');
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ path, signal });
    // These replies can include the complete stored inventory plus rule states,
    // policy references and activity. Keep the smaller limit on other operations.
    const maxMiB = ['list', 'policy-view', 'policy-explain'].includes(request.operation) ? 16 : 4;
    let chunks: Buffer[] = [];
    let size = 0;
    let finished = false;
    let sent = false;
    const done = (error?: Error, value?: Reply) => {
      if (finished) return;
      finished = true;
      if (deadline) clearTimeout(deadline);
      socket.destroy();
      error ? reject(new BackendCallError(error,sent)) : resolve(value!);
    };
    // Longer discovery requests also have an absolute bound, not just idle timeout.
    const deadline =
      timeoutMs === 3500
        ? undefined
        : setTimeout(() => done(Error('Backend timed out')), timeoutMs);
    socket.setTimeout(timeoutMs, () => done(Error('Backend timed out')));
    socket.on('error', (e) => done(e));
    socket.on('end', () => done(Error('Backend closed without acknowledgement')));
    socket.on('connect', () => { sent=true;socket.write(JSON.stringify({ version: 1, ...request }) + '\n'); });
    socket.on('data', (dataChunk) => {
      const chunk = Buffer.isBuffer(dataChunk) ? dataChunk : Buffer.from(dataChunk);
      size += chunk.length;
      if (size > maxMiB * 1024 * 1024) return done(Error(`Backend response exceeds ${maxMiB} MiB`));
      chunks.push(chunk);
      if (chunk.includes(10)) {
        try {
          const data = Buffer.concat(chunks);
          done(
            undefined,
            parseReply(
              JSON.parse(data.subarray(0, data.indexOf(10)).toString('utf8')),
              request.operation,
            ),
          );
        } catch (e) {
          done(e as Error);
        }
      }
    });
  });
}
// A backend refusal that decided nothing (the request stays answerable).
class DecisionRefused extends Error {}
// The receipt could not be read (no reply, timeout, socket failure). Unlike an
// invalid or mismatched receipt this says nothing about the outcome.
class ReceiptUnavailable extends Error {}
const transportFailure = (e: unknown) =>
  e instanceof Error && ('code' in e || e.message === 'Backend timed out' || e.message === 'Backend closed without acknowledgement');

function confirmsOnce(reply: Reply, token: string, id: string, state: string): boolean {
  const receipt = reply.mutation_receipt as {
    id?: string; operation?: string; state?: string; result?: { id?: string; state?: string };
  } | undefined;
  return receipt?.id === token && receipt.operation === 'decide' && receipt.state === 'completed' &&
    receipt.result?.id === id && receipt.result.state === state;
}

// Queue reconciliation (queue-reconcile-v1). A request acknowledged as decided,
// or reported settled by an acknowledged operation, is remembered per
// (generation, id) with the sequence number of the last list request issued
// before that acknowledgement arrived. A list issued at or before that number
// (a stale poll or reconnect read already in flight) can never reopen it. Only
// a list issued AFTER the acknowledgement whose server_time is not earlier
// than the acknowledgement's, and which still shows the request awaiting, is
// a newer authoritative observation: then the backend wins and it reopens.
// Other requests are never removed by guessing (application, endpoint): only
// non-awaiting list states or explicit `settled` ids remove them.
export interface Settlement {
  snapshotRevision?: string;
  issued: number;
  serverTime: number;
  state: string;
  event?: RequestEvent;
  until: number;
}
export const settlementKey = (generation: string, id: string) => generation + '\0' + id;
export function reconcileListed(
  events: RequestEvent[],
  generation: string,
  issued: number,
  serverTime: number,
  settled: Map<string, Settlement>,
  snapshotRevision?: string,
): RequestEvent[] {
  return events.map((e) => {
    const key = settlementKey(generation, e.id),
      t = settled.get(key);
    if (!t || e.state !== 'awaiting-decision') return e;
    if (issued > t.issued && serverTime >= t.serverTime &&
        (!t.snapshotRevision || (snapshotRevision !== undefined && BigInt(snapshotRevision) > BigInt(t.snapshotRevision)))) {
      settled.delete(key); // newer authoritative observation: the backend wins
      return e;
    }
    return t.event ?? { ...e, state: t.state, reason: `Settled (${t.state}) by an acknowledged operation; awaiting the next list` };
  });
}
export class Backend {
  state: ClientState = {
    observation: { connected: false, message: 'Activity connecting · read-only', generation: '' },
    control: {
      connected: false,
      message: 'No controller attached · enforcement state unknown',
      generation: '',
      readOnly: true,
      mode: '',
      events: [],
    },
  };
  private reply?: Reply;
  private received = 0;
  private attempts = new Map<string, Attempt>();
  private refreshAttempts = new WeakSet<Attempt>();
  private sessionPreviews = new Map<string, {
    choice: ProcessSessionChoice; preview: ProcessSessionPreview; authority: string; wineRevision?: number;
  }>();
  private sessionRevocations = new Set<string>();
  private reviewFailures = new Map<string, {
    generation: string; event: RequestEvent; failure: DecisionReviewFailure; until: number;
  }>();
  // Queue reconciliation state (see reconcileListed).
  private settlements = new Map<string, Settlement>();
  private listIssued = 0;
  private snapshotGeneration = "";
  private snapshotRevision = 0n;
  private reconcileAfter?: number;
  private endedLeases = new Map<string, { message: string; lease: ProcessLease }>();
  // Ended requests whose future rule was saved: they leave Pending requests.
  private closedEnded = new Set<string>();
  private results: PermissionResult[] = [];
  private resultSeq = 0;
  private endedLeaseFlight = new Set<string>();
  private busy = { control: false };
  private timers: NodeJS.Timeout[] = [];
  private stopped = false;
  private publication = 0;
  private policyBusy = false;
  private policyEpoch = 0;
  private policySequence = -1n;
  private policyStamp = '';
  private policyEndpoint = '';
  private policyLast = -Infinity;
  // Read-only receipt checks after an unknown reviewed decision (milliseconds
  // between attempts). Never a resend; a check that cannot confirm leaves the
  // outcome unknown and Check result available.
  receiptCheckDelays = [500, 1000, 2000, 4000, 8000];
  private receiptWaits = new Set<() => void>();
  private receiptChecks = new Map<string, Promise<void>>();
  constructor(
    readonly observer: string,
    public controller: string | undefined,
    private changed: (state: ClientState, clockOnly?: boolean) => void,
  ) {}
  private visible = true;
  private observerContext = 0;
  private observerScope?: string;
  // A transient transport failure retires the data, not the user's place.
  // Never reuse a selection key across observation principals or scopes.
  private selectionScope?: string;
  private selectionContext = 0;
  private verifiedAt?: string;
  private latestActivity?: { generation: string; sequence: number };
  private observerTimer?: NodeJS.Timeout;
  private observerRead?: AbortController;
  start(visible = true) {
    if (this.stopped || this.timers.length) return;
    this.visible = visible;
    this.syncObserver();
    void this.pollControl();
    this.timers.push(
      setInterval(() => void this.pollControl(), 750),
      setInterval(() => this.emit(true), 250),
    );
  }
  setActivityVisible(visible: boolean) {
    if (this.stopped || this.visible === visible) return;
    this.visible = visible;
    if (!this.timers.length) return;
    this.syncObserver();
    if (visible) {
      this.policyLast = -Infinity;
      void this.pollControl();
    }
  }
  private contextReaders = 0;
  private syncObserver() {
    // A verified launch can use Activity to resolve the game's artwork on
    // the permission card. Never wait for this read before showing the card.
    const needed = this.visible || (this.state.control.connected && this.reply?.events.some(e =>
      e.state === 'awaiting-decision' && verifiedLaunch(e.attribution.provenance)));
    if (needed) {
      if (this.observerTimer) return;
      this.observerTimer = setInterval(() => void this.pollObserver(), 1000);
      void this.pollObserver();
    } else if (!this.contextReaders && (this.observerTimer || !this.state.observation.paused)) {
      clearInterval(this.observerTimer);
      this.observerTimer = undefined;
      this.cancelObserver();
      this.verifiedAt = undefined;
      this.state.observation = { connected: false, paused: true, context: this.observerContext, selectionContext: this.selectionContext,
        generation: this.state.observation.generation,
        message: 'Updating Activity…' };
      if (this.timers.length) this.emit();
    }
  }
  private cancelObserver() {
    this.observerRead?.abort();
    this.observerRead = undefined;
    this.observerFlight = undefined;
  }
  stop() {
    this.stopped = true;
    clearInterval(this.observerTimer);
    this.cancelObserver();
    this.pendingWait?.abort();
    for (const t of this.timers) clearInterval(t);
    // Pending receipt-check delays end now; no timer keeps the process alive.
    for (const cancel of [...this.receiptWaits]) cancel();
  }
  // Test/shutdown hook: resolves when every automatic receipt check finished.
  async receiptChecksSettled() {
    while (this.receiptChecks.size) await Promise.all(this.receiptChecks.values());
  }
  now() {
    return this.reply
      ? Date.parse(this.reply.server_time) + (performance.now() - this.received)
      : Date.now();
  }
  view(): ClientState {
    // Sample once so two requests in the same frame cannot straddle a tick.
    const serverNow = this.now();
    for (const [id, failure] of this.reviewFailures)
      if (failure.generation !== this.state.control.generation || serverNow >= failure.until)
        this.reviewFailures.delete(id);
    const generation = this.state.control.generation;
    const events = (this.reply?.events ?? []).filter(
      (e) => e.state === 'awaiting-decision' && !this.reviewFailures.has(e.id) ? true : !this.closedEnded.has(settlementKey(generation, e.id)),
    );
    for (const [id, failure] of this.reviewFailures)
      if (!events.some(e => e.id === id) && !this.closedEnded.has(settlementKey(generation, id))) events.push(failure.event);
    return {
      ...this.state,
      publication: this.publication,
      control: {
        ...this.state.control,
        serverNow,
        scopedTemporaryPermissions: this.state.control.scopedTemporaryPermissions?.filter(p =>
          !!p.expires_at && Date.parse(p.expires_at) > serverNow && (p.remaining_ms ?? 0) > 0),
        clockAnchor: this.reply?.snapshot_revision
          ? { serverTime: this.reply.server_time, snapshotRevision: this.reply.snapshot_revision }
          : undefined,
        policy:
          this.state.control.policy?.snapshot.valid_until &&
          Date.parse(this.state.control.policy.snapshot.valid_until) <= serverNow
            ? undefined
            : this.state.control.policy,
        reconciling: this.reconcileAfter !== undefined,
        permissionResults: [...this.results],
        events: events.map((e) => ({
          ...e,
          reviewRevision: this.reviewRevisions.get(e.id),
          temporaryRevision: this.state.control.scopedTemporaryPermissions && e.scoped_temporary?.identities.length
            ? this.temporaryRevisions.get(e.id)?.revision : undefined,
          sessionRevision: e.wine_process_session === 'process' ? this.temporaryRevisions.get(e.id)?.revision :
            e.process_session ? this.sessionRevision : undefined,
          remainingMs: Math.max(0, Date.parse(e.deadline) - serverNow),
          attempt: this.attempts.get(e.id),
          reviewFailure: this.reviewFailures.get(e.id)?.failure,
        })),
      },
    };
  }
  private emit(clockOnly = false) {
    if (!this.stopped) {
      if (this.reply && this.now() >= this.nextReviewDeadline) {
        this.updateReviewRevisions(this.reply);
        clockOnly = false;
      }
      this.publication++;
      this.changed(this.view(), clockOnly);
    }
  }
  private mutationEpoch = 0;
  private controlFlight?: Promise<void>;
  private controlEpoch = -1;
  // A lifecycle write can invalidate even a successful list which was
  // already in flight. Only the subsequent list can confirm the result.
  async refreshProtection(generation: string) {
    const c = this.state.control;
    if (generation !== c.generation) return;
    this.mutationEpoch++;
    this.invalidateTemporary();
    this.pendingPair = undefined;
    this.pendingInventory = undefined;
    this.policyLast = -Infinity;
    if (c.connected) {
      this.state.control = {
        ...c, protection: undefined, enforcement: undefined, evaluation: undefined,
        policy: undefined, message: 'Protection unconfirmed · awaiting controller status',
      };
      this.emit();
    }
    await this.pollControl();
  }
  private pendingInventory?: Reply;
  private pendingPair?: {
    reply: Reply;
    policy: NonNullable<Reply['policy_view']>;
    epoch: number;
    stamp: string;
  };
  async ruleMutation<T>(run: () => Promise<T>): Promise<T> {
    this.mutationEpoch++;
    this.invalidateTemporary();
    this.pendingPair = undefined;
    this.policyLast = -Infinity;
    try {
      return await run();
    } finally {
      this.mutationEpoch++;
      this.invalidateTemporary();
      this.pendingPair = undefined;
      this.policyLast = -Infinity;
      await this.refreshRuleContext();
    }
  }
  private publishPair() {
    const pair = this.pendingPair,
      o = this.state.observation;
    if (
      !pair ||
      this.stopped ||
      pair.epoch !== this.mutationEpoch ||
      !this.state.control.connected ||
      this.state.control.generation !== pair.reply.generation ||
      !this.pendingInventory ||
      this.policyStamp !== pair.stamp
    )
      return;
    if (
      pair.policy.activity_available &&
      o.connected &&
      (o.generation !== pair.reply.generation ||
        !o.activity ||
        BigInt(pair.policy.activity_sequence) > BigInt(o.activity.sequence) ||
        Date.parse(pair.policy.activity_collected) > Date.parse(o.activity.collected))
    )
      return;
    this.state.control = {
      ...this.state.control,
      rules: pair.reply.rules,
      rule_states: pair.reply.rule_states,
      policy: pair.policy,
      policyError: '',
    };
    this.pendingPair = undefined;
  }
  private observerFlight?: Promise<void>;
  private policyFlight?: Promise<void>;
  private policyFlightEpoch = -1;
  private contextFlightEpoch = -1;
  pollObserver(): Promise<void> {
    if (this.observerFlight) return this.observerFlight;
    if (this.stopped) return Promise.resolve();
    const read = this.observerRead = new AbortController();
    const request = this.readObserver(read.signal).finally(() => {
      if (this.observerRead === read) this.observerRead = undefined;
      if (this.observerFlight === request) this.observerFlight = undefined;
    });
    this.observerFlight = request;
    return request;
  }
  private contextFlight?: Promise<ClientState>;
  refreshRuleContext(): Promise<ClientState> {
    if (this.contextFlight) {
      if (this.contextFlightEpoch === this.mutationEpoch) return this.contextFlight;
      return this.contextFlight.then(() => this.refreshRuleContext());
    }
    this.contextFlightEpoch = this.mutationEpoch;
    const request = this.readRuleContext().finally(() => {
      if (this.contextFlight === request) this.contextFlight = undefined;
    });
    this.contextFlight = request;
    return request;
  }
  // A one-shot review may outlive the window that requested it. Release
  // its inventory even if a concurrent mutation kept the dashboard hidden.
  private async usingActivity<T>(read: () => Promise<T>) {
    this.contextReaders++;
    try {
      return await read();
    } finally {
      this.contextReaders--;
      if (!this.stopped && this.visible === false) this.syncObserver();
    }
  }
  async openFutureRule(open: () => void) {
    await this.usingActivity(async () => {
      await this.refreshRuleContext();
      open();
    });
  }
  private readRuleContext() {
    return this.usingActivity(async () => {
      await this.pollControl();
      await this.pollPolicy(true);
      await this.observerFlight;
      await this.pollObserver();
      this.publishPair();
      this.emit();
      return this.view();
    });
  }
  private async readObserver(signal: AbortSignal) {
    try {
      const r = await call(this.observer, { operation: 'list' }, 3500, signal);
      if (signal.aborted) return;
      if (r.error || r.mode !== 'host-monitor' || !r.read_only)
        throw Error(r.error || 'Not a read-only observer');
      if (!r.activity) throw Error('Observer does not provide Activity');
      const c = this.state.control;
      // A standalone observer and an isolated evaluation can have unrelated
      // generations. Installed control and observation share one daemon.
      if (c.connected && c.capabilities?.includes('explicit-administrator-v1') &&
          r.capabilities.includes('explicit-administrator-v1') && c.mode !== 'isolated-lab' &&
          c.generation !== r.generation) throw Error('Waiting for matching daemon generation');
      const principal = JSON.stringify([r.generation, r.peer_uid, r.permissions?.role,
        r.permissions?.observation_scope, r.permissions?.policy_scope, r.permissions?.can_view_measurements]);
      if (this.selectionScope && this.selectionScope !== principal) this.selectionContext++;
      this.selectionScope = principal;
      const scope = JSON.stringify([r.generation, r.peer_uid, r.permissions, r.capabilities]);
      if (this.observerScope !== scope) this.invalidateObservation();
      this.observerScope = scope;
      const a = r.activity;
      const last = this.latestActivity;
      if (last?.generation === r.generation && a.sequence < last.sequence)
        throw Error('Older Activity snapshot');
      const now = Date.parse(r.server_time);
      if (a.error) {
        // Only the old explicit size rejection permits a display-only remnant.
        // Never retain on timeout, an overdue census or unknown authorization.
        if (a.error === 'Snapshot exceeded 3 MiB response budget' &&
            this.verifiedAt && r.peer_uid !== undefined && r.permissions &&
            now >= Date.parse(this.verifiedAt) && now - Date.parse(this.verifiedAt) <= 45000) {
          this.state.observation = {
            connected: false, generation: r.generation, context: this.observerContext, selectionContext: this.selectionContext,
            lastVerifiedAt: this.verifiedAt, message: 'Activity too large · last seen ' +
              new Date(this.verifiedAt).toLocaleTimeString() + ' · read-only',
          };
          return;
        }
        throw Error(a.error);
      }
      if (!Number.isFinite(Date.parse(a.collected)) || now - Date.parse(a.collected) > 45000)
        throw Error('Observer snapshot is stale');
      this.latestActivity = { generation: r.generation, sequence: a.sequence };
      this.verifiedAt = a.collected;
      this.state.observation = {
        connected: true,
        context: this.observerContext, selectionContext: this.selectionContext,
        message: `Activity · ${r.permissions?.observation_scope || 'user-visible'}${r.activity.complete ? '' : ' · partial'} · read-only`,
        generation: r.generation,
        activity: r.activity,
        trafficMonitor: r.traffic_monitor,
        evaluation: r.evaluation,
        protection: r.protection,
        permissions: r.permissions,
        capabilities: r.capabilities,
      };
    } catch (e) {
      if (signal.aborted) return;
      if (!transportFailure(e)) {
        this.selectionScope = undefined;
        this.selectionContext++;
      }
      this.invalidateObservation('Activity unavailable · ' + (e as Error).message);
    } finally {
      if (!signal.aborted) {
        this.publishPair();
        this.emit();
      }
    }
  }
  private invalidateObservation(message = 'Updating Activity…') {
    if (this.observerScope) this.observerContext++;
    this.observerScope = undefined;
    this.verifiedAt = undefined;
    this.state.observation = { connected: false, message, context: this.observerContext, selectionContext: this.selectionContext,
      generation: this.state.observation.generation };
  }
  private pendingWait?: AbortController;
  // Keep the 750 ms list as the fallback and sole source of request data.
  // A hint cannot settle a request, advance a revision or submit a decision.
  private watchPending() {
    const endpoint = this.controller, generation = this.snapshotGeneration, after = this.snapshotRevision;
    if (this.pendingWait || this.stopped || !this.timers.length || !endpoint || !after ||
        !this.state.control.connected || !this.state.control.capabilities?.includes('pending-wakeup-v1')) return;
    const wait = this.pendingWait = new AbortController();
    const current = () => !this.stopped && this.controller === endpoint &&
      this.snapshotGeneration === generation && this.state.control.connected;
    const start = performance.now();
    void call(endpoint, {
      operation: 'pending-wait', generation, after_snapshot: after.toString(),
    }, 2750, wait.signal).then(async (hint) => {
      if (!current() || hint.error || !hint.read_only || hint.generation !== generation ||
          !hint.capabilities?.includes('pending-wakeup-v1')) return;
      if (hint.snapshot_revision) {
        const revision = BigInt(hint.snapshot_revision);
        if (revision <= after) return;
        // A regular list may already be carrying this request, or may have
        // been issued just before it. Wait for it before deciding to refresh.
        await this.controlFlight;
        if (!current()) return;
        if (this.snapshotRevision < revision) await this.pollControl();
        if (!current() || this.snapshotRevision < revision) return;
      } else if (performance.now() - start < 1000) {
        // A healthy idle wait takes two seconds. Avoid a tight reconnect loop.
        return;
      }
      this.pendingWait = undefined;
      this.watchPending();
    }).catch(() => {
      // Older/restarting or saturated daemon. The next list retries if supported.
    }).finally(() => {
      if (this.pendingWait === wait) this.pendingWait = undefined;
    });
  }
  pollControl(): Promise<void> {
    if (this.controlFlight) {
      if (this.controlEpoch === this.mutationEpoch) return this.controlFlight;
      return this.controlFlight.then(() => this.pollControl());
    }
    this.controlEpoch = this.mutationEpoch;
    const flight = this.readControl().finally(() => {
      if (this.controlFlight === flight) this.controlFlight = undefined;
    });
    this.controlFlight = flight;
    return flight;
  }
  private negotiatedEndpoint?: string;
  private async controlList(endpoint: string) {
    const c = this.state.control;
    const omit = this.negotiatedEndpoint === endpoint && c.connected && this.reply?.read_only === false &&
      (c.mode === 'daemon-monitor' || c.mode === 'host-enforcement') &&
      c.capabilities?.includes('list-omit-activity-v1');
    const r = await call(endpoint, omit ? { operation: 'list', omit_activity: true } : { operation: 'list' });
    // The policy confirmation reads the same inventory stamp. Neither list
    // can replace or retain the separately authorized observer's Activity.
    delete r.activity;
    return r;
  }
  private async readControl() {
    if (!this.controller || this.stopped) return;
    const readEpoch = this.mutationEpoch,
      endpoint = this.controller,
      issued = ++this.listIssued;
    this.busy.control = true;
    const snapshotStarted = performance.now();
    try {
      const r = await this.controlList(endpoint);
      if (readEpoch !== this.mutationEpoch || this.controller !== endpoint || this.stopped) return;
      if (this.snapshotGeneration === r.generation && this.snapshotRevision > 0n &&
          (r.snapshot_revision === undefined || BigInt(r.snapshot_revision) < this.snapshotRevision))
        throw Error('Controller snapshot is missing or older than the last verified revision');
      if (this.snapshotGeneration !== r.generation) {
        this.snapshotGeneration = r.generation;
        this.snapshotRevision = 0n;
      }
      if (r.snapshot_revision !== undefined) this.snapshotRevision = BigInt(r.snapshot_revision);
      for (const [token, v] of this.decisionPreviews)
        if (Date.parse(v.preview.expires_at) + 300000 < this.now())
          this.decisionPreviews.delete(token);
      if (
        r.error ||
        !(
          ['isolated-lab', 'host-enforcement'].includes(r.mode) ||
          (r.permissions &&
            r.capabilities.includes('explicit-administrator-v1') &&
            (r.mode === 'daemon-monitor' ||
              (r.mode === 'host-monitor' &&
                r.read_only &&
                ['daemon-monitor', 'host-enforcement'].includes(r.backend_mode || ''))))
        )
      )
        throw Error(r.error || 'Not a firewall controller');
      if (this.reply?.generation !== r.generation) {
        this.attempts.clear();
        this.reviewFailures.clear();
        this.decisionPreviews.clear();
        this.policySequence = -1n;
        this.settlements.clear();
        this.endedLeases.clear();
        this.reconcileAfter = undefined;
      }
      for (const [key, t] of this.settlements) if (t.until <= performance.now()) this.settlements.delete(key);
      r.events = reconcileListed(r.events, r.generation, issued, Date.parse(r.server_time), this.settlements, r.snapshot_revision);
      // Lost/rejected outcome: this list was issued after it, so it is authoritative.
      if (this.reconcileAfter !== undefined && issued > this.reconcileAfter) this.reconcileAfter = undefined;
      const stamp = inventoryStamp(r);
      const sameGeneration = this.state.control.generation === r.generation;
      const previousPolicy = this.state.control.policy;
      const authorityChanged =
        JSON.stringify([
          this.state.control.permissions,
          this.state.control.enforcement,
          this.state.control.capabilities,
          this.state.control.mode,
          this.state.control.readOnly,
        ]) !== JSON.stringify([r.permissions, r.enforcement, r.capabilities, r.mode, r.read_only]);
      // A rules-only grant can change without altering observation rights.
      // Do not disable an independently authorized UDP monitor in that case.
      const visibility = (reply: Reply) => JSON.stringify([reply.generation, reply.peer_uid,
        reply.permissions?.role, reply.permissions?.observation_scope, reply.permissions?.policy_scope,
        reply.permissions?.can_view_measurements]);
      if ((this.state.observation.connected && r.capabilities.includes('explicit-administrator-v1') &&
           r.mode !== 'isolated-lab' && this.state.observation.capabilities?.includes('explicit-administrator-v1') &&
           this.state.observation.generation !== r.generation) ||
          (this.reply && visibility(this.reply) !== visibility(r))) {
        this.cancelObserver();
        this.selectionContext++;
        this.selectionScope = undefined;
        this.invalidateObservation();
      }
      if (stamp !== this.policyStamp) {
        this.policyStamp = stamp;
        this.policyLast = -Infinity;
      }
      // Install the inventory and its full stamp together. Settlements may
      // replace r.events, which are deliberately outside inventoryStamp.
      this.pendingInventory = r;
      const retainedPolicy = this.visible && sameGeneration && !authorityChanged ? previousPolicy : undefined;
      this.negotiatedEndpoint = endpoint;
      this.reply = r;
      this.received = performance.now();
      this.updateReviewRevisions(r);
      for (const event of r.events) {
        // A timed-out request with a retained verified identity stays visible
        // (non-actionable) so a future application rule can still be saved.
        const failure = reviewFailureOf(event) ??
          (event.state === 'expired' && event.request_rule?.available
            ? terminalReviewFailure('stale_decision', event.reason) : undefined);
        const held = this.reviewFailures.get(event.id);
        if (held && held.generation === r.generation) held.event = { ...event, revalidation: event.revalidation ?? held.event.revalidation };
        if (failure && !this.reviewFailures.has(event.id)) {
          if (this.reviewFailures.size >= 64)
            this.reviewFailures.delete(this.reviewFailures.keys().next().value!);
          this.reviewFailures.set(event.id, {generation: r.generation, event, failure, until: this.now()+300000});
        }
      }
      for (const [id, attempt] of this.attempts) {
        // A skipped or unconfirmed member is locked until a list issued
        // after the response. The outcome remains in Pending results.
        if (this.refreshAttempts.has(attempt)) {
          if (this.reconcileAfter === undefined) this.attempts.delete(id);
          continue;
        }
        // The ended card outlives the list entry. Keep its separate grant for
        // the same bounded review period, or it would say nothing was submitted.
        if (this.reviewFailures.has(id) && acknowledgedRetryGrant(attempt)) continue;
        if (!r.events.some((e) => e.id === id) && !(attempt.scope === 'once' && attempt.reconcile && this.receiptChecks.has(attempt.reconcile)))
          this.attempts.delete(id);
      }
      const editable = !r.read_only &&
        (r.permissions?.can_manage_rules ?? (r.mode !== 'host-enforcement' || r.enforcement?.state === 'active'));
      this.state.control = {
        snapshotStarted,
        block_group_capability: r.block_group_capability,
        process_session_capability: r.process_session_capability,
        processSessions: r.process_sessions,
        wine_process_session_capability: r.wine_process_session_capability,
        wineProcessSessions: r.wine_process_sessions,
        wineProcessSessionEnds: r.wine_process_session_ends,
        scoped_temporary_capability: r.scoped_temporary_capability,
        scopedTemporaryDurations: r.scoped_temporary_durations,
        scopedTemporaryPermissions: r.scoped_temporary_permissions,
        scopedTemporaryEnds: r.scoped_temporary_ends,
        runtimeChecks: r.runtime_checks,
        queueHealth: r.queue_health,
        daemonBuild: r.build,
        trafficMonitor: r.traffic_monitor,
        evaluation: r.evaluation,
        protection: r.protection,
        connected: true,
        message: r.mode === 'isolated-lab' ? 'Isolated lab controller' :
          editable ? 'Stored rules editable' : 'Policy read-only',
        networkZones: r.network_zones,
        policy: retainedPolicy,
        policyError: this.state.control.policyError,
        permissions: r.permissions,
        backendMode: r.backend_mode,
        generation: r.generation,
        readOnly:
          r.read_only ||
          (!r.permissions && r.mode === 'host-enforcement' && r.enforcement?.state !== 'active'),
        mode: r.mode,
        enforcement: r.enforcement,
        rules:
          this.visible && r.capabilities.includes(POLICY_CAPABILITY) && sameGeneration && !authorityChanged
            ? this.state.control.rules
            : r.rules,
        rule_states:
          this.visible && r.capabilities.includes(POLICY_CAPABILITY) && sameGeneration && !authorityChanged
            ? this.state.control.rule_states
            : r.rule_states,
        capabilities: r.capabilities,
        processLeases: forAWhileSupported(r.capabilities) ? (r.process_leases ?? []) : undefined,
        forAWhileDurations: r.for_a_while_durations,
        events: [],
      };
    } catch (e) {
      if (readEpoch !== this.mutationEpoch || this.controller !== endpoint || this.stopped) return;
      if (this.state.control.connected) {
        this.cancelObserver();
        this.invalidateObservation();
      }
      this.state.control = {
        ...this.state.control,
        connected: false,
        readOnly: true,
        message: 'Controller disconnected · enforcement state unknown · ' + (e as Error).message,
        process_session_capability: undefined,
        processSessions: undefined,
        wine_process_session_capability: undefined,
        wineProcessSessions: undefined,
        wineProcessSessionEnds: undefined,
        scoped_temporary_capability: undefined,
        scopedTemporaryDurations: undefined,
        scopedTemporaryPermissions: undefined,
        scopedTemporaryRefreshing: undefined,
        scopedTemporaryEnds: undefined,
        policy: undefined,
        policyError: 'Controller disconnected; authoritative policy cleared.',
        trafficMonitor: undefined,
        evaluation: undefined,
        protection: undefined,
        enforcement: undefined,
        permissions: undefined,
        runtimeChecks: undefined,
        queueHealth: undefined,
      };
      this.updateReviewRevisions();
    } finally {
      this.busy.control = false;
      if (readEpoch !== this.mutationEpoch || this.controller !== endpoint || this.stopped) return;
      this.emit();
      if (this.timers.length) this.syncObserver();
      if (!this.state.control.connected) this.policyEpoch++;
      else {
        this.watchPending();
        if (this.visible) void this.pollPolicy();
      }
    }
  }
  // One bounded batch, driven by the existing control loop. Pending requests do not
  // wait for metadata; no per-row sockets, timers, or renderer polling are added.
  pollPolicy(force = false): Promise<void> {
    if (this.policyFlight) {
      if (this.policyFlightEpoch === this.mutationEpoch) return this.policyFlight;
      return this.policyFlight.then(() => this.pollPolicy(force));
    }
    this.policyFlightEpoch = this.mutationEpoch;
    const request = this.readPolicy(force).finally(() => {
      if (this.policyFlight === request) this.policyFlight = undefined;
    });
    this.policyFlight = request;
    return request;
  }
  private async readPolicy(force = false) {
    const c = this.state.control,
      endpoint = this.controller;
    if (!endpoint || this.stopped || !c.connected || !c.capabilities?.includes(POLICY_CAPABILITY))
      return;
    if (this.policyBusy || (!force && performance.now() - this.policyLast < 1000)) return;
    this.policyBusy = true;
    this.policyLast = performance.now();
    const epoch = this.policyEpoch,
      mutationEpoch = this.mutationEpoch,
      baseline = this.pendingInventory,
      generation = c.generation;
    if (!baseline) {
      this.policyBusy = false;
      return;
    }
    const baselineStamp = this.policyStamp;
    if (this.policyEndpoint !== endpoint) {
      this.policySequence = -1n;
      this.policyEndpoint = endpoint;
    }
    const current = () =>
      !this.stopped &&
      this.controller === endpoint &&
      this.state.control.connected &&
      this.state.control.generation === generation &&
      this.policyEpoch === epoch &&
      this.mutationEpoch === mutationEpoch &&
      !!this.pendingInventory &&
      this.policyStamp === baselineStamp;
    try {
      const r = await call(endpoint, { operation: 'policy-view', generation });
      if (!current()) return;
      if (
        r.error ||
        r.generation !== generation ||
        !r.policy_view ||
        r.policy_view.snapshot.generation !== generation
      )
        throw Error(r.error || 'Policy generation or response mismatch');
      const v = r.policy_view;
      if (BigInt(v.snapshot.sequence) <= this.policySequence) return;
      if (
        Date.parse(v.snapshot.evaluated_at) > this.now() + 5000 ||
        this.now() - Date.parse(v.snapshot.evaluated_at) > 45000 ||
        (v.snapshot.valid_until && Date.parse(v.snapshot.valid_until) <= this.now())
      )
        throw Error('Policy snapshot expired; refreshing');
      const confirmation = await this.controlList(endpoint);
      if (!current()) return;
      if (
        confirmation.error ||
        confirmation.generation !== generation ||
        inventoryStamp(confirmation) !== baselineStamp
      ) {
        this.policyLast = -Infinity;
        return;
      }
      this.policySequence = BigInt(v.snapshot.sequence);
      this.pendingPair = { reply: baseline, policy: v, epoch: mutationEpoch, stamp: baselineStamp };
      this.publishPair();
    } catch (e) {
      if (current()) {
        this.state.control.policyError = String(e);
        if (this.pendingInventory) {
          this.state.control.rules = this.pendingInventory.rules;
          this.state.control.rule_states = this.pendingInventory.rule_states;
        }
        this.state.control.policy = undefined;
      }
    } finally {
      this.policyBusy = false;
      this.emit();
    }
  }
  private reviewNumber = 0;
  private sessionRevision = 0;
  private reviewAuthority = '';
  private reviewGroups = new Map<string, { key: string; revision: number }>();
  private reviewRevisions = new Map<string, number>();
  private nextReviewDeadline = Infinity;
  // Invalidate on a changed set, including same-count replacements, without
  // re-reviewing on each list publication, unrelated application or clock tick.
  // This is a conservative dependency set. Only the daemon counts matches.
  private updateReviewRevisions(r?: Reply) {
    const now = this.now();
    const impact = r?.capabilities.includes(DECISION_IMPACT_CAPABILITY);
    const groups = new Map<string, { ids: string[]; inputs: string[] }>();
    this.nextReviewDeadline = Infinity;
    for (const e of r?.events ?? []) {
      const deadline = Date.parse(e.deadline);
      if (e.state !== 'awaiting-decision' || !(deadline > now)) continue;
      const app = e.attribution.application;
      const key = impact && app?.key ? JSON.stringify([app.key, e.flow.direction]) : e.id;
      const group = groups.get(key) ?? { ids: [], inputs: [] };
      group.ids.push(e.id);
      group.inputs.push(JSON.stringify([e.id, e.first_seen, e.deadline, e.flow, e.remembered_filter,
        e.ask_rule, app?.revision, e.attribution.owners.map(o => [o.uid, o.pid, o.start_ticks])]));
      groups.set(key, group);
      this.nextReviewDeadline = Math.min(this.nextReviewDeadline, deadline);
    }
    const next = new Map<string, { key: string; revision: number }>();
    this.reviewRevisions.clear();
    if (r && groups.size) {
      const authority = JSON.stringify([r.generation, r.read_only, r.permissions, r.network_zones?.revision,
        impact, r.capabilities.includes(REMEMBER_FIELDS_CAPABILITY), r.capabilities.includes(REMEMBER_ZONE_CAPABILITY),
        r.rules?.map(rule => [rule.id, rule.version, rule.disabled]).sort()]);
      if (authority !== this.reviewAuthority) this.reviewGroups.clear();
      if (authority !== this.reviewAuthority || !r.process_session_capability) this.sessionRevision++;
      this.reviewAuthority = authority;
      for (const [id, group] of groups) {
        const key = JSON.stringify(group.inputs.sort());
        const previous = this.reviewGroups.get(id);
        const revision = previous?.key === key ? previous.revision : ++this.reviewNumber;
        next.set(id, { key, revision });
        for (const request of group.ids) this.reviewRevisions.set(request, revision);
      }
    }
    this.reviewGroups = next;
    this.updateTemporaryRevisions(r, now);
    for (const [token, held] of this.sessionPreviews) {
      const retired = held.choice.wine
        ? !r?.wine_process_session_capability || held.wineRevision !== this.temporaryRevisions.get(held.choice.id)?.revision
        : !r?.process_session_capability;
      if (retired || held.authority !== this.reviewAuthority ||
          !this.reviewRevisions.has(held.choice.id) || Date.parse(held.preview.expires_at) <= now)
        this.sessionPreviews.delete(token);
    }
    for (const [token, held] of this.decisionPreviews)
      if (!held.sent && held.revision !== this.reviewRevisions.get(held.choice.id)) this.decisionPreviews.delete(token);
  }
  private decisionPreviews = new Map<
    string,
    { choice: Decision; preview: DecisionPreview; revision: number; sent: boolean }
  >();
  private reviewing = new Map<string, Promise<DecisionPreview>>();
  private decisionEvent(d: Decision) {
    const c = this.state.control,
      e = this.reply?.events.find((e) => e.id === d.id);
    if (
      !this.controller ||
      !canDecide(c) ||
      c.generation !== d.generation ||
      !e ||
      this.reviewFailures.has(d.id) ||
      e.state !== 'awaiting-decision' ||
      Date.parse(e.deadline) <= this.now() ||
      !e.scope_previews[d.scope === 'for-a-while' ? 'once' : d.scope]
    )
      throw Error('Request is no longer actionable');
    return e;
  }
  async previewDecision(raw: Decision): Promise<DecisionPreview> {
    const d = validateDecision(raw),
      c = this.state.control,
      e = this.decisionEvent(d);
    if (
      d.scope === 'once' ||
      !!d.preview_token ||
      !c.capabilities?.includes(
        d.remember ? REMEMBER_FIELDS_CAPABILITY : REMEMBER_ZONE_CAPABILITY,
      ) ||
      !d.network_zone ||
      d.zone_revision !== c.networkZones?.revision
    )
      throw Error('Remembered network scope unavailable');
    if (
      d.network_zone !== 'any' &&
      (e.flow.network_scope?.state !== 'known' ||
        e.flow.network_scope.zone !== d.network_zone ||
        e.flow.network_scope.revision !== d.zone_revision)
    )
      throw Error('Network zone does not match this connection');
    const revision = this.reviewRevisions.get(d.id);
    if (!revision || !c.connected) throw Error('Request is no longer available for review');
    const key = JSON.stringify(d);
    for (const [token, v] of this.decisionPreviews) {
      if (Date.parse(v.preview.expires_at) <= this.now() && !v.sent)
        this.decisionPreviews.delete(token);
      else if (!v.sent && v.revision === revision && JSON.stringify(v.choice) === key) return v.preview;
    }
    const flight = revision + ':' + key;
    const pending = this.reviewing.get(flight);
    if (pending) return pending;
    const work = this.fetchDecisionPreview(d, e, revision, !!c.capabilities?.includes(DECISION_IMPACT_CAPABILITY));
    this.reviewing.set(flight, work);
    try { return await work; } finally { this.reviewing.delete(flight); }
  }
  private async fetchDecisionPreview(d: Decision, e: RequestEvent, revision: number, impact: boolean) {
    const r = await call(this.controller!, { operation: 'decision-preview', ...d, ...(impact && { review_impact: true }) });
    if (this.reviewRevisions.get(d.id) !== revision || this.stopped)
      throw Error(REMEMBER_REVIEW_CHANGED + 'The request list changed. Review again.');
    if (r.error) {
      if (r.error_code === 'capacity') throw Error(REVIEW_BUSY);
      const reported = r.events.find(event => event.id === d.id);
      const failure = reviewFailureOf(reported) ?? terminalReviewFailure(r.error_code, r.error);
      if (failure && r.generation === d.generation && this.state.control.generation === d.generation) {
        // Retain the original details for a bounded, explicitly non-actionable
        // future-rule workflow; never bind this refusal to a newer connection.
        if (this.reviewFailures.size >= 64 && !this.reviewFailures.has(d.id))
          this.reviewFailures.delete(this.reviewFailures.keys().next().value!);
        const previous = this.reviewFailures.get(d.id);
        // Paired Allow/Deny previews may race: a later generic stale reply must
        // not erase the first precise socket/identity failure (or its details).
        if (!previous || previous.failure.code === 'stale_decision' && failure.code !== 'stale_decision')
          this.reviewFailures.set(d.id, { generation: d.generation, event: reported?.revalidation ? reported : e, failure, until: this.now() + 300000 });
        for (const [token, held] of this.decisionPreviews)
          if (!held.sent && held.choice.generation === d.generation && held.choice.id === d.id)
            this.decisionPreviews.delete(token);
        this.emit();
      }
      throw Error(r.error);
    }
    if (r.generation !== d.generation) throw Error('Daemon generation changed');
    const p = agreesWithDecision(
      parseDecisionPreview(r.decision_preview),
      d,
      this.decisionEvent(d),
      this.now(),
    );
    if (this.decisionPreviews.size >= 64) throw Error('Too many retained decision reviews');
    if (impact && p.matching_pending === undefined)
      throw Error('The daemon did not confirm the matching request count. Refresh the review.');
    this.decisionPreviews.set(p.token, { choice: d, preview: p, revision, sent: false });
    return p;
  }
  private requestRules = new Map<string, {
    choice: RequestRuleChoice; preview: RequestRulePreview;
    phase: 'reviewed' | 'submitting' | 'unknown' | 'saved'; saved?: Rule;
  }>();
  private requestRuleEvent(c: RequestRuleChoice) {
    const state = this.view(), e = state.control.events.find((x) => x.id === c.id);
    if (!this.controller || !state.control.connected || !canManageRules(state.control) ||
        state.control.generation !== c.generation || !requestRuleAvailable(e, state.control.capabilities))
      throw Error('An application rule cannot be saved from this request');
    return e!;
  }
  // Never decides or releases the request; the backend validates the
  // executable it captured from the verified requester.
  async previewRequestRule(raw: unknown): Promise<RequestRulePreview> {
    const c = validateRequestRule(raw);
    this.requestRuleEvent(c);
    if (c.zone_revision !== (this.state.control.networkZones?.revision || '')) throw Error('Network definition changed; review again');
    const key = requestRuleKey(c);
    for (const [token, v] of this.requestRules) {
      if (v.phase === 'reviewed' && Date.parse(v.preview.expires_at) <= this.now()) this.requestRules.delete(token);
      else if (v.phase === 'reviewed' && requestRuleKey(v.choice) === key) return v.preview;
    }
    const r = await call(this.controller!, { operation: 'request-rule-preview', ...c });
    // Keep the backend's code (e.g. identity_unverifiable) so the card can classify it.
    if (r.error) throw Error((r.error_code ? r.error_code + ': ' : '') + r.error);
    if (r.generation !== c.generation) throw Error('Daemon generation changed');
    const preview = parseRequestRulePreview(r.request_rule_preview, c);
    const original = this.requestRuleEvent(c);
    if (original.state === 'expired' && !matchesRetainedRule(original, c, preview))
      throw Error('Rule preview does not match the retained application and selected scope');
    if (this.requestRules.size >= 64) this.requestRules.delete(this.requestRules.keys().next().value!);
    this.requestRules.set(preview.token, { choice: c, preview, phase: 'reviewed' });
    return preview;
  }
  // Same token only: a repeated click or an unknown acknowledgement re-asks the
  // backend for this receipt and can never create a second rule.
  async saveRequestRule(raw: unknown): Promise<{ message: string; rule: Rule; replayed: boolean }> {
    const c = validateRequestRule(raw, true), held = this.requestRules.get(c.preview_token!);
    if (!held || requestRuleKey(held.choice) !== requestRuleKey(c)) throw Error('Reviewed rule unavailable; review again');
    if (held.phase === 'saved' && held.saved)
      return { message: `Already saved: ${held.preview.summary}. Applies to future connections; the ended request was not allowed.`, rule: held.saved, replayed: true };
    if (held.phase === 'submitting') throw Error('Saving · waiting for backend acknowledgement');
    const original = this.requestRuleEvent(c);
    if (original.state === 'expired' && !matchesRetainedRule(original, c, held.preview))
      throw Error('The retained application or reviewed scope changed');
    return this.ruleMutation(async () => {
      held.phase = 'submitting';
      let r: Reply;
      try {
        r = await call(this.controller!, { operation: 'request-rule-save', ...c });
      } catch (error) {
        held.phase = 'unknown';
        this.reconcileAfter = this.listIssued;
        throw Error('Save acknowledgement lost; use Check result (same review, never a new rule). ' + String((error as Error)?.message ?? error));
      }
      if (r.error) {
        held.phase = 'reviewed';
        throw Error((r.error_code ? r.error_code + ': ' : '') + r.error);
      }
      const rule = r.saved_rule;
      if (!rule || rule.id !== held.preview.rule.id || rule.version !== held.preview.rule.version) {
        held.phase = 'unknown';
        throw Error('Unexpected save acknowledgement; inspect Rules');
      }
      held.phase = 'saved';
      held.saved = rule;
      this.settle(c.generation, r.settled ?? [], r.server_time, r.snapshot_revision);
      // The ended request is answered by its saved rule: it leaves the queue.
      if (this.closedEnded.size >= 1024) this.closedEnded.delete(this.closedEnded.values().next().value!);
      this.closedEnded.add(settlementKey(c.generation, c.id));
      this.reviewFailures.delete(c.id);
      this.emit();
      return { message: `Saved: ${held.preview.summary}. Applies to future connections; the ended request was not allowed.`, rule, replayed: !!r.replayed };
    });
  }
  // This opens a separate rule editor; it never sends Decide for the old flow.
  futureApplicationSource(value: { generation: string; id: string }) {
    if (!value || typeof value !== 'object' || Object.keys(value).sort().join(',') !== 'generation,id' ||
        ![value.generation, value.id].every(v => typeof v === 'string' && v.length > 0 && v.length <= 256))
      throw Error('Invalid original request');
    const state = this.view(), event = state.control.events.find(e => e.id === value.id);
    if (!event || value.generation !== state.control.generation ||
        event.attempt?.phase === 'unknown' || event.attempt?.phase === 'submitting' ||
        (!this.reviewFailures.has(event.id) && event.state === 'awaiting-decision' && event.remainingMs > 0))
      throw Error('Resolve the original request or its uncertain result first; no rule opened');
    const source = freshApplicationRuleSource(state, event);
    if (!source) throw Error('No fresh independently verified application identity is visible. Open the application in Activity after it reconnects; the ended connection cannot be approved.');
    return source;
  }
  // The token is minted for one request/action by this Backend. A status read
  // never authorizes or resends a decision. A missing result can still be in flight.
  private async reconcileOnce(generation: string, id: string, token: string): Promise<Attempt> {
    const known = () => this.state.control.generation === generation && this.attempts.get(id);
    const original = known();
    if (!this.controller || !this.state.control.connected || this.state.control.readOnly ||
        !original || original.phase !== 'unknown' || original.reconcile !== token || original.scope !== 'once')
      throw Error('Original Once receipt unavailable');
    let reply: Reply;
    try {
      reply = await call(this.controller, { operation: 'mutation-status', generation, mutation_id: token });
    } catch (error) {
      throw transportFailure(error) ? new ReceiptUnavailable((error as Error).message) : error;
    }
    const current = known();
    if (this.stopped || reply.generation !== generation || !current) throw Error('Daemon generation or request changed');
    if (current.phase === 'acknowledged') return current;
    if (current !== original) throw Error('Original Once attempt changed');
    if (reply.error_code === 'not_found') return original;
    if (reply.error) throw Error(reply.error);
    const action = token.split(':')[2] === 'allow' ? 'allow' : 'block';
    const state = action === 'allow' ? 'allowed' : 'blocked';
    if (!confirmsOnce(reply, token, id, state))
      throw Error('Invalid Once decision receipt');
    const result: Attempt = { phase: 'acknowledged', scope: 'once', message: `Backend confirmed ${state}` };
    this.attempts.set(id, result);
    this.settle(generation, [{ id, state }], reply.server_time);
    const entry = this.results.find(r => r.generation === generation && r.eventId === id && r.severity === 'unknown');
    const outcome = attemptResult(result, action);
    if (entry) Object.assign(entry, outcome);
    this.emit();
    this.reconcileSoon();
    return result;
  }
  async reconcileDecision(value: {
    generation: string;
    id: string;
    preview_token: string;
  }): Promise<Attempt> {
    if (value.preview_token.startsWith('once:')) return this.reconcileOnce(value.generation, value.id, value.preview_token);
    const held = this.decisionPreviews.get(value.preview_token);
    if (
      !held?.sent ||
      held.choice.generation !== value.generation ||
      held.choice.id !== value.id ||
      !this.controller ||
      !this.state.control.connected ||
      this.state.control.readOnly ||
      this.state.control.generation !== value.generation
    )
      throw Error('Original decision receipt unavailable; no decision resent');
    let r: Reply;
    try {
      r = await call(this.controller, {
        operation: 'decision-status',
        generation: value.generation,
        preview_token: value.preview_token,
      });
    } catch (e) {
      throw transportFailure(e) ? new ReceiptUnavailable((e as Error).message) : e;
    }
    if (r.error || r.generation !== value.generation)
      throw Error(r.error || 'Daemon generation changed');
    const receipt = r.decision_receipt as
      { state?: string; preview?: unknown; decision?: unknown; saved_rule?: unknown } | undefined;
    const expected = held.preview,
      p = parseDecisionPreview(receipt?.preview);
    if (JSON.stringify(p) !== JSON.stringify(expected)) throw Error('Receipt preview changed');
    let result: Attempt = {
      phase: 'unknown',
      message: 'Outcome still uncertain; no decision resent.',
      reconcile: value.preview_token,
    };
    if (receipt?.state === 'committed') {
      const parsed = parseReply({
        ...r,
        decision: receipt.decision,
        saved_rule: receipt.saved_rule,
      });
      if (
        parsed.decision?.id !== value.id ||
        parsed.decision.state !== (held.choice.action === 'allow' ? 'allowed' : 'blocked') ||
        !parsed.saved_rule ||
        !sameRememberedRule(parsed.saved_rule, expected.rule)
      )
        throw Error('Invalid committed decision receipt');
      result = {
        phase: 'acknowledged',
        message: `Backend confirmed ${parsed.decision.state} · ${parsed.decision.reason}`,
        rule: parsed.saved_rule,
      };
    } else if (receipt?.state !== 'pending') throw Error('Invalid decision receipt');
    // Recheck after the await: only the same generation's still-current
    // unknown attempt for this receipt may change, and only forwards. A late
    // pending reply never overwrites a confirmation; a removed, replaced or
    // stopped request is never revived.
    const current = this.attempts.get(value.id);
    if (current?.phase === 'acknowledged' && this.state.control.generation === value.generation) return current;
    if (this.stopped || this.state.control.generation !== value.generation || current?.phase !== 'unknown' || current.reconcile !== value.preview_token)
      throw Error('Request changed while its result was checked; nothing recorded');
    if (result.phase === 'acknowledged') {
      this.decisionPreviews.delete(value.preview_token);
      this.attempts.set(value.id, result);
      this.reconcileAfter = this.listIssued;
      this.emit();
      this.reconcileSoon();
    }
    return result;
  }
  async decide(raw: Decision, onRuleAcknowledged?: () => void): Promise<Attempt> {
    const d = validateDecision(raw);
    // Only the token explicitly reviewed by the operator can be submitted.
    return d.scope === 'once' || d.scope === 'wine-retries' || d.scope === 'wine-process' || d.scope === 'for-a-while'
      ? this.decideInner(d)
      : this.ruleMutation(() => this.decideInner(d, onRuleAcknowledged));
  }
  private atDecisionLimit() {
    // A group reserves multiple IDs with a single shared submission.
    return new Set([...this.attempts.values()].filter(a => a.phase === 'submitting')).size >= 8;
  }
  private async decideInner(raw: Decision, onRuleAcknowledged?: () => void): Promise<Attempt> {
    const d = validateDecision(raw);
    const c = this.state.control;
    const e = this.reply?.events.find((e) => e.id === d.id);
    const temporary = d.scope === 'for-a-while';
    const retryChoice = !!c.capabilities?.includes('wine-retry-consent-v1') && (d.scope === 'wine-retries' || d.scope === 'wine-process');
    if (isSavedWineScope(d.scope) && (!canManageRules(c) || c.permissions?.can_manage_rules !== true || !e?.attribution.reported_wine))
      throw Error('Saved Wine approval unavailable for this request');
    if (temporary && !forAWhileSupported(c.capabilities))
      throw Error('For a while unsupported by this backend');
    if (temporary && d.duration_seconds !== undefined && !forAWhileDurations(c).includes(d.duration_seconds))
      throw Error('This For a while duration is not offered by the backend');
    if (
      !this.controller ||
      !c.connected ||
      !canDecide(c) ||
      c.generation !== d.generation ||
      !e ||
      (retryChoice ? !wineRetryOffer(e, d.scope, this.now()) :
        this.reviewFailures.has(d.id) || e.state !== 'awaiting-decision' || Date.parse(e.deadline) <= this.now()) ||
      // For a while decides like Once (plus a backend lease); same admission.
      !e.scope_previews[d.scope === 'for-a-while' ? 'once' : d.scope] ||
      this.attempts.has(d.id) ||
      this.atDecisionLimit()
    )
      throw Error('Request is no longer actionable; refresh authoritative state');
    const zoned =
      d.scope !== 'once' && !isWineAllowScope(d.scope) &&
      !temporary &&
      (c.capabilities?.includes(REMEMBER_ZONE_CAPABILITY) ||
        c.capabilities?.includes(REMEMBER_FIELDS_CAPABILITY));
    if (d.remember && (!zoned || !c.capabilities?.includes(REMEMBER_FIELDS_CAPABILITY)))
      throw Error('Remember fields unsupported by this backend');
    const held = d.preview_token ? this.decisionPreviews.get(d.preview_token) : undefined;
    if (zoned) {
      if (!held || held.sent || !d.preview_token || held.revision !== this.reviewRevisions.get(d.id))
        throw Error(REMEMBER_REVIEW_CHANGED + 'Fresh decision preview required');
      agreesWithDecision(held.preview, d, e, this.now());
      held.sent = true;
    } else if (d.network_zone || d.zone_revision || d.preview_token)
      throw Error('Decision network scope unsupported');
    const onceMutation = d.scope === 'once' && c.capabilities?.includes('once-mutation-receipts-v1')
      ? `once:${d.id}:${d.action}:${randomBytes(16).toString('hex')}` : undefined;
    this.attempts.set(d.id, {
      phase: 'submitting',
      message: 'Submitting · waiting for backend acknowledgement',
    });
    this.emit();
    let result: Attempt;
    try {
      const r = await call(this.controller, {
        operation: retryChoice ? 'wine-retry-consent' : 'decide',
        ...(onceMutation ? { mutation_id: onceMutation } : {}),
        generation: d.generation,
        ...(zoned
          ? {
              generation: d.generation,
              network_zone: d.network_zone,
              zone_revision: d.zone_revision,
              preview_token: d.preview_token,
              ...(d.remember ? { remember: d.remember } : {}),
              ...(d.duration_seconds !== undefined ? { duration_seconds: d.duration_seconds } : {}),
            }
          : {}),
        ...(temporary && d.duration_seconds !== undefined ? { duration_seconds: d.duration_seconds } : {}),
        id: d.id,
        action: d.action,
        scope: d.scope,
      });
      if (r.generation !== d.generation) throw Error('Backend generation changed');
      // These explicit refusals precede a write. Invalidate both action
      // previews and return to review. A lost acknowledgement still goes
      // through decision-status below and never enters this branch.
      if (r.error && zoned && ['impact_changed', 'preview_expired', 'preview_mismatch'].includes(r.error_code)) {
        this.attempts.delete(d.id);
        for (const [token, item] of this.decisionPreviews)
          if (item.choice.id === d.id && (!item.sent || token === d.preview_token)) this.decisionPreviews.delete(token);
        this.emit();
        throw new DecisionRefused(REMEMBER_REVIEW_CHANGED + (r.error_code === 'impact_changed'
          ? 'Matching requests changed. Refresh and confirm again.'
          : 'Preview changed or expired. Refresh and confirm again.'));
      }
      if ((onceMutation || isSavedWineScope(d.scope)) && r.error_code === 'snapshot_unavailable') throw Error(r.error);
      if (r.error && temporary && r.error_code === 'process_scope_unavailable') {
        // Nothing was decided: the request stays answerable (Once/Remember).
        this.attempts.delete(d.id);
        this.emit();
        throw new DecisionRefused('process_scope_unavailable: ' + r.error);
      }
      if (r.error) {
        result = {
          phase: 'rejected',
          message: 'Backend rejected: ' + (r.error_code ? r.error_code + ': ' : '') + r.error,
        };
        // The refusal may itself have ended the request: read the list first.
        this.reconcileAfter = this.listIssued;
      } else if (
        r.decision?.id !== d.id ||
        (retryChoice ? r.wine_retry_scope !== d.scope || !['rechecking', 'expired'].includes(r.decision.state) :
          r.decision.state !== (d.action === 'allow' ? 'allowed' : 'blocked')) ||
        (onceMutation && !confirmsOnce(r, onceMutation, d.id, r.decision.state)) ||
        (isSavedWineScope(d.scope) && (!r.saved_rule || !isWineConsentSchema(r.saved_rule.schema) ||
          (d.scope === 'wine-always') !== (r.saved_rule.schema === 10) ||
          (d.scope === 'wine-always' && !matchesWineAlways(e, r.saved_rule)) ||
          r.decision.rule !== r.saved_rule.id || r.saved_rule.filter.application !== e.attribution.reported_wine?.application.key ||
          r.saved_rule.filter.wine_reported_prefix !== e.attribution.reported_wine?.application.prefix ||
          r.saved_rule.filter.revision !== e.attribution.reported_wine?.application.revision)) ||
        (zoned && (!r.saved_rule || !sameRememberedRule(r.saved_rule, held!.preview.rule)))
      )
        throw Error('Invalid decision acknowledgement');
      else {
        result = {
          phase: 'acknowledged',
          message: retryChoice ? `Retry permission recorded. ${r.decision.reason}` : `Backend acknowledged ${r.decision.state} · ${r.decision.reason}`,
          rule: r.saved_rule,
          scope: d.scope,
          leaseUntil: temporary ? r.decision.lease?.until : undefined,
        };
        this.settle(d.generation, [{ id: d.id, state: r.decision.state, event: r.decision }, ...(r.settled ?? [])], r.server_time, r.snapshot_revision);
      }
    } catch (e) {
      if (e instanceof DecisionRefused) throw Error(e.message);
      result = {
        phase: 'unknown',
        message:
          'Acknowledgement unavailable; outcome unknown. No automatic retry. ' +
          (e as Error).message,
        reconcile: onceMutation ?? (zoned ? d.preview_token : undefined),
        scope: d.scope,
      };
      // No further prompt until a list issued after this point was read.
      this.reconcileAfter = this.listIssued;
    }
    // A reply from an old connection must never mutate a new session.
    if (this.state.control.generation === d.generation) {
      // Only an uncertain outcome needs the sent preview for decision-status.
      // Completed decisions must not consume the next card's review capacity.
      if (held && result.phase !== 'unknown' && this.decisionPreviews.get(held.preview.token) === held)
        this.decisionPreviews.delete(held.preview.token);
      this.attempts.set(d.id, result);
      // Hide the answered card now. The next popup waits for reconciliation.
      if (result.phase === 'acknowledged' && result.rule) onRuleAcknowledged?.();
    }
    this.emit();
    this.reconcileSoon();
    if (result.phase === 'unknown' && result.reconcile)
      this.checkReceipt({ generation: d.generation, id: d.id, preview_token: result.reconcile });
    return result;
  }
  // A lost or late acknowledgement leaves the committed outcome knowable from
  // its receipt: ask (read-only) a bounded number of times. Only a committed
  // receipt that matches the reviewed rule becomes acknowledged.
  private checkReceipt(value: { generation: string; id: string; preview_token: string }) {
    if (this.stopped) return;
    const run = this.checkReceiptLoop(value).finally(() => this.receiptChecks.delete(value.preview_token));
    this.receiptChecks.set(value.preview_token, run);
  }
  private receiptDelay(ms: number) {
    return new Promise<void>((resolve) => {
      if (this.stopped) return resolve(); // never schedule after stop
      const done = () => {
        clearTimeout(timer);
        this.receiptWaits.delete(done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.receiptWaits.add(done);
    });
  }
  private async checkReceiptLoop(value: { generation: string; id: string; preview_token: string }) {
    const current = () => {
      const a = this.attempts.get(value.id);
      return !this.stopped && this.state.control.generation === value.generation && a?.phase === 'unknown' && a.reconcile === value.preview_token;
    };
    for (const delay of this.receiptCheckDelays) {
      // Checked before scheduling and again after waking.
      if (!current()) return;
      await this.receiptDelay(delay);
      if (!current()) return;
      try {
        if ((await this.reconcileDecision(value)).phase === 'acknowledged') return;
      } catch (e) {
        // An unreadable receipt (slow daemon, lost reply, disconnect) is retried
        // within the bound; an invalid or mismatched one ends the checks.
        if (e instanceof ReceiptUnavailable || !this.state.control.connected) continue;
        return;
      }
    }
  }
  // local-pair-v1: both sides of one verified local connection. The backend
  // confirms the exact pair (events referencing each other) and returns BOTH
  // verdicts; nothing is inferred here and no retry is sent.
  async decidePair(raw: PairChoice): Promise<PairSubmission> {
    const d = validatePairChoice(raw),
      c = this.state.control;
    const listed = d.ids.map((id) => this.reply?.events.find((e) => e.id === id));
    if (
      !this.controller ||
      !c.connected ||
      !canDecide(c) ||
      c.generation !== d.generation ||
      !c.capabilities?.includes(LOCAL_PAIR_CAPABILITY) ||
      listed.some((e) => !e) ||
      !listed.some((e) => e!.state === 'awaiting-decision' && Date.parse(e!.deadline) > this.now() && !this.attempts.has(e!.id))
    )
      throw Error('Pair is no longer actionable; refresh authoritative state');
    // Both sides are in flight: never presented again while submitting.
    const pending = listed.filter((e) => e!.state === 'awaiting-decision').map((e) => e!.id);
    const mark = (a: Attempt) => {
      if (this.state.control.generation === d.generation) for (const id of pending) this.attempts.set(id, a);
      this.emit();
    };
    mark({ phase: 'submitting', message: 'Submitting · waiting for backend acknowledgement' });
    const unknown = (reason: string): PairSubmission => {
      const result = { phase: 'unknown' as const, message: 'Acknowledgement unavailable; outcome unknown. No automatic retry. ' + reason };
      mark(result);
      this.reconcileAfter = this.listIssued;
      this.reconcileSoon();
      return result;
    };
    let r: Reply;
    try {
      r = await call(this.controller, { operation: 'decide-pair', generation: d.generation, event_ids: d.ids, action: d.action, scope: d.scope });
    } catch (error) {
      return unknown(String((error as Error)?.message ?? error));
    }
    // A genuine generation_conflict refuses this request before mutation. A
    // different generation on a success (or other error) cannot confirm it.
    if (r.error_code === 'snapshot_unavailable' || (r.error && r.pair))
      return unknown(r.error || 'Backend could not publish the decision snapshot');
    if (r.generation !== d.generation && !(r.error && r.error_code === 'generation_conflict'))
      return unknown('Backend generation changed');
    if (r.error) {
      if (this.state.control.generation === d.generation) for (const id of pending) this.attempts.delete(id);
      this.emit();
      this.reconcileSoon();
      return { phase: 'rejected', message: (r.error_code ? r.error_code + ': ' : '') + r.error };
    }
    const p = r.pair;
    const decided = d.action === 'allow' ? 'allowed' : 'blocked';
    if (!p || p.events.length !== listed.length ||
        !listed.every(original => p.events.some(e => e.id === original!.id &&
          e.flow.direction === original!.flow.direction &&
          e.state === (original!.state === 'awaiting-decision' ? decided : original!.state))) ||
        (listed.length === 1 && (listed[0]!.flow.direction !== 'outgoing' || p.incoming_admission?.action !== d.action))) {
      return unknown('Invalid pair acknowledgement');
    }
    const text = pairResultText(p);
    if (this.state.control.generation === d.generation) {
      for (const e of p.events)
        if (e.state === 'allowed' || e.state === 'blocked')
          this.attempts.set(e.id, { phase: 'acknowledged', message: `Backend acknowledged ${e.state} · ${e.reason}`, scope: 'once' });
    }
    this.settle(d.generation, [...p.events.map((e) => ({ id: e.id, state: e.state, event: e })), ...(r.settled ?? [])], r.server_time, r.snapshot_revision);
    this.emit();
    this.reconcileSoon();
    return { phase: 'acknowledged', message: r.scope_preview || p.sentence, text, result: p };
  }
  // Bind the card to the reviewed request and authority, independently from
  // grouped Once and Remember, which depend on the exact current queue.
  private temporarySequence = 0;
  private temporaryAuthority = '';
  private temporaryRevisions = new Map<string, { key: string; revision: number }>();
  private temporaryPreviews = new Map<string, {
    choice: ScopedTemporaryChoice; preview: ScopedTemporaryPreview; expires: number;
  }>();
  private invalidateTemporary() {
    this.temporaryPreviews.clear();
    this.temporaryRevisions.clear();
    this.state.control.wineProcessSessions = undefined;
    this.state.control.scopedTemporaryPermissions = undefined;
    this.state.control.scopedTemporaryRefreshing = true;
  }
  private updateTemporaryRevisions(r: Reply | undefined, now: number) {
    const next = new Map<string, { key: string; revision: number }>();
    const fixed = r?.scoped_temporary_capability && r.scoped_temporary_durations && r.scoped_temporary_permissions;
    const windows = r?.wine_process_session_capability && r.wine_process_sessions;
    if (r && (fixed || windows)) {
      const authority = JSON.stringify([this.reviewAuthority, this.mutationEpoch, r.peer_uid, r.mode,
        r.wine_process_session_capability, r.wine_process_sessions?.map(p => p.id).sort(),
        r.scoped_temporary_capability, r.scoped_temporary_durations,
        r.scoped_temporary_permissions?.map(p => p.id).sort(), r.process_sessions?.map(p => p.id).sort()]);
      const sameAuthority = this.temporaryAuthority === authority;
      this.temporaryAuthority = authority;
      const seen = new Set<string>();
      for (const e of r.events) {
        if (seen.has(e.id)) {
          next.delete(e.id);
          continue;
        }
        seen.add(e.id);
        if (!(fixed && e.scoped_temporary?.identities.length || windows && e.wine_process_session === 'process') ||
            e.state !== 'awaiting-decision' ||
            !(Date.parse(e.deadline) > now)) continue;
        const a = e.attribution, app = a.application;
        const key = JSON.stringify([e.first_seen, e.deadline, e.flow, e.ask_rule, e.scoped_temporary,
          e.wine_process_session, e.wine_execution, a.status, a.visibility_complete, a.runtime_table, !!a.reported_wine, !!e.local_peer,
          app?.kind, app?.key, app?.revision, app?.prefix, app?.executable,
          a.owners.map(o => [o.uid, o.pid, o.start_ticks]).sort(), a.sockets]);
        const prior = this.temporaryRevisions.get(e.id);
        next.set(e.id, sameAuthority && prior?.key === key ? prior : { key, revision: ++this.temporarySequence });
      }
    }
    this.temporaryRevisions = next;
    for (const [token, held] of this.temporaryPreviews)
      if (next.get(held.choice.id)?.revision !== held.choice.temporaryRevision ||
          Date.parse(held.preview.expires_at) <= now || held.expires <= performance.now())
        this.temporaryPreviews.delete(token);
  }
  private temporaryTarget(d: ScopedTemporaryChoice) {
    const c = this.view().control, e = c.events.find(item => item.id === d.id);
    if (!this.stopped && e && c.scopedTemporaryPermissions && offeredTemporaryChoice(c, e, d)) return e;
  }
  async scopedTemporaryPreview(raw: ScopedTemporaryChoice): Promise<ScopedTemporaryPreview> {
    const choice = validateScopedTemporaryChoice(raw);
    if (!this.controller || !this.temporaryTarget(choice)) throw Error('Temporary permission unavailable');
    const { temporaryRevision, ...wire } = choice;
    const start = performance.now();
    const r = await call(this.controller, { operation: 'scoped-temporary-preview', ...wire });
    const preview = r.scoped_temporary_preview, e = this.temporaryTarget(choice);
    if (r.error) throw Error(r.error);
    if (r.error_code || r.read_only || r.generation !== choice.generation || !e || !preview ||
        Date.parse(preview.expires_at) > Date.parse(e.deadline) ||
        !matchesScopedTemporary(preview.permission, choice, e))
      throw Error('Temporary permission preview changed. Refresh review.');
    const cap = preview.permission.policy_expires_at;
    const expiry = Math.min(Date.parse(preview.expires_at), cap ? Date.parse(cap) : Infinity);
    // Keep an independent monotonic limit even if the server clock changes.
    const expires = start + Math.min(30000, expiry - Date.parse(r.server_time));
    if (expiry <= this.now() || expires <= performance.now()) throw Error('Temporary permission preview expired');
    if (this.temporaryPreviews.size >= 128)
      this.temporaryPreviews.delete(this.temporaryPreviews.keys().next().value!);
    this.temporaryPreviews.set(preview.token, { choice, preview, expires });
    return preview;
  }
  async scopedTemporary(raw: ScopedTemporaryConfirmation): Promise<ScopedTemporarySubmission> {
    const d = validateScopedTemporaryChoice(raw, true);
    const { preview_token, ...choice } = d;
    const held = this.temporaryPreviews.get(preview_token), e = this.temporaryTarget(d);
    const cap = held?.preview.permission.policy_expires_at;
    if (!this.controller || !held || !e || this.atDecisionLimit() || held.expires <= performance.now() ||
        JSON.stringify(held.choice) !== JSON.stringify(choice) || Date.parse(held.preview.expires_at) <= this.now() ||
        (cap && Date.parse(cap) <= this.now()) || !matchesScopedTemporary(held.preview.permission, d, e))
      return { phase: 'rejected', message: 'Temporary permission preview changed or expired. Refresh review.' };
    for (const [token, entry] of this.temporaryPreviews)
      if (entry.choice.id === d.id) this.temporaryPreviews.delete(token);
    const submission: Attempt = { phase: 'submitting', message: 'Waiting for temporary permission acknowledgement' };
    this.attempts.set(d.id, submission);
    this.emit();
    const finish = (outcome: ScopedTemporarySubmission, reply?: Reply) => {
      if (this.attempts.get(d.id) === submission) {
        const attempt: Attempt = { phase: outcome.phase, message: outcome.message };
        if (attempt.phase !== 'acknowledged') this.refreshAttempts.add(attempt);
        this.attempts.set(d.id, attempt);
      }
      this.refreshSessions(d.generation, reply);
      return outcome;
    };
    const unknown = () => finish({ phase: 'unknown', message: 'Temporary permission outcome unknown. No automatic retry.' });
    let r: Reply;
    try {
      const { temporaryRevision, ...wire } = d;
      r = await call(this.controller, { operation: 'scoped-temporary-confirm', ...wire });
    } catch {
      return unknown();
    }
    if (r.generation !== d.generation || r.read_only) return unknown();
    const permission = r.scoped_temporary_permission, settled = r.settled;
    if (r.error && !permission && !settled?.length && r.error_code !== 'snapshot_unavailable')
      return finish({ phase: 'rejected', message: r.error });
    const state = d.action === 'allow' ? 'allowed' : 'blocked';
    if (r.error || r.error_code || !permission || !matchesCommittedTemporary(permission, held.preview.permission, r.server_time) ||
        !settled?.some(x => x.id === d.id) || new Set(settled.map(x => x.id)).size !== settled.length ||
        settled.some(x => !/^[0-9a-f]{32}$/.test(x.id) || x.state !== state || x.rule !== 'session:' + permission.id))
      return unknown();
    const unsettled = r.scoped_temporary_unsettled?.length ?? 0;
    return finish({
      phase: 'acknowledged', permission, settled: settled.length, unsettled,
      message: (d.action === 'allow' ? 'Temporary Allow' : 'Temporary Block') + ' · ' +
        settled.length + ' settled' + (unsettled ? ', ' + unsettled + ' unconfirmed' : '') +
        '. Check Pending for other requests.',
    }, r);
  }
  async revokeScopedTemporary(raw: ProcessSessionRevocation): Promise<ScopedTemporarySubmission> {
    const d = validateProcessSessionRevocation(raw), c = this.view().control;
    const permission = c.scopedTemporaryPermissions?.find(p => p.id === d.id);
    if (!this.controller || this.stopped || c.generation !== d.generation || !permission ||
        !canRevokeScopedTemporary(c, permission) || this.sessionRevocations.has(d.id))
      return { phase: 'rejected', message: 'Temporary permission no longer available. Review active permissions.' };
    this.sessionRevocations.add(d.id);
    const unknown: ScopedTemporarySubmission = { phase: 'unknown', message: 'End permission outcome unknown. No automatic retry.' };
    try {
      const r = await call(this.controller, { operation: 'scoped-temporary-revoke', ...d });
      if (r.error || r.error_code || r.generation !== d.generation || r.read_only || r.revoked_session_id !== d.id)
        return unknown;
      return { phase: 'acknowledged', message: 'Temporary permission ended' };
    } catch {
      return unknown;
    } finally {
      this.sessionRevocations.delete(d.id);
      this.refreshSessions(d.generation);
    }
  }
  private sessionTarget(d: ProcessSessionChoice) {
    const c = this.view().control;
    const e = c.events.find(x => x.id === d.id);
    if (!this.stopped && c.generation === d.generation && e && processSessionOffer(c, e) &&
        (d.wine ? e.wine_process_session === 'process' && e.sessionRevision && c.wineProcessSessions :
          e.wine_process_session !== 'process')) return e;
  }
  async processSessionPreview(raw: ProcessSessionChoice): Promise<ProcessSessionPreview> {
    const choice = validateProcessSessionChoice(raw);
    const target = this.sessionTarget(choice);
    if (!this.controller || !target) throw Error('Process permission unavailable');
    const authority = this.reviewAuthority;
    const { wine, ...wire } = choice;
    const wineRevision = wine ? target.sessionRevision : undefined;
    const r = await call(this.controller, { operation: wine ? 'process-session-wine-preview' : 'process-session-preview', ...wire });
    const preview = r.process_session_preview, e = this.sessionTarget(choice);
    if (r.error) throw Error(r.error);
    if (r.error_code || r.generation !== choice.generation || !e || !preview ||
        (wine && (r.read_only || wineRevision !== e.sessionRevision)) ||
        authority !== this.reviewAuthority || Date.parse(preview.expires_at) <= this.now() ||
        Date.parse(preview.expires_at) > Date.parse(e.deadline) || !matchesProcessSession(preview.permission, choice, e))
      throw Error('Process permission preview changed or expired');
    // Independent allow/block previews. Later arrivals are in scope by
    // design, so changing queue counts alone do not retire a valid preview.
    if (this.sessionPreviews.size >= 128) this.sessionPreviews.delete(this.sessionPreviews.keys().next().value!);
    const key = wine ? 'wine:' + preview.token : preview.token;
    this.sessionPreviews.set(key, { choice, preview, authority, wineRevision });
    return preview;
  }
  resumePermissions() {
    // The local monotonic clock can pause during sleep. Discard reviews
    // and inventory until a post-resume list supplies fresh deadlines.
    const generation = this.state.control.generation;
    if (generation) this.refreshSessions(generation);
  }
  private refreshSessions(generation: string, reply?: Reply) {
    if (this.state.control.generation === generation) {
      // Do not let a list already in flight bring back retired permissions.
      // Only a new inventory can establish that a process is still running.
      this.mutationEpoch++;
      this.state.control.processSessions = undefined;
      this.sessionPreviews.clear();
      this.sessionRevision++;
      this.reconcileAfter = this.listIssued;
      if (reply) this.settle(generation, reply.settled ?? [], reply.server_time, reply.snapshot_revision);
      this.invalidateTemporary();
      this.emit();
    }
    this.reconcileSoon();
  }
  async processSession(raw: ProcessSessionConfirmation): Promise<ProcessSessionSubmission> {
    const d = validateProcessSessionChoice(raw, true);
    const key = d.wine ? 'wine:' + d.preview_token : d.preview_token;
    const held = this.sessionPreviews.get(key), e = this.sessionTarget(d);
    if (!this.controller || !held || !e || this.atDecisionLimit() || held.authority !== this.reviewAuthority ||
        held.choice.wine !== d.wine || (d.wine && held.wineRevision !== e.sessionRevision) ||
        held.choice.id !== d.id || held.choice.generation !== d.generation || held.choice.action !== d.action ||
        held.choice.session_match.address !== d.session_match.address || held.choice.session_match.port !== d.session_match.port ||
        Date.parse(held.preview.expires_at) <= this.now() || !matchesProcessSession(held.preview.permission, d, e))
      return { phase: 'rejected', message: 'Process permission preview changed or expired. Review it again.' };
    for (const [token, item] of this.sessionPreviews)
      if (item.choice.id === d.id) this.sessionPreviews.delete(token);
    const submission: Attempt = { phase: 'submitting', message: 'Waiting for process permission acknowledgement' };
    this.attempts.set(d.id, submission);
    this.emit();
    const finish = (outcome: ProcessSessionSubmission, reply?: Reply) => {
      if (this.attempts.get(d.id) === submission) {
        const attempt: Attempt = { phase: outcome.phase, message: outcome.message };
        if (attempt.phase !== 'acknowledged') this.refreshAttempts.add(attempt);
        this.attempts.set(d.id, attempt);
      }
      this.refreshSessions(d.generation, reply);
      return outcome;
    };
    const unknown = () => finish({ phase: 'unknown', message: 'Process permission outcome unknown. No automatic retry.' });
    let r: Reply;
    try {
      const { wine, ...wire } = d;
      r = await call(this.controller, { operation: wine ? 'process-session-wine-confirm' : 'process-session-confirm', ...wire });
    } catch {
      return unknown();
    }
    if (d.wine && (r.read_only || r.generation !== d.generation)) return unknown();
    if (r.error && !r.process_session && !r.settled?.length && r.error_code !== 'snapshot_unavailable')
      return finish({ phase: 'rejected', message: r.error });
    const session = r.process_session, settled = r.settled;
    const state = d.action === 'allow' ? 'allowed' : 'blocked';
    if (r.error || r.error_code || r.generation !== d.generation || !session ||
        JSON.stringify(session) !== JSON.stringify(held.preview.permission) ||
        !settled?.some(x => x.id === d.id) || new Set(settled.map(x => x.id)).size !== settled.length ||
        settled.some(x => x.state !== state || x.rule !== 'session:' + session.id)) return unknown();
    return finish({
      phase: 'acknowledged', session, settled: settled.length,
      message: (d.action === 'allow' ? 'Allowed' : 'Blocked') + ' until this process exits · ' +
        settled.length + ' settled. Check Pending for other requests.',
    }, r);
  }
  async revokeProcessSession(raw: ProcessSessionRevocation): Promise<ProcessSessionSubmission> {
    const { wine, ...d } = validateProcessSessionRevocation(raw, true), c = this.view().control;
    const session = (wine ? c.wineProcessSessions : c.processSessions)?.find(s => s.id === d.id);
    if (!this.controller || this.stopped || c.generation !== d.generation || !session ||
        !canRevokeProcessSession(c, session) || this.sessionRevocations.has(d.id))
      return { phase: 'rejected', message: 'Process permission no longer available. Review the current permissions.' };
    this.sessionRevocations.add(d.id);
    const unknown: ProcessSessionSubmission = { phase: 'unknown', message: 'End permission outcome unknown. No automatic retry.' };
    let ack: Reply | undefined;
    try {
      const r = await call(this.controller, { operation: 'process-session-revoke', ...d });
      // A failure can follow retirement. The next list establishes which
      // permissions remain active, without claiming who removed them.
      if (r.error || r.error_code || r.generation !== d.generation || r.revoked_session_id !== d.id) return unknown;
      ack = r;
      return { phase: 'acknowledged', message: 'Process permission ended' };
    } catch {
      return unknown;
    } finally {
      this.sessionRevocations.delete(d.id);
      this.refreshSessions(d.generation, ack);
    }
  }
  async blockGroupOnce(raw: BlockGroupChoice): Promise<BlockGroupSubmission> {
    const d = validateBlockGroupChoice(raw);
    const c = this.view().control;
    const representative = c.events.find(e => e.id === d.id);
    const current = representative && blockGroup(c, representative);
    const ids = new Set(d.ids);
    if (this.stopped || !this.controller || !current || this.atDecisionLimit() || current.generation !== d.generation ||
        current.block_group !== d.block_group || current.ids.length !== d.ids.length ||
        current.ids.some(id => !ids.has(id))) {
      this.reconcileSoon();
      return { phase: 'rejected', message: 'Requests changed. Review the current requests before blocking.' };
    }

    // Reserve all members synchronously before any other window can decide
    // one of them. Only the exact reviewed IDs are sent, never a new arrival.
    const submitting: Attempt = { phase: 'submitting', scope: 'once', message: 'Waiting for Block once acknowledgement' };
    for (const id of d.ids) this.attempts.set(id, submitting);
    this.emit();
    const finish = (outcome: BlockGroupSubmission, reply?: Reply) => {
      if (this.state.control.generation === d.generation) {
        const blocked = outcome.result?.members.filter(m => m.status === 'blocked') ?? [];
        const accepted = new Set(blocked.map(m => m.id));
        const refresh: Attempt = {
          phase: outcome.phase === 'unknown' ? 'unknown' : 'rejected',
          scope: 'once',
          message: outcome.phase === 'acknowledged' ? 'Skipped · refreshing' : outcome.message,
        };
        this.refreshAttempts.add(refresh);
        for (const id of d.ids) {
          if (this.attempts.get(id) !== submitting) continue;
          this.attempts.set(id, accepted.has(id)
            ? { phase: 'acknowledged', scope: 'once', message: 'Blocked once' }
            : refresh);
        }
        this.reconcileAfter = this.listIssued;
        if (reply && blocked.length) {
          this.settle(d.generation, blocked.map(m => ({ id: m.id, state: 'blocked' })),
            reply.server_time, reply.snapshot_revision);
        }
        this.emit();
      }
      this.reconcileSoon();
      return outcome;
    };
    const unknown = () => finish({ phase: 'unknown', message: 'Block once outcome unknown. No automatic retry.' });
    let reply: Reply;
    try {
      reply = await call(this.controller, {
        operation: 'block-group-once', generation: d.generation, block_group: d.block_group, event_ids: d.ids,
      });
    } catch {
      return unknown();
    }
    if (reply.error) {
      if (reply.block_group_result !== undefined ||
          !['invalid_request', 'generation_conflict', 'stale_decision', 'unavailable', 'forbidden'].includes(reply.error_code ?? '') ||
          (reply.generation !== d.generation && reply.error_code !== 'generation_conflict')) return unknown();
      return finish({ phase: 'rejected', message: 'Block once refused. ' + reply.error });
    }
    const result = blockGroupResult(reply.block_group_result, d.ids);
    if (!result || reply.generation !== d.generation || reply.error_code) return unknown();
    return finish({
      phase: 'acknowledged',
      message: `Blocked ${result.blocked} once` + (result.skipped ? ` · ${result.skipped} skipped` : ''),
      result,
    }, reply);
  }
  /** Keeps a submission outcome for review (newest first, bounded). */
  noteResult(generation: string, eventId: string, outcome: Pick<PermissionResult, 'severity' | 'text' | 'detail'> & { application?: string }) {
    const e = this.reply?.events.find((x) => x.id === eventId) ?? this.reviewFailures.get(eventId)?.event;
    pushResult(this.results, {
      id: String(++this.resultSeq),
      at: this.now(),
      generation,
      eventId,
      ...eventLabel(e),
      ...outcome,
    });
    this.emit();
  }
  // Records acknowledged/settled requests and removes them from the visible
  // queue at once (only those ids; nothing is inferred).
  settle(generation: string, entries: { id: string; state: string; event?: RequestEvent }[], serverTime: string, snapshotRevision?: string) {
    if (this.reply?.generation !== generation) return;
    // Acknowledgements describe individual outcomes, not the next queue.
    // Even an already-running list can predate rule or lease re-evaluation.
    // Gate automatic presentation until readControl accepts a later read.
    this.reconcileAfter = this.listIssued;
    if (snapshotRevision !== undefined) {
      if (this.snapshotGeneration !== generation) this.snapshotRevision = 0n;
      this.snapshotGeneration = generation;
      if (BigInt(snapshotRevision) > this.snapshotRevision) this.snapshotRevision = BigInt(snapshotRevision);
    }
    const t = Date.parse(serverTime),
      until = performance.now() + 600000;
    for (const x of entries) {
      if (x.state === 'awaiting-decision') continue;
      if (this.settlements.size >= 1024) this.settlements.delete(this.settlements.keys().next().value!);
      this.settlements.set(settlementKey(generation, x.id), {
        snapshotRevision, issued: this.listIssued, serverTime: Number.isFinite(t) ? t : 0, state: x.state, event: x.event, until,
      });
    }
    this.reply.events = reconcileListed(this.reply.events, generation, -1, 0, this.settlements);
    this.updateReviewRevisions(this.reply);
  }
  // Reads an authoritative list issued after now (joins nothing stale).
  private reconcileSoon() {
    void this.pollControl().then(() => {
      if (this.reconcileAfter !== undefined) return this.pollControl();
    });
  }
  // request-for-a-while-v1: a process lease from an ended request; the request
  // itself stays ended and is never decided or delivered.
  async requestForAWhile(raw: EndedLeaseChoice): Promise<{ message: string; lease: ProcessLease }> {
    const c = validateEndedLease(raw),
      state = this.view(),
      control = state.control,
      key = settlementKey(c.generation, c.id),
      e = control.events.find((x) => x.id === c.id);
    const done = this.endedLeases.get(key);
    if (done) return done;
    if (this.endedLeaseFlight.has(key)) throw Error('Submitting · waiting for backend acknowledgement');
    if (!this.controller || !control.connected || !canDecide(control) || control.generation !== c.generation ||
        !endedLeaseAvailable(e, control.capabilities))
      throw Error('For a while is unavailable for this request');
    if (c.duration_seconds !== undefined && !forAWhileDurations(control).includes(c.duration_seconds))
      throw Error('This For a while duration is not offered by the backend');
    this.endedLeaseFlight.add(key);
    try {
      let r: Reply;
      try {
        r = await call(this.controller, { operation: 'request-for-a-while', ...c });
      } catch (error) {
        this.reconcileAfter = this.listIssued;
        this.reconcileSoon();
        throw Error('Acknowledgement lost; outcome unknown. Checking the backend list first. ' + String((error as Error)?.message ?? error));
      }
      if (r.generation !== c.generation) throw Error('Daemon generation changed');
      if (r.error) {
        this.reconcileSoon();
        throw Error((r.error_code ? r.error_code + ': ' : '') + r.error);
      }
      const lease = r.process_lease;
      if (!lease || !r.request_ended || lease.event_id !== c.id || (c.duration_seconds ?? 15) !== lease.seconds)
        throw Error('Invalid For a while acknowledgement');
      this.settle(c.generation, r.settled ?? [], r.server_time, r.snapshot_revision);
      if (this.state.control.generation === c.generation && this.state.control.processLeases)
        this.state.control.processLeases = [
          ...this.state.control.processLeases.filter(
            (l) => !(l.pid === lease.pid && l.start === lease.start && l.direction === lease.direction),
          ),
          lease,
        ];
      const out = { message: r.scope_preview || 'For a while lease created; this ended request was not delivered.', lease };
      this.endedLeases.set(key, out);
      this.emit();
      this.reconcileSoon();
      return out;
    } finally {
      this.endedLeaseFlight.delete(key);
    }
  }
}
