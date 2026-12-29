import { canDecide } from './protocol';
import type { ClientState, ViewEvent } from './protocol';
import { MIN_PROMPT_TIME_MS, requestGroups, retireEndedBursts, type RequestGroup } from './automatic-prompts';
export interface RequestRef {
  generation: string;
  id: string;
  // Request group key (automatic-prompts groupKey); the id is its representative.
  group?: string;
}
export interface Notice {
  on(event: 'click' | 'close' | 'failed', fn: (...args: unknown[]) => void): unknown;
  show(): void;
  close(): void;
}
export interface NoticeContent {
  title: string;
  body: string;
}
const key = (generation: string, group: string) => generation + '\0' + group;
const NOTICE_INTERVAL_MS = 3000;
const RETRY_COOLDOWN_MS = 30000;
// The daemon's presentation group can span different destinations. Coalesce
// a later burst only at the same endpoint, ignoring outbound ephemeral ports.
function retryKey(generation: string, e: ViewEvent) {
  const f = e.flow;
  if (!e.request_group || !f.remote) return;
  return JSON.stringify([generation, e.request_group, f.direction, f.protocol, f.netns,
    f.remote, f.direction === 'incoming' ? f.local : undefined, f.network_scope?.revision,
    f.network_scope?.zone, e.ask_rule?.id, e.ask_rule?.version]);
}
// Desktop notification daemons may interpret body markup: remove markup delimiters
// and control characters rather than passing backend text as formatting.
export const plain = (s: string, max = 110) =>
  s
    .replace(/[<>\x00-\x1f\x7f]/g, ' ')
    .replace(/\s+/g, ' ')
    .slice(0, max);
export function pending(state: ClientState) {
  return state.control.connected
    ? state.control.events.filter((e) => e.state === 'awaiting-decision' && e.remainingMs > 0)
    : [];
}
export class RequestNotifications {
  private seen = new Map<string, true>();
  private queued = new Set<string>();
  private recent = new Map<string, number>();
  private live = new Map<Notice, RequestRef | undefined>();
  private next = 0;
  private deliveryStatus = 'Notifications follow desktop delivery and Do Not Disturb settings.';
  constructor(
    private supported: () => boolean,
    private create: (content: NoticeContent) => Notice,
    private review: (ref?: RequestRef) => void,
    private now = () => performance.now(),
    private enabled: () => boolean | undefined = () => true,
  ) {}
  status(trayAvailable: boolean) {
    const enabled = this.enabled();
    if (enabled === undefined) return 'Checking how this desktop presents permission requests.';
    if (!enabled)
      return `System notifications off; permission requests use the popup${trayAvailable ? ' and tray' : ''}.`;
    if (!this.supported())
      return trayAvailable
        ? 'Desktop notifications unavailable. Use the tray pending list.'
        : 'Desktop notifications unavailable. Open Pending requests in FlowGate.';
    return this.deliveryStatus;
  }
  private due(e: ViewEvent, generation: string, now: number) {
    if (e.attempt) return false;
    // Keep a useful review interval before expiry, even for a short request
    // arriving just after the previous desktop notification.
    if (now < this.next) return e.remainingMs <= this.next - now + MIN_PROMPT_TIME_MS;
    const target = retryKey(generation, e);
    return !target || !this.recent.has(target) || e.remainingMs <= NOTICE_INTERVAL_MS + MIN_PROMPT_TIME_MS;
  }
  // One notice per live presentation group. Every attempt remains a separate decision.
  update(state: ClientState, active: boolean) {
    if (!this.enabled()) {
      this.close();
      return;
    }
    retireEndedBursts(state, this.seen);
    const generation = state.control.generation,
      groups = !canDecide(state.control)
        ? []
        : requestGroups(pending(state)).filter((g) => !g.representative.attempt),
      current = new Map(groups.map((g) => [key(generation, g.key), g]));
    for (const [n, ref] of this.live)
      if (
        !state.control.connected ||
        active ||
        !groups.length ||
        (ref && !current.has(key(ref.generation, ref.group!)))
      ) {
        this.live.delete(n);
        n.close();
      }
    for (const k of this.queued) {
      if (!current.has(k)) this.seen.delete(k); // Never delivered. Recheck on reconnect.
      if (!current.has(k) || active) this.queued.delete(k);
    }
    for (const g of groups) {
      const k = key(generation, g.key),
        fresh = !this.seen.has(k);
      this.seen.delete(k);
      this.seen.set(k, true);
      if (fresh && !active) this.queued.add(k);
    }
    while (this.seen.size > 512) this.seen.delete(this.seen.keys().next().value!);
    while (this.queued.size > 256) this.queued.delete(this.queued.keys().next().value!);
    if (!this.supported()) {
      this.queued.clear();
      return;
    }
    const now = this.now();
    for (const [k, until] of this.recent) if (now >= until) this.recent.delete(k);
    if (active || !this.queued.size) return;
    // Keep retries in the existing publication-driven queue. Recheck live
    // membership and deadlines on each update without scheduling a stale alert.
    const ready: RequestGroup[] = [];
    for (const k of this.queued) {
      const group = current.get(k)!,
        representative = group.events.find(e => this.due(e, generation, now));
      if (!representative) continue;
      this.queued.delete(k);
      ready.push({ ...group, representative });
    }
    if (!ready.length) return;
    if (now >= this.next) this.next = now + NOTICE_INTERVAL_MS;
    const queued = ready.length === 1 ? ready[0] : undefined,
      ref = queued && { generation, id: queued.representative.id, group: queued.key },
      attempts = groups.reduce((n, g) => n + g.count, 0);
    const content = queued
      ? this.content(queued)
      : {
          title: `FlowGate · ${groups.length} pending requests`,
          body: `${attempts} connection attempts need review. Open the current pending list. No decision has been sent.`,
        };
    try {
      while (this.live.size >= 3) {
        const old = this.live.keys().next().value!;
        this.live.delete(old);
        old.close();
      }
      const n = this.create(content);
      this.live.set(n, ref);
      n.on('click', () => {
        if (this.live.delete(n)) this.review(ref);
      });
      n.on('close', () => this.live.delete(n));
      const targets = new Set<string>(), until = now + RETRY_COOLDOWN_MS;
      const failed = () => {
        this.live.delete(n);
        for (const target of targets) if (this.recent.get(target) === until) this.recent.delete(target);
        this.deliveryStatus = 'Desktop notification delivery failed. Requests remain in the pending list.';
      };
      n.on('failed', failed);
      for (const group of ready) for (const e of group.events) {
        const target = !e.attempt && retryKey(generation, e);
        if (target) {
          targets.add(target);
          this.recent.delete(target);
          this.recent.set(target, until);
        }
      }
      while (this.recent.size > 512) this.recent.delete(this.recent.keys().next().value!);
      this.deliveryStatus =
        'Notifications requested when inactive; desktop settings control delivery. Pending list remains authoritative.';
      try { n.show(); } catch { failed(); }
    } catch {
      this.deliveryStatus = 'Desktop notification delivery failed. Requests remain in the pending list.';
    }
  }
  private content(g: RequestGroup): NoticeContent {
    const e: ViewEvent = g.representative;
    return {
      title:
        'FlowGate · ' +
        plain(
          e.attribution.application?.name ||
            e.attribution.application?.executable ||
            'Unidentified application',
          70,
        ),
      body: `${plain(e.flow.direction, 16)} ${plain(e.flow.protocol, 8).toUpperCase()} · ${plain(e.flow.remote, 100)}${g.count > 1 ? ` · ${g.count} similar requests` : ''}\nReview this request in FlowGate.`,
    };
  }
  close() {
    for (const n of this.live.keys()) n.close();
    this.live.clear();
    this.queued.clear();
    this.seen.clear();
    this.recent.clear();
    this.next = 0;
  }
  // Bounded diagnostics for unit tests; not exposed to the renderer.
  counts() {
    return { seen: this.seen.size, queued: this.queued.size, live: this.live.size, recent: this.recent.size };
  }
}
