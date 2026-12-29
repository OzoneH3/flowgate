import { setLiveText } from './live-text';
import type { UDPFrame, UDPIntent, UDPResult } from './udp-desk';
import { permissionIndicator, updateUDPIndicators } from './udp-indicators';
import type { Consent, Outcome, Preview, Review, Scope, State } from './temporary-udp';

type Page = 'home' | 'review' | 'watch' | 'auto' | 'advance' | 'active' | 'history';
type Draft = {
  link: string;
  zone: Scope['zone'];
  policy: Scope['policy'];
  target: Scope['target'];
  mode: Review['mode'];
  duration: string;
  peer: string;
  port: string;
};
type Intent<T = UDPIntent> = T extends UDPIntent ? Omit<T, 'version'> : never;
type Reviewed = { preview: Preview; handle: number; checks: Consent };
const checks: Record<keyof Consent, string> = {
  machine_acknowledged: 'Apply to all accounts on this computer.',
  hidden_risk_acknowledged: 'I accept the risk of a hidden Block or Ask.',
  changing_acknowledged: 'Allow any address in this zone on this port.',
  future_acknowledged: 'I understand the app may need to retry.',
  duration_chosen: 'Use the selected duration.',
};
// These v1 warnings are presented in the scope, packet effects and full
// disclosure. Keep additional warnings visible if the daemon adds any.
const presentedWarnings = new Set([
  'machine_wide',
  'current_attachment_only',
  'same_socket_after_send',
  'no_resend',
  'delivery_unconfirmed',
  'hidden_restriction_possible',
  'positive_clearance_required',
  'changing_addresses',
  'original_not_assured',
]);
export function additionalWarnings(warnings: string[]) {
  return warnings.filter((w) => !presentedWarnings.has(w)).map(udpLabel);
}
const reasons: Record<string, string> = {
  disconnected: 'Connect to the control daemon to manage temporary UDP.',
  unsupported: 'This daemon does not support temporary UDP.',
  forbidden: 'Use a writable machine administrator connection with protection controls.',
  protection_inactive: 'Temporary UDP requires active protection in both directions.',
  disabled: 'Temporary UDP is disabled on this daemon.',
  network_unavailable: 'The current network configuration cannot provide temporary UDP.',
  attachment_unavailable: 'No usable enrolled network attachment. Check the selected interface.',
  attachment_changed: 'The network attachment changed. Choose a current interface.',
  inspection_failed: 'Network checks failed. Temporary access is unavailable.',
  heartbeat_expired: 'The network checks are out of date. Wait for a current status.',
  snapshot_expired: 'Status expired. Refresh and review the current scope.',
  overlap: 'This overlaps an active permission. Check Active before choosing the scope.',
  capacity: 'The temporary permission limit has been reached. Check Active.',
  zone_mismatch: 'The address is outside the selected network zone.',
  stale_permission: 'The permission ended or changed. Check Active.',
  stale_review: 'This review is no longer current.',
  end_unconfirmed: 'End is unconfirmed. Check the current inventory.',
  unsupported_topology: 'This network configuration cannot provide same-socket replies.',
  unsupported_network: 'This network is unsupported. Choose an enrolled attachment.',
  unavailable: 'This action is unavailable on the current network.',
  review_changed: 'Review or network changed. Check the current details before continuing.',
  stale_state: 'The network or review changed. Request a fresh preview.',
  stale_generation: 'Daemon reconnected. Review the current request again.',
  invalid_selection: 'Check the interface, network zone and policy selection.',
  invalid_peer: 'Choose one numeric IPv4 address in this zone.',
  invalid_port: 'Enter a service port from 1 to 65535.',
  invalid_duration: 'Choose a duration inside the displayed range.',
  acknowledgement_required: 'Check every required acknowledgement.',
  preview_expired: 'Preview expired. Refresh and confirm separately.',
  preview_unavailable: 'Preview no longer available. Review again.',
  unknown_receipt: 'Outcome unknown. Check Active and History. No approval was retried.',
  permission_activated: 'Permission approved. Check Active for remaining time.',
  permission_refused: 'Permission refused',
  permission_changed: 'This permission has ended or changed. Check Active.',
  status_unavailable: 'No current status. Changes are paused until the daemon responds.',
  multiple_candidates: 'Several possible socket owners',
  positive_clearance_required: 'Access requires positive clearance of possible restrictions.',
  machine_wide: 'All accounts',
  current_attachment_only: 'Current network attachment only',
  same_socket_after_send: 'Replies only on the same socket after a permitted send',
  original_not_assured: 'Original packets may be lost',
  hidden_restriction_possible: 'A hidden Block or Ask may apply',
  changing_addresses: 'Changing addresses',
  delivery_unconfirmed: 'Delivery unconfirmed',
  no_resend: 'No automatic resend',
};
export function udpLabel(code: string) {
  return Object.hasOwn(reasons, code)
    ? reasons[code]
    : code.replaceAll('_', ' ').replaceAll('-', ' ');
}
export function timeLabel(ms: number) {
  const t = Math.max(0, Math.ceil(ms / 1000));
  return t >= 60 ? `${Math.floor(t / 60)}m ${t % 60}s` : `${t}s`;
}
export function packetEffect(original: string, first: number, retry: boolean) {
  switch (original) {
    case 'no-live-question':
      return 'Advance permission covers future sends only. There is no held packet.';
    case 'peer-window-unknown':
      return 'The original packet window is unknown for this peer. The app may need to retry.';
    case 'first-window-open':
      return first > 0
        ? 'The first held packet may proceed. Other packets have separate deadlines.'
        : 'The first window has closed. Refresh before approving future sends.';
    case 'retry-required':
      return 'Original packets discarded. Only future sends can be approved. The app must retry.';
    case 'no-held-original':
    case 'original-window-ended':
    case 'no-longer-held':
      return 'The first packet is no longer available. The app must retry. Other packets have separate deadlines.';
    default:
      return udpLabel(original) + (retry ? ' · The app must retry.' : '');
  }
}
function node<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', cls = '') {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = text;
  return el;
}
function button(label: string, fn: () => void, cls = '', id = '') {
  const el = node('button', label, cls);
  el.type = 'button';
  if (id) el.id = id;
  el.onclick = fn;
  return el;
}
function section(title: string) {
  return node('h3', title, 'udp-section');
}
function hint(text: string) {
  return node('p', text, 'udp-hint');
}
function rows(pairs: [string, string][]) {
  const dl = node('dl', '', 'udp-facts');
  for (const [name, value] of pairs) dl.append(node('dt', name), node('dd', value));
  return dl;
}
function policy(p: Scope['policy']) {
  return p === 'informed' ? 'Accept hidden risk' : 'Positive clearance';
}
function network(s: Pick<Scope, 'interface' | 'network' | 'zone'>) {
  return [s.network === s.interface ? '' : s.network, s.interface, s.zone]
    .filter(Boolean)
    .join(' · ');
}
function scopeView(v: Scope) {
  return rows([
    ['Destination', v.target === 'one-port' ? 'Any address in this zone' : v.peer!],
    ['Service port', `UDP ${v.port}`],
    ['This network only', network(v)],
    ['Accounts', 'All on this computer'],
    [
      'Restriction check',
      v.policy === 'informed' ? 'Incomplete identity accepted' : 'Rule out restrictions first',
    ],
    [
      'Permission duration',
      v.duration_ms % 1000 ? v.duration_ms / 1000 + 's' : timeLabel(v.duration_ms),
    ],
    ['Replies', `Sending socket only · ${timeLabel(v.reply_idle_ms)} idle`],
  ]);
}
function field(name: string, control: HTMLElement) {
  const label = node('label', '', 'udp-field');
  label.append(node('span', name), control);
  return label;
}
function choose<T extends string>(
  id: string,
  options: readonly T[],
  value: T,
  fmt: (v: T) => string,
  set: (next: T) => void,
) {
  const el = node('select');
  el.id = 'udp-' + id;
  options.forEach((x) => el.add(new Option(fmt(x), x)));
  el.value = value;
  el.onchange = () => set(el.value as T);
  return el;
}
function input(id: string, placeholder: string, value: string, set: (next: string) => void) {
  const el = node('input');
  el.id = 'udp-' + id;
  el.inputMode = id === 'peer' ? 'decimal' : 'numeric';
  el.autocomplete = 'off';
  el.placeholder = placeholder;
  el.value = value;
  el.maxLength = id === 'peer' ? 15 : 5;
  el.oninput = () => set(el.value.trim());
  return el;
}
function newDraft(s?: State, r?: Review): Draft {
  return {
    link: r?.attachment ?? s?.attachments?.[0]?.attachment ?? '',
    zone: r?.zone ?? 'internet',
    policy: r?.policy ?? 'positive-clearance',
    mode: r?.mode ?? 'retained',
    port: r?.port ? String(r.port) : '',
    target: 'exact',
    peer: r?.peers[0] ?? '',
    duration: s?.features ? String(s.features.default_duration_ms / 1000) : '',
  };
}
// Preserve only deliberately entered choices when nothing material changed.
export function samePreview(a: Preview, b: Preview) {
  return JSON.stringify({ ...a, expires_ns: '' }) === JSON.stringify({ ...b, expires_ns: '' });
}

export function setupUDP(chooseTab: (tab: string) => void, ordinaryCount: () => number) {
  const sidebar = document.querySelector<HTMLElement>('#requestsView .request-sidebar')!;
  const inspector = node('section', '', 'udp-inspector');
  inspector.id = 'udpInspector';
  inspector.hidden = true;
  const heading = node('h2', 'Temporary UDP');
  heading.append(button('App requests', ordinary, '', 'udpClose'));
  const nav = node('nav', '', 'udp-nav');
  const body = node('div', '', 'udp-body'),
    dock = node('div', '', 'udp-dock'),
    notice = node('p', '', 'udp-message');
  notice.setAttribute('role', 'status');
  inspector.append(heading, nav, body, notice, dock);
  sidebar.append(inspector);
  const entry = button('Temporary UDP', () => open(), 'udp-entry', 'udpEntry');
  entry.title = 'Manage temporary outgoing permissions for unidentified traffic';
  document.getElementById('search')!.before(entry);
  const strip = node('div', '', 'udp-strip');
  strip.id = 'udpStrip';
  const reviewBtn = button('Unidentified UDP', () => open('review'), '', 'udpQuestion');
  const manageBtn = button('Manage', () => open('home'), '', 'udpManage');
  const activeBtn = button('Active', () => open('active'), '', 'udpActive');
  const historyBtn = button('History', () => open('history'), '', 'udpHistory');
  strip.append(node('strong', 'Temporary UDP · Unidentified traffic'), reviewBtn, manageBtn, activeBtn, historyBtn);
  document.getElementById('pendingRequestActions')!.before(strip);
  // Keep the live question in the Pending table without ever passing it
  // through request grouping, rule editing or the application decision API.
  const queue = node('tbody');
  queue.id = 'udpQueue';
  document.getElementById('requestRows')!.before(queue);
  const row = node('tr');
  row.tabIndex = 0;
  row.onclick = () => open('review');
  row.onkeydown = (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      open('review');
    }
  };
  const endpoint = node('td'),
    deadline = node('td');
  row.append(
    node('td', 'Unidentified'),
    node('td', 'outgoing'),
    node('td', 'UDP'),
    endpoint,
    node('td', '1'),
    deadline,
  );
  queue.append(row);
  const context = node('section', '', 'udp-context');
  const table = document.getElementById('requests')!;
  table.after(context);
  context.hidden = queue.hidden = true;

  let frame: UDPFrame = { version: 0, sent: 0, auto: false, previewMs: 0 };
  let page: Page = 'home',
    draft = newDraft(),
    reviewed: Reviewed | undefined,
    busy = false;
  let events: Outcome[] = [],
    more = false,
    gap = false,
    received = performance.now(),
    revision = 0;
  let promptCount = 0;
  function ordinary() {
    inspector.hidden = true;
    context.hidden = true;
    if (table.nextElementSibling !== context) table.after(context);
    row.setAttribute('aria-selected', 'false');
    sidebar.classList.remove('udp-show');
    reviewed = undefined;
    revision++;
  }
  function count() {
    setLiveText(document.getElementById('pendingCount')!, String(ordinaryCount() + promptCount));
  }
  function open(next?: Page) {
    chooseTab('requests');
    const destination =
      next ??
      (frame.state?.review ? 'review' : frame.state?.permissions.length ? 'active' : 'home');
    if (
      !inspector.hidden &&
      (destination === page ||
        (!next && !promptCount && (page === 'watch' || page === 'advance' || page === 'auto')))
    )
      return;
    sidebar.classList.add('udp-show');
    inspector.hidden = false;
    go(destination);
  }
  function go(next: Page) {
    if (busy) return;
    page = next;
    revision++;
    reviewed = undefined;
    draft = newDraft(frame.state, next === 'review' ? frame.state?.review : undefined);
    notice.textContent = '';
    draw();
    if (next === 'active' && frame.state?.actions.includes('permissions'))
      void send({ op: 'permissions' });
    if (next === 'history' && frame.state?.actions.includes('outcomes'))
      void send({ op: 'outcomes' });
  }
  function timer(ms = 0) {
    const age = Math.max(0, Date.now() - frame.sent, performance.now() - received);
    return age >= 3000 ? 0 : Math.max(0, ms - age);
  }
  function tick() {
    const s = frame.state,
      r = s?.review,
      c = frame.clocks;
    const watch = c && !c.refresh ? timer(c.watchMs) : 0;
    const live = watch > 0 && !frame.problem;
    promptCount = live && r?.state === 'pending' ? 1 : 0;
    const n = s?.permissions.length ?? 0;
    const fresh = timer(3000) > 0 && !frame.problem;
    const active =
      c && !c.refresh ? c.permissions.filter((p) => timer(p.remainingMs) > 0).length : 0;
    updateUDPIndicators({
      permissions: permissionIndicator(s, {
        problem: frame.problem ? udpLabel(frame.problem) : undefined,
        unavailable: s?.reason && udpLabel(s.reason),
        auto: frame.auto,
        fresh,
        pending: !!promptCount,
        waiting: live && r?.state === 'waiting',
        active,
      }),
    });
    entry.classList.toggle('udp-attention', !!promptCount);
    entry.classList.toggle('udp-live', active > 0 && !promptCount && fresh);
    reviewBtn.hidden = !r;
    setLiveText(reviewBtn, r
      ? `${r.state === 'waiting' ? 'Watching' : 'Unidentified'} · ${live ? timeLabel(watch) : 'Refreshing'}`
      : '');
    reviewBtn.classList.toggle('udp-attention', !!promptCount);
    queue.hidden = !promptCount;
    row.setAttribute('aria-selected', String(page === 'review' && !inspector.hidden));
    if (promptCount && r) {
      setLiveText(endpoint,
        r.peers.length > 1
          ? r.peers.length + ' addresses · ' + r.port
          : (r.flows[0]?.remote ?? 'Port ' + r.port));
      setLiveText(deadline, timeLabel(watch) + ' left');
    }
    setLiveText(activeBtn, `Active (${n})`);
    activeBtn.disabled = !s?.actions.includes('permissions');
    historyBtn.disabled = !s?.actions.includes('outcomes');
    count();
    if (inspector.hidden) return;
    const preview = timer(frame.previewMs);
    const first = timer(
      draft.target === 'one-port' ? frame.firstAllMs : c && !c.refresh ? c.firstMs : 0,
    );
    const waiting = (reviewed ? context : body).querySelector<HTMLElement>('[data-first-effect]');
    if (waiting && !first) waiting.textContent = packetEffect('first-window-open', 0, true);
    for (const el of document.querySelectorAll<HTMLElement>(
      '.udp-inspector [data-clock],.udp-context [data-clock]',
    )) {
      const field = el.dataset.clock;
      if (field === 'watch') el.textContent = live ? timeLabel(watch) : 'Refreshing';
      if (field === 'first') el.textContent = first ? timeLabel(first) : 'Window closed';
      if (field === 'preview') el.textContent = preview ? timeLabel(preview) : 'Expired';
      if (field === 'remaining') {
        const left =
          c &&
          !c.refresh &&
          c.permissions.find(
            (p) => p.permission_id === el.dataset.id && p.epoch === el.dataset.epoch,
          );
        const t = left ? timer(left.remainingMs) : 0;
        el.textContent = t ? timeLabel(t) + ' left' : 'Checking inventory';
      }
    }
    const confirm = dock.querySelector<HTMLButtonElement>('#udpConfirm');
    if (confirm && reviewed) {
      confirm.textContent = preview ? 'Confirm temporary Allow' : 'Refresh preview';
      confirm.disabled =
        busy ||
        Boolean(frame.problem) ||
        (preview > 0 && !reviewed.preview.requires.every((k) => reviewed?.checks[k] === true));
    }
  }
  function receive(next: UDPFrame) {
    if (next.version < frame.version || (next.version === frame.version && next.sent < frame.sent))
      return;
    const old = frame.state,
      newState = next.state,
      oldReview = old?.review,
      r = newState?.review;
    const change = frame.version !== next.version || frame.problem !== next.problem;
    received = performance.now();
    frame = next;
    if (change) {
      reviewed = undefined;
      const different = old?.session !== newState?.session || !newState || !old;
      if (different) {
        events = [];
        more = gap = false;
        page = 'home';
        notice.textContent = '';
        draft = newDraft(newState);
      } else if (
        page === 'active' &&
        JSON.stringify(old.permissions) !== JSON.stringify(newState.permissions)
      ) {
        notice.textContent = 'Active permissions updated.';
      } else if (
        page === 'review' &&
        (!r || r.review_id !== oldReview?.review_id || r.state !== oldReview?.state)
      ) {
        page = r ? 'review' : 'home';
        draft = newDraft(newState, r);
        notice.textContent = r
          ? 'A new question starts at Block.'
          : 'Review closed. Check Active or History.';
      } else if (page === 'review' && r) {
        if (
          r.attachment !== draft.link ||
          r.policy !== draft.policy ||
          r.zone !== draft.zone ||
          String(r.port) !== draft.port
        )
          draft = newDraft(newState, r);
        if (!r.peers.includes(draft.peer)) draft.peer = '';
      } else if (
        ['advance', 'watch', 'auto'].includes(page) &&
        (r || !newState.attachments?.some((x) => x.attachment === draft.link))
      ) {
        page = 'home';
        draft = newDraft(newState);
        notice.textContent = 'Review or attachment changed. Choose again.';
      }
      if (!inspector.hidden) draw();
    }
    tick();
  }
  async function send(intent: Intent) {
    if (busy) return;
    const started = revision,
      old = reviewed;
    busy = true;
    notice.textContent = '';
    inspector.setAttribute('aria-busy', 'true');
    body.inert = dock.inert = true;
    let result: UDPResult;
    try {
      result = await window.flowgate.temporaryUDP({ ...intent, version: frame.version });
    } catch {
      notice.textContent = udpLabel(
        intent.op === 'confirm' ? 'unknown_receipt' : 'status_unavailable',
      );
      reviewed = undefined;
      draw();
      return;
    } finally {
      busy = false;
      inspector.removeAttribute('aria-busy');
      body.inert = dock.inert = false;
    }
    receive(result.frame);
    if (started !== revision || result.frame.version !== frame.version || inspector.hidden) return;
    if (result.problem) {
      notice.textContent = udpLabel(result.problem);
      if (intent.op === 'confirm' && reviewed) {
        frame.previewMs = 0;
        tick();
      }
      return;
    }
    switch (intent.op) {
      case 'preview': {
        if (!result.preview || !result.handle) return;
        const same = old && samePreview(old.preview, result.preview);
        reviewed = {
          preview: result.preview,
          handle: result.handle,
          checks: same ? old.checks : {},
        };
        if (old)
          notice.textContent = same
            ? 'Preview refreshed. Confirm separately.'
            : 'Effects changed. Review the new scope and warnings.';
        draw(Boolean(same));
        return;
      }
      case 'watch':
        page = 'review';
        draft = newDraft(frame.state, frame.state?.review);
        break;
      case 'auto-review':
      case 'stop-auto-review':
        page = 'home';
        notice.textContent = 'Review preference updated. No access granted.';
        break;
      case 'confirm':
        reviewed = undefined;
        if (result.receipt) {
          page =
            result.receipt.code === 'permission_activated'
              ? 'active'
              : frame.state?.review
                ? 'review'
                : 'home';
          notice.textContent = [result.receipt.code, result.receipt.reason]
            .filter(Boolean)
            .map((k) => udpLabel(k!))
            .join(' · ');
        }
        break;
      case 'decline':
        page = 'home';
        notice.textContent = 'Review closed. No access granted.';
        break;
      case 'end':
        notice.textContent = 'Permission ended. Already released packets may still arrive.';
        break;
      case 'outcomes':
      case 'more':
        events = [...(intent.op === 'more' ? events : []), ...(result.events ?? [])].slice(-256);
        more = !!result.more;
        gap = !!result.gap || (intent.op === 'more' && gap);
        break;
    }
    draw();
  }

  function clock(label: string, id: string) {
    const line = node('div', '', 'udp-clock');
    const t = node('strong');
    t.dataset.clock = id;
    line.append(node('span', label), t);
    return line;
  }
  function home(s: State) {
    body.append(
      section('Unidentified outgoing UDP'),
      hint(
        'Temporary permissions cover all accounts on this computer. They do not create an application rule.',
      ),
    );
    if (s.review)
      body.append(
        button(
          s.review.state === 'pending' ? 'Review unidentified traffic' : 'Inspect watch',
          () => go('review'),
          'udp-tile udp-attention',
        ),
      );
    const card = (topic: Page, title: string, detail: string) => {
      const b = button('', () => go(topic), 'udp-tile', 'udpGo-' + topic);
      b.append(node('strong', title), node('span', detail));
      body.append(b);
    };
    if (s.available && s.features && s.attachments?.length && !s.review) {
      if (s.actions.includes('watch'))
        card(
          'watch',
          'Watch for traffic',
          'Ask about the first eligible service. No access granted.',
        );
      if (s.actions.includes('preview'))
        card(
          'advance',
          'Authorize in advance',
          'Set a destination, port and duration for future sends.',
        );
      if (frame.auto && s.actions.includes('auto-review'))
        card(
          'auto',
          'Automatic reviews',
          'Ask about eligible services on one network until stopped. Every review starts at Block.',
        );
    }
    const a = s.auto_review;
    if (a) {
      body.append(
        section('Automatic reviews on'),
        rows([
          ['Network', network(a)],
          ['Policy', policy(a.policy)],
          ['First packets', a.mode],
        ]),
      );
      if (frame.auto && s.actions.includes('stop-auto-review'))
        body.append(
          button(
            'Stop automatic reviews',
            () => send({ op: 'stop-auto-review', id: a.auto_id }),
            'udp-stop',
            'udpStopAuto',
          ),
        );
    }
    if (s.actions.includes('permissions'))
      card(
        'active',
        `Active permissions (${s.permissions.length})`,
        'Inspect remaining time or end access immediately.',
      );
    if (s.actions.includes('outcomes'))
      card('history', 'Outcome history', 'See decisions, refusals and packet outcomes.');
  }
  function active(s: State) {
    body.append(
      section('Machine-wide permissions'),
      hint('End stops further use of this permission. Packets already released may still arrive.'),
    );
    if (!s.permissions.length)
      body.append(node('p', 'No active temporary permissions.', 'udp-empty'));
    for (const p of s.permissions) {
      const box = node('article', '', 'udp-card');
      const header = node('div', '', 'udp-split'),
        t = node('strong', '', 'udp-live');
      t.dataset.clock = 'remaining';
      t.dataset.id = p.permission_id;
      t.dataset.epoch = p.epoch;
      header.append(node('strong', 'Outgoing UDP'), t);
      box.append(header, scopeView(p));
      if (s.actions.includes('end'))
        box.append(
          button(
            'End now',
            () => send({ op: 'end', id: p.permission_id, epoch: p.epoch }),
            'udp-stop udp-end',
          ),
        );
      body.append(box);
    }
    dock.append(button('Manage temporary UDP', () => go('home')));
  }
  function history() {
    body.append(
      section('Outcome history'),
      hint('Newest first on this page. Approval or packet release does not confirm delivery.'),
    );
    if (gap) body.append(node('p', 'Some earlier outcomes are unavailable.', 'udp-attention'));
    if (!events.length) body.append(node('p', 'No outcomes available.', 'udp-empty'));
    const list = node('ol', '', 'udp-events');
    for (const e of [...events].reverse()) {
      const li = node('li'),
        heading = node('div', '', 'udp-split');
      heading.append(
        node('strong', udpLabel(e.code)),
        node('span', [e.direction, '#' + e.sequence].filter(Boolean).join(' · ')),
      );
      li.append(heading);
      if (e.reason) li.append(hint(udpLabel(e.reason)));
      if (e.review_id || e.permission_id)
        li.title = [
          e.review_id ? 'Review ' + e.review_id : '',
          e.permission_id ? 'Permission ' + e.permission_id : '',
        ]
          .filter(Boolean)
          .join(' · ');
      list.append(li);
    }
    body.append(list);
    if (more) dock.append(button('Read next page', () => send({ op: 'more' }), '', 'udpMore'));
    dock.append(button('Refresh history', () => send({ op: 'outcomes' })));
  }
  function block(r: Review) {
    if (r.actions.includes('decline'))
      dock.append(
        button(
          r.state === 'waiting' ? 'Stop watch' : 'Block',
          () => send({ op: 'decline', id: r.review_id }),
          'udp-stop',
          'udpBlock',
        ),
      );
  }
  function effect(r: Review | Preview) {
    const many = frame.state?.review?.peers.length ?? 0;
    const original =
      draft.target === 'exact' && many > 1 && frame.state?.review?.mode === 'retained'
        ? 'peer-window-unknown'
        : r.original;
    const first = original === 'first-window-open' && r.retained > 0;
    const el = node('div', '', 'udp-effect');
    if (!reviewed) el.append(node('strong', 'Original packets'));
    if (first) el.append(clock('First packet window', 'first'));
    const c = frame.clocks;
    const disposition = node(
      'p',
      packetEffect(
        original,
        timer(draft.target === 'one-port' ? frame.firstAllMs : c && !c.refresh ? c.firstMs : 0),
        r.retry_required,
      ),
    );
    if (first) disposition.dataset.firstEffect = 'true';
    el.append(disposition);
    if (r.retained) el.append(hint(`${r.retained} held across this review.`));
    return el;
  }
  function preview() {
    const d = draft;
    const n = Number(d.duration);
    const r = page === 'review' ? frame.state?.review : undefined;
    if (!/^[0-9]+$/.test(d.port)) {
      notice.textContent = udpLabel('invalid_port');
      return;
    }
    if (!/^[0-9]+$/.test(d.duration) || !Number.isSafeInteger(n)) {
      notice.textContent = udpLabel('invalid_duration');
      return;
    }
    void send({
      op: 'preview',
      link: d.link,
      zone: d.zone,
      policy: d.policy,
      port: Number(d.port),
      target: d.target,
      ...(d.target === 'exact' ? { peer: d.peer } : {}),
      duration: n * 1000,
      ...(r ? { review: r.review_id } : {}),
    });
  }
  function approval(q: Reviewed) {
    const v = q.preview;
    const note = node('div', '', 'udp-disclosure');
    note.append(node('p', v.notice));
    for (const warning of additionalWarnings(v.warnings))
      note.append(node('p', warning, 'udp-attention'));
    body.append(
      clock('Preview valid for', 'preview'),
      section('Important restrictions'),
      note,
      section('Required acknowledgements'),
    );
    for (const k of v.requires) {
      const label = node('label', '', 'udp-check');
      const checkbox = node('input');
      checkbox.type = 'checkbox';
      checkbox.id = 'udp-' + k;
      checkbox.checked = !!q.checks[k];
      checkbox.onchange = () => {
        if (checkbox.checked) q.checks[k] = true;
        else delete q.checks[k];
        tick();
      };
      label.append(checkbox, node('span', checks[k]));
      body.append(label);
    }
    dock.append(
      button(
        'Edit scope',
        () => {
          reviewed = undefined;
          notice.textContent = '';
          draw();
        },
        '',
        'udpEdit',
      ),
    );
    const confirm = button(
      'Confirm temporary Allow',
      () => {
        if (reviewed !== q) return;
        if (!timer(frame.previewMs)) {
          preview();
          return;
        }
        if (!v.requires.every((k) => q.checks[k] === true)) return;
        void send({ op: 'confirm', checks: q.checks, handle: q.handle });
      },
      'udp-allow',
      'udpConfirm',
    );
    // Do not turn a held Enter key into approval after refreshing a token.
    confirm.onkeydown = (e) => {
      if (e.repeat) e.preventDefault();
    };
    dock.append(confirm);
  }
  function setup(s: State) {
    const r = page === 'review' ? s.review : undefined,
      f = s.features,
      d = draft;
    if (!f || !s.available) return;
    if (r) {
      const title = node('div', '', 'udp-split');
      title.append(node('strong', 'Unidentified'), node('span', 'Block by default', 'udp-stop'));
      body.append(
        title,
        clock(r.state === 'waiting' ? 'Watch remaining' : 'Decision deadline', 'watch'),
      );
      block(r);
      if (r.automatic) body.append(hint('Automatic review · no permission granted.'));
    } else dock.append(button('Cancel', () => go('home'), '', 'udpCancel'));
    if (reviewed) {
      approval(reviewed);
      return;
    }
    if (r) {
      body.append(
        rows([
          ['Direction', 'Outgoing UDP'],
          ['Network', network(r)],
          ['Service port', r.port ? String(r.port) : 'First observed'],
          ['Restriction check', policy(r.policy)],
          ['Watch mode', r.mode],
        ]),
      );
      if (r.state === 'waiting') {
        body.append(
          node(
            'p',
            'Waiting for eligible outgoing traffic. Watching grants no access.',
            'udp-empty',
          ),
        );
        return;
      }
      if (r.flows.length) {
        const [flow, ...others] = r.flows;
        body.append(
          rows([
            ['Local', flow.local],
            ['Remote', flow.remote],
            ['Owner', udpLabel(flow.reason)],
          ]),
        );
        if (others.length) {
          const details = node('details');
          details.append(node('summary', `${others.length} additional flows`));
          for (const other of others)
            details.append(
              node('p', `${other.local} → ${other.remote} · ${udpLabel(other.reason)}`),
            );
          body.append(details);
        }
      }
      body.append(effect(r));
      if (!r.actions.includes('preview')) return;
    } else {
      body.append(
        section(
          page === 'watch'
            ? 'Watch for traffic'
            : page === 'auto'
              ? 'Automatic reviews'
              : 'Authorize in advance',
        ),
      );
      const links = s.attachments ?? [];
      body.append(
        field(
          'Interface',
          choose(
            'link',
            links.map((a) => a.attachment),
            d.link,
            (id) => {
              const link = links.find((a) => a.attachment === id)!;
              return [...new Set([link.network, link.interface])].join(' · ');
            },
            (v) => (d.link = v),
          ),
        ),
      );
      body.append(
        field(
          'Network zone',
          choose(
            'zone',
            f.zones,
            d.zone,
            (x) => (x === 'local' ? 'Local' : 'Internet'),
            (v) => (d.zone = v),
          ),
        ),
      );
      body.append(
        field(
          'Restriction check',
          choose('policy', f.policies, d.policy, policy, (v) => {
            d.policy = v;
            draw(true);
          }),
        ),
      );
      body.append(
        hint(
          d.policy === 'informed'
            ? 'An unidentified app may have a hidden Block or Ask. Confirmed restrictions still apply.'
            : 'Refuse access if an application restriction could apply.',
        ),
      );
      if (page === 'watch' || page === 'auto') {
        body.append(
          field(
            'First packets',
            choose(
              'mode',
              f.watch_modes,
              d.mode,
              (x) => (x === 'retained' ? 'Hold briefly' : 'Require retry'),
              (v) => {
                d.mode = v;
                draw(true);
              },
            ),
          ),
        );
        body.append(
          hint(
            d.mode === 'retained'
              ? 'Hold eligible packets briefly. Each has a separate deadline.'
              : 'Discard the originals. The application must send again after approval.',
          ),
        );
      }
      if (page !== 'auto')
        body.append(
          field(
            'Service port',
            input(
              'port',
              page === 'watch' ? 'First observed' : '1–65535',
              d.port,
              (v) => (d.port = v),
            ),
          ),
        );
      if (page === 'auto' || page === 'watch') {
        const auto = page === 'auto';
        body.append(
          node(
            'p',
            auto
              ? `Ask about eligible services on this attachment until stopped, the network changes or protection restarts. ${f.auto_cooldown_ms ? 'After Block the service stays quiet for ' + timeLabel(f.auto_cooldown_ms) + '.' : ''}`
              : `Watch for ${timeLabel(f.watch_duration_ms)}. Leave the port blank to use the first eligible service.`,
            'udp-effect',
          ),
        );
        body.append(hint('Every review starts at Block. No permission is granted by watching.'));
        dock.append(
          button(
            auto ? 'Enable automatic reviews' : 'Start watch',
            () => {
              if (!auto && d.port && !/^[0-9]+$/.test(d.port)) {
                notice.textContent = udpLabel('invalid_port');
                return;
              }
              void send({
                op: auto ? 'auto-review' : 'watch',
                link: d.link,
                zone: d.zone,
                policy: d.policy,
                mode: d.mode,
                ...(!auto && d.port ? { port: Number(d.port) } : {}),
              });
            },
            '',
            'udpStart',
          ),
        );
        return;
      }
      body.append(hint('Only future sends can be approved in advance.'));
    }

    body.append(section('Temporary scope'));
    body.append(
      field(
        'Destination',
        choose(
          'target',
          f.targets,
          d.target,
          (x) => (x === 'exact' ? 'Exact address' : 'Changing addresses'),
          (v) => {
            d.target = v;
            draw(true);
          },
        ),
      ),
    );
    if (d.target === 'exact') {
      const peer = r
        ? choose(
            'peer',
            r.peers,
            d.peer,
            (x) => x,
            (v) => (d.peer = v),
          )
        : input('peer', 'Numeric IPv4 address', d.peer, (v) => (d.peer = v));
      body.append(field('IPv4 address', peer));
    } else body.append(hint('Any eligible destination in this zone on the selected port.'));
    body.append(
      field(
        'Duration in seconds',
        input(
          'duration',
          `${f.min_duration_ms / 1000}–${f.max_duration_ms / 1000}`,
          d.duration,
          (v) => (d.duration = v),
        ),
      ),
    );
    body.append(
      hint(
        `Choose ${f.min_duration_ms / 1000}–${f.max_duration_ms / 1000} seconds. All accounts on this computer. Same-socket replies only. No application rule is saved.`,
      ),
    );
    if (s.actions.includes('preview'))
      dock.append(button('Preview temporary Allow', preview, 'udp-allow', 'udpPreview'));
  }

  function summary(s: State | undefined) {
    context.replaceChildren();
    context.hidden = inspector.hidden || !s?.available;
    if (context.hidden || !s) return;
    const r = s.review,
      q = reviewed?.preview;
    const overview = node('article'),
      limits = node('article');
    // Keep the scope ahead of long queues and keyboard-scrollable. Moving
    // it back after review preserves the ordinary Pending table and its rows.
    context.classList.toggle('udp-proposal', !!q);
    context.tabIndex = q ? 0 : -1;
    context.setAttribute('aria-label', q ? 'Temporary permission details' : 'Temporary UDP status');
    if (q) {
      if (strip.nextElementSibling !== context) {
        strip.after(context);
        strip.parentElement!.scrollTop = 0;
      }
    } else if (table.nextElementSibling !== context) table.after(context);
    if (q) {
      overview.append(section('Permission scope'), scopeView(q.scope));
      limits.append(
        section('Packet effects'),
        effect(q),
        rows([
          ['Future sends', 'Eligible unidentified outgoing UDP only'],
          ['Automatic resend', 'None'],
          ['Delivery', 'Not guaranteed'],
          ['Saved app rule', 'None'],
        ]),
      );
    } else if (r && page === 'review') {
      overview.append(
        section('Unidentified traffic'),
        rows([
          ['Network', network(r)],
          ['Direction', 'Outgoing UDP'],
          ['Matching flows', String(r.flow_count)],
          ['Held packets', String(r.retained)],
          ['Policy', policy(r.policy)],
        ]),
      );
      limits.append(
        section('Review'),
        clock(r.state === 'waiting' ? 'Watch remaining' : 'Decision deadline', 'watch'),
      );
      limits.append(
        hint(
          'Block is the default. Watching and previewing grant no permission. A temporary Allow applies to every account on this computer.',
        ),
      );
    } else {
      overview.append(
        section('Temporary UDP status'),
        rows([
          ['Temporary UDP', 'Available'],
          ['Interfaces', s.attachments?.map((v) => v.interface).join(', ') || 'None'],
          ['Current review', r?.state ?? 'None'],
          ['Automatic reviews', s.auto_review ? network(s.auto_review) : 'Off'],
          ['Active permissions', String(s.permissions.length)],
        ]),
      );
      limits.append(
        section('Permission limits'),
        rows([
          ['Applies to', 'All accounts'],
          ['Direction', 'Outgoing UDP'],
          ['Replies', 'Same socket after a send'],
        ]),
      );
      limits.append(
        hint(
          'Only eligible unidentified traffic can use temporary access. Known restrictions still apply. No application rule is saved.',
        ),
      );
    }
    context.append(overview, limits);
  }
  function draw(restore = false) {
    const focus = restore && document.activeElement?.id,
      top = restore ? body.scrollTop : 0;
    const s = frame.state;
    const tabs: [Page, string][] = [['home', 'Manage']];
    if (s?.review) tabs.push(['review', 'Review']);
    if (s?.actions.includes('permissions'))
      tabs.push(['active', `Active (${s.permissions.length})`]);
    if (s?.actions.includes('outcomes')) tabs.push(['history', 'History']);
    nav.replaceChildren(
      ...tabs.map(([to, text]) => {
        const b = button(text, () => go(to), '', 'udpTab-' + to);
        b.setAttribute(
          'aria-pressed',
          String(page === to || (to === 'home' && ['auto', 'advance', 'watch'].includes(page))),
        );
        return b;
      }),
    );
    body.replaceChildren();
    dock.replaceChildren();
    if (frame.problem && s && page === 'active') {
      body.append(hint(udpLabel(frame.problem)));
      active(s);
    } else if (frame.problem || !s) {
      body.append(
        section('Temporary outgoing UDP'),
        hint(udpLabel(frame.problem ?? 'status_unavailable')),
      );
      dock.append(button('Refresh', () => send({ op: 'status' })));
    } else {
      if (!s.available) body.append(node('p', udpLabel(s.reason ?? 'unavailable'), 'udp-effect'));
      if (page === 'home') home(s);
      else if (page === 'active') active(s);
      else if (page === 'history') history();
      else if (page !== 'review' || s.review) setup(s);
      else home(s);
    }
    summary(s);
    tick();
    body.scrollTop = top;
    if (restore && reviewed && notice.textContent) {
      // A refreshed preview keeps the checks. The status has its own row,
      // so leave the last acknowledgement in view in a short window.
      const last = body.querySelector<HTMLElement>('.udp-check:last-child');
      if (last && last.getBoundingClientRect().bottom > body.getBoundingClientRect().bottom)
        body.scrollTop = body.scrollHeight;
    }
    if (focus && focus.startsWith('udp-'))
      document.getElementById(focus)?.focus({ preventScroll: true });
  }
  inspector.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      ordinary();
      manageBtn.focus();
      e.preventDefault();
    }
    if (e.repeat && e.key === 'Enter') e.preventDefault();
  });
  window.flowgate.onTemporaryUDP(receive);
  void window.flowgate.temporaryUDP({ op: 'status', version: 0 }).then(
    (r) => receive(r.frame),
    () => {
      entry.title = 'Waiting for the control daemon';
    },
  );
  setInterval(tick, 250);
  return {
    ordinary,
    count,
    openQuestion: () => {
      if (promptCount && !ordinaryCount() && (inspector.hidden || page === 'home')) open('review');
    },
  };
}
