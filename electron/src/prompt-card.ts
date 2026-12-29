import type { ScopedTemporaryOffer } from './scoped-temporary';
import { temporaryDuration } from './temporary-review';
import { accountLabel } from './accounts';
import { applicationHeading } from './application-heading';
import { attributionReasonLabel } from './attribution-reason';
import { zoneLabel } from './network-zones';
import { connectionPresentation } from './connection-presentation';
import { REMEMBER_DURATIONS, type RememberOption } from './decision-remember';
import { FOR_A_WHILE_NOTE, durationLabel } from './process-lease';
import { PREVIOUS_REVISION_NOTICE, previousRevisionTitle, wineChoices } from './prompt-decision';
import type { Application, ViewEvent } from './protocol';
import { gameIconApplication, provenanceDetails, targetLines } from './provenance';
import { pairDetailRows, type LocalPairView } from './local-pair';
import { connectionFields, fromTo, promptSummary, rememberLabel } from './prompt-summary';
import { linuxHolder, requestProcessLabel, runtimeFields, socketHolders, windowsName } from './ownership';

// Both surfaces use the same request content and controls. The popup exposes
// its sections to permission-popup.css. The renderer binds decision state.
export interface CardOptions {
  name: string;
  popup?: boolean;
  rememberMode: boolean;
  temporary?: ScopedTemporaryOffer;
  temporaryDurations?: number[];
  session?: boolean;
  sessionSupported?: boolean;
  canSaveRules?: boolean;
  forAWhile: boolean;
  rememberOptions: RememberOption[];
  // decision-for-a-while-durations-v1 (FlowGate extension): offered durations.
  forAWhileDurations?: number[];
  // local-pair-v1: both endpoints of a same-host connection (renderer computes).
  pair?: LocalPairView;
  // The verified game's own application (icon), when Activity lists it.
  gameApplication?: Application;
  // Details view state survives a card rebuild of the same request.
  detailsOpen?: boolean;
  onDetails?: (open: boolean) => void;
}
function el<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', className = '', id = '') {
  const x = document.createElement(tag);
  if (text) x.textContent = text;
  if (className) x.className = className;
  if (id) x.id = id;
  return x;
}
function row(list: HTMLElement, label: string, value: string, id = '') {
  const dd = el('dd', value || 'Unknown', '', id);
  list.append(el('dt', label), dd);
  return dd;
}
function addClass(node: HTMLElement, name: string) {
  node.className = node.className ? node.className + ' ' + name : name;
}
/** One expandable Details section with its own field list. */
function section(parent: HTMLElement, title: string, key: string, open = false) {
  const box = el('details', '', 'detail-section');
  box.dataset.section = key;
  box.open = open;
  box.append(el('summary', title));
  const list = el('dl', '', 'connection-fields');
  box.append(list);
  parent.append(box);
  return { box, list };
}

// Keep distinguishing suffixes, including extensions and variant names.
// Measure in the real font and split only at Unicode grapheme boundaries.
export function compactName(name: string, fits: (value: string) => boolean) {
  if (fits(name)) return name;
  const parts = Array.from(new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(name), p => p.segment);
  let low = 0, high = parts.length - 1, best = '…';
  while (low <= high) {
    const count = (low + high) >>> 1;
    // On compact cards give the distinguishing suffix up to half the space.
    // At larger widths keep the established 60/40 head-to-tail balance.
    const tail = Math.max(Math.ceil(count * .4), Math.min(10, Math.ceil(count / 2)));
    const candidate = parts.slice(0, count - tail).join('') + '…' + parts.slice(parts.length - tail).join('');
    if (fits(candidate)) {
      best = candidate;
      low = count + 1;
    } else high = count - 1;
  }
  return best;
}

// The desktop name can arrive after the initial render. Keep the metadata
// label, accessible name and tooltip in sync without another artwork lookup.
export function observeRequestName(container: HTMLElement) {
  const heading = container.querySelector<HTMLElement>('#requestApplication')!;
  const label = heading.querySelector('strong')!;
  const displayed = container.querySelector<HTMLElement>('#requestDisplayedName')!;
  const identity = container.querySelector<HTMLElement>('#requestFullName')!;
  const path = label.title;
  let full = label.textContent || '';
  let size = '';
  const fit = () => {
    const width = label.clientWidth;
    if (!width) return;
    const line = parseFloat(getComputedStyle(label).lineHeight);
    const key = width + '/' + line;
    if (size === key || !Number.isFinite(line)) return;
    size = key;
    changes.disconnect();
    label.textContent = compactName(full, value => {
      label.textContent = value;
      return label.scrollHeight <= Math.ceil(line) + 1 && label.scrollWidth <= width + 1;
    });
    heading.toggleAttribute('data-shortened', label.textContent !== full);
    changes.observe(label, { childList: true });
  };
  const refresh = () => {
    full = label.textContent || '';
    heading.setAttribute('aria-label', full);
    label.title = [full, path !== full && path].filter(Boolean).join('\n');
    displayed.textContent = full;
    displayed.hidden = full === identity.textContent;
    displayed.previousElementSibling!.toggleAttribute('hidden', displayed.hidden);
    size = '';
    fit();
  };
  const changes = new MutationObserver(refresh);
  changes.observe(label, { childList: true });
  const resize = new ResizeObserver(fit);
  resize.observe(label);
  refresh();
  return () => { resize.disconnect(); changes.disconnect(); };
}
export function buildRequestCard(e: ViewEvent, o: CardOptions): HTMLElement[] {
  const p = connectionPresentation(e.flow),
    protocol = e.flow.protocol.toUpperCase(),
    summary = promptSummary(e, o.name);

  // ---- first view ----------------------------
  // Preserve the From/To roles even when the popup leads with the application.
  const route = el('div', '', 'connection-route nl-card-top', 'requestSummary');
  const bar = el('h3', '', 'connection-banner nl-bar', 'connectionHeader');
  const direction = e.flow.direction === 'incoming' ? 'Incoming' : e.flow.direction === 'outgoing' ? 'Outgoing' : 'Unknown';
  bar.append(el('span', '', `nl-direction nl-${e.flow.direction === 'incoming' ? 'in' : 'out'}`),
    el('span', `${direction} ${protocol || 'Unknown protocol'}${e.flow.network_scope?.state === 'known' && e.flow.network_scope.zone ? ' · ' + zoneLabel(e.flow.network_scope.zone) : ''}`, 'nl-bar-text'));
  const reported = e.attribution.reported_wine?.application;
  const windows = windowsName(e.attribution);
  const restriction = o.session ? undefined : e.wine_process_session === 'unsupported' && e.wine_process_session_reason
    ? e.wine_process_session_reason : e.process_session === 'unsupported' ? e.process_session_reason : undefined;
  const sides = fromTo(e, summary);
  const programCell = () => {
    // The game's own metadata (icon) never renames the verified title.
    const game = summary.contextApplication || (summary.ownIdentity ? undefined : gameIconApplication(e.attribution.provenance) || o.gameApplication);
    const heading = reported
      ? applicationHeading(reported, reported.name, reported.name)
      : summary.contextApplication
      ? applicationHeading(summary.contextApplication, summary.title, o.popup || windows ? summary.title : undefined)
      : game
      ? applicationHeading(game, summary.title, summary.title)
      : applicationHeading(
          summary.ownIdentity
            ? e.attribution.application
            : { key: '', revision: '', name: summary.title, executable: e.attribution.application?.executable || '' },
          summary.title,
          o.popup || windows ? summary.title : undefined,
        );
    heading.id = 'requestApplication';
    heading.setAttribute('role', 'heading');
    heading.setAttribute('aria-level', o.popup ? '1' : '3');
    heading.firstElementChild?.setAttribute('aria-hidden', 'true');
    if (o.popup) {
      heading.setAttribute('aria-describedby', 'connectionHeader requestPeer');
      heading.tabIndex = -1;
    }
    addClass(heading, 'nl-program');
    const cell = el('div', '', 'nl-cell');
    cell.append(heading);
    if (reported) cell.append(el('span', 'Reported by Wine', 'request-owner nl-owner'));
    if (!reported && summary.owner) {
      // A Proton game is the launch context; the helper owns the socket.
      const owner = el('span', '', 'request-owner nl-owner', 'requestOwner');
      owner.append(el('span', 'socket owner ', 'nl-owner-label'), el('span', summary.owner, 'nl-owner-name'));
      owner.title = summary.contextApplication
        ? `${summary.title} was invoked through ${summary.owner}; permission still applies to the interpreter itself — see Details`
        : e.attribution.application?.kind === 'electron'
          ? `${summary.owner} (Electron runtime) opened this connection for this application; verified through its process chain — see Details`
          : `${summary.owner} opened this connection; ${summary.title} is the game it was launched for`;
      cell.append(owner);
    }
    if (!reported && summary.note) {
      const note = el('span', summary.note, 'request-owner nl-owner nl-unverified', 'requestHostedNote');
      note.title = e.attribution.application?.hosted?.reason || '';
      cell.append(note);
    }
    return cell;
  };
  const f = connectionFields(e);
  const incoming = e.flow.direction === 'incoming';
  const peer = sides.from.kind === 'peer' ? sides.from : sides.to;
  const name = peer.kind === 'peer' && peer.text !== f.remote.address ? peer.text : '';
  const identityRow = el('div', '', 'request-panel-identity', 'requestIdentity');
  identityRow.append(programCell(), bar);
  const endpoint = el('div', '', 'request-endpoint', 'requestPeer');
  const address = el('div', '', 'peer-address');
  const destination = el('bdi', name || f.remote.address || 'Unknown address', 'nl-peer', 'requestDestination');
  destination.title = destination.textContent || '';
  address.append(destination);
  if (name) address.append(el('bdi', f.remote.address));
  const port = incoming ? f.local.port : f.remote.port;
  endpoint.append(el('span', incoming ? 'From' : 'To', 'nl-label'), address,
    el('span', (incoming ? 'Local port ' : 'Port ') + (port || 'unknown'), 'service-port'));
  route.append(identityRow, endpoint);
  const meta = el('div', '', 'request-meta nl-links');
  const status = el('p', '', 'expiry request-status-line', 'requestStatusLine');
  status.setAttribute('role', 'status');
  const more = el('button', 'Details', 'link-button details-link', 'detailsToggle');
  more.type = 'button';
  more.setAttribute('aria-expanded', 'false');
  more.setAttribute('aria-controls', 'requestMore');
  meta.append(more, el('span', '', 'matching-count', 'requestMatches'));
  if (o.popup && !reported) meta.append(el('span', requestProcessLabel(e), '', 'compactProcess'));
  const jump = el('button', 'Rule scope', 'link-button', 'promptReviewJump');
  jump.type = 'button';
  jump.hidden = true;
  jump.setAttribute('aria-controls', 'requestMore');
  meta.append(jump, o.popup ? el('span', '', '', 'promptCountdown') : status);
  if (o.session) {
    const refresh = el('button', 'Refresh review', 'link-button', 'refreshSessionChoice');
    refresh.type = 'button';
    refresh.hidden = true;
    meta.append(refresh);
  }
  const notices = el('div', '', 'request-notices');
  if (o.pair?.pairIds?.length) {
    const waiting = o.pair.sides.filter(side => side.phase === 'pending').length;
    const label = waiting > 1 ? 'Once · both pending directions of this local connection'
      : o.pair.pairIds.length === 1 ? 'Once · includes the incoming side of this local connection'
      : 'Once · only the waiting side of this local connection';
    notices.append(el('div', label, '', 'pairWarning'));
  }
  notices.append(el('div', '', '', 'decisionWarning'), el('div', '', '', 'ruleWarning'));
  const card = el('section', '', 'nl-card', 'requestCard');
  const nodes: HTMLElement[] = [card];
  card.append(route, meta);
  card.append(notices);
  // The popup has one scope area for the currently selected duration. Fixed
  // scopes describe the request and never create editable rule predicates.
  const scope = o.popup ? el('section', '', '', 'popupScope') : undefined;
  const service = incoming ? 'Local port' : 'Remote port';
  if (scope) {
    scope.setAttribute('aria-label', 'Matching scope');
    card.append(scope);
    if (!reported) {
      const fixed = el('fieldset', '', '', 'fixedScope');
      fixed.append(el('legend', 'This request · fixed scope', '', 'fixedScopeTitle'));
      const remote = el('span', 'Remote address ' + (f.remote.address || 'unknown'), 'once-match remote-match');
      remote.title = remote.textContent || '';
      fixed.append(
        el('span', requestProcessLabel(e)),
        el('span', direction + ' ' + protocol, 'once-match'),
        el('span', direction + ' TCP and UDP', 'timed-match'),
        el('span', service + ' ' + (port || 'unknown'), 'once-match'),
        el('span', 'Any ' + service.toLowerCase(), 'timed-match'),
        remote,
        el('span', 'Any remote address', 'timed-match remote-match'),
      );
      scope.append(fixed);
    }
  }
  if (reported) {
    card.classList.add('reported-wine-request');
    const note = el('div', '', 'reported-consent-note');
    const choices = wineChoices(e, !!o.canSaveRules);
    if (choices.length) {
      const label = el('label', 'Allow scope ', 'reported-choice');
      const select = el('select', '', '', 'wineAllowScope');
      const labels = {
        'wine-always': 'Always allow',
        'wine-retries': '5 minutes',
        'wine-process': 'Until this process exits',
        'wine-remember': 'Remember for holder checks only',
      };
      select.append(new Option('Once', 'once'));
      for (const scope of choices) select.append(new Option(labels[scope], scope));
      label.append(select);
      note.append(label);
    }
    (scope || notices).append(note);
  }

  const details = el('section', '', 'request-details-view', 'requestMore');
  details.hidden = true;
  details.setAttribute('aria-label', 'Request details');
  details.tabIndex = 0;
  if (reported) {
    const wine = section(details, 'Reported by Wine', 'reported', true);
    wine.box.append(el('p', e.permission), el('p', '', 'reported-scope', 'wineScopeText'));
  }
  if (o.temporary && !reported) {
    const offer = o.temporary;
    const fields = el('fieldset', '', '', 'temporaryFields');
    fields.hidden = true;
    const zone = e.flow.network_scope;
    const network = zone?.state === 'known' && zone.zone ? zoneLabel(zone.zone) : 'Current network';
    const legend = el('legend', [direction, network, f.remote.address.includes(':') ? 'IPv6' : 'IPv4'].join(' · '));
    legend.id = 'temporaryNetwork';
    fields.append(legend);
    const add = (field: string, label: string, options: string[], title: (value: string) => string) => {
      const row = el('label');
      const select = el('select', '', '', 'temporary' + field);
      select.setAttribute('aria-label', label);
      for (const value of options) {
        const option = new Option(title(value), value);
        if (!value) option.disabled = true;
        select.append(option);
      }
      row.append(el('span', label), select);
      fields.append(row);
    };
    const pid = e.wine_execution?.windows_pid;
    const process = pid ? 'Windows PID ' + pid : 'Linux PID ' + e.attribution.owners[0]?.pid;
    add('Identity', 'Application', offer.identities.includes('process') ? offer.identities : ['', ...offer.identities],
        x => !x ? 'Choose scope…' : x === 'process' ? 'This process · ' + process : 'All verified instances');
    add('Protocol', 'Protocol', offer.protocols.filter(x => x !== e.flow.protocol || !offer.protocols.includes('current')),
        x => x === 'current' ? protocol : x === 'both' ? 'TCP and UDP' : x.toUpperCase());
    add('Address', 'Remote address', offer.addresses,
        x => x === 'current' ? f.remote.address : 'Any address');
    add('Port', service, offer.ports, x => x === 'current' ? String(port) : 'Any port');
    const manage = el('button', 'Active permissions', 'link-button', 'temporaryManage');
    manage.type = 'button';
    manage.hidden = true;
    meta.insertBefore(manage, jump);
    const refresh = el('button', 'Refresh review', 'link-button', 'temporaryRefresh');
    refresh.type = 'button';
    fields.append(refresh);
    (scope || card).append(fields);
    details.append(el('p', '', '', 'temporaryDescription'));
  }
  if (o.session) {
    const fields = el('fieldset', '', 'remember-panel', 'sessionFields');
    fields.hidden = true;
    fields.append(el('legend', 'Process scope'));
    if (scope) {
      const zone = e.flow.network_scope;
      const pid = e.attribution.owners[0]?.pid;
      const owner = e.wine_process_session === 'process' && e.wine_execution
        ? 'Windows PID ' + e.wine_execution.windows_pid : pid && 'Linux PID ' + pid;
      fields.append(el('span', [owner, direction + ' ' + protocol,
        zone?.state === 'known' && zone.zone && zoneLabel(zone.zone)].filter(Boolean).join(' · '), 'process-match'));
    }
    for (const part of ['Address', 'Port']) {
      const current = part === 'Address' ? f.remote.address : port;
      const label = el('label', part === 'Address' ? 'Remote address ' : (scope ? service : 'Service port') + ' ');
      const select = el('select', '', '', 'session' + part);
      select.append(new Option('Current · ' + current, 'current'),
        new Option(part === 'Address' ? 'Any remote address' : 'Any service port', 'any'));
      label.append(select);
      fields.append(label);
    }
    const refresh = el('button', 'Refresh review', 'link-button', 'sessionRefresh');
    refresh.type = 'button';
    const explanation = scope ? el('div', '', '', 'sessionExplanation') : fields;
    explanation.hidden = true;
    explanation.append(el('p', '', '', 'sessionDescription'), refresh);
    (scope || details).append(fields);
    if (scope) details.append(explanation);
  }
  const app = section(details, 'Application', 'application', true).list;
  const identity = reported || e.attribution.application;
  row(app, reported ? 'Reported name' : windows ? 'Windows application' : 'Name', windows || identity?.name || 'Unavailable', 'requestFullName');
  if (e.scoped_temporary?.reason) row(app, 'Temporary permissions', e.scoped_temporary.reason);
  if (restriction) row(app, 'Until this process exits · Unavailable', restriction, 'processSessionReason');
  row(app, 'Displayed as', summary.title, 'requestDisplayedName');
  row(app, reported ? 'Executable reported by Wine' : 'Executable', identity?.executable || 'Unavailable', 'requestExecutable');
  if (identity?.runtime) row(app, e.attribution.runtime_table ? 'Runtime executable' : 'Runtime', identity.runtime);
  if (summary.launchedBy) row(app, 'Launched by', summary.launchedBy, 'requestLaunchedBy');
  if (summary.owner) row(app, 'Socket owner', summary.owner);
  if (identity?.revision) row(app, 'Revision', identity.revision);
  if (identity?.prefix) row(app, 'Wine prefix', identity.prefix);
  const prefix = e.attribution.permission_target?.prefix;
  if (prefix && prefix !== identity?.prefix) row(app, 'Prefix', prefix);
  const table = e.attribution.runtime_table;
  row(app, 'Socket ownership', socketHolders(e.attribution));
  row(app, 'Linux socket holders', e.attribution.owners.map(x =>
    linuxHolder(x, table) + ' · ' + accountLabel(x.uid)).join('\n') || 'Unavailable');
  row(app, 'Attribution', e.attribution.status);
  if (e.attribution.reason_code)
    row(app, 'Attribution category', attributionReasonLabel(e.attribution.reason_code)).title = e.attribution.reason_code;
  row(app, 'Reason', e.attribution.reason);
  if (table) for (const [label, value] of runtimeFields(table)) row(app, label, value);
  row(
    app,
    'Coverage',
    e.attribution.visibility_complete ? 'Complete visibility' : 'Limited; hidden owners or races may remain',
  );

  const conn = section(details, 'Connection', 'connection', true).list;
  row(
    conn,
    'Direction',
    e.local_peer
      ? e.flow.direction === 'incoming'
        ? 'Local program → this program (same host)'
        : 'This program → local program (same host)'
      : p.relation,
  );
  if (name) row(conn, 'Peer', name);
  row(conn, 'Remote', e.flow.remote, 'fieldRemote');
  row(conn, 'Local', e.flow.local);
  row(conn, 'Protocol', protocol);
  if (e.flow.family) row(conn, 'Family', e.flow.family);
  row(conn, 'Network', p.zone);
  if (e.flow.network_scope?.reason) row(conn, 'Zone basis', e.flow.network_scope.reason);
  if (e.flow.netns) row(conn, 'Namespace', e.flow.netns);
  row(conn, 'Deadline', e.deadline);

  const hosted = e.attribution.application?.hosted;
  if (hosted) {
    // Reported hosted context is distinct from permission authority.
    const l = section(details, 'Electron app', 'hosted').list;
    row(l, 'State', hosted.state === 'best-effort' ? 'Best-effort application match. Saved rules use the user, runtime and application entry; manipulated launch evidence can impersonate this identity.' : hosted.state === 'verified' ? 'Verified by reporting backend' : 'Application unverified. Bundle metadata is display context only; application-wide Remember is unavailable.');
    row(l, 'Runtime', hosted.runtime);
    if (hosted.bundle) row(l, hosted.state === 'verified' ? 'Bundle' : 'Observed bundle argument', hosted.bundle);
    if (hosted.package_name)
      row(l, 'Package', [hosted.package_name, hosted.product_name, hosted.version].filter(Boolean).join(' · '));
    if (hosted.integrity) row(l, 'Integrity', hosted.integrity);
    if (hosted.chain.length)
      row(l, 'Chain', hosted.chain.map((c) => `PID ${c.pid} · start ${c.start_ticks} · ${c.type}`).join('\n'));
    row(l, 'Reason', hosted.reason);
  }
  const launch = provenanceDetails(e);
  if (launch.length) {
    const l = section(details, 'Launch', 'launch').list;
    for (const [label, value] of launch) row(l, label, value);
  }
  if (o.pair) {
    const l = section(details, 'Local connection', 'local-pair').list;
    for (const [label, value] of pairDetailRows(o.pair)) row(l, label, value);
  }

  const effects = section(details, 'Decision effects', 'effects', true);
  if (e.permission) row(effects.list, 'Permission', e.permission);
  if (e.scope_previews.once) row(effects.list, 'Once', e.scope_previews.once, 'onceScope');
  const scopeSection = section(details, 'Rule scope', 'rule', true);
  const rule = scopeSection.list;
  const lines = reported ? [] : targetLines(e.attribution.permission_target);
  if (lines.length) {
    // Scope of the option currently selected; the renderer switches it.
    const scope = row(rule, 'Selected', `${lines[0].label}: ${lines[0].text}`, 'permissionScope');
    addClass(scope, 'permission-scope');
    for (const line of lines)
      scope.dataset[line.label === 'Once' ? 'once' : line.label === 'Remember' ? 'remember' : 'forAWhile'] =
        `${line.label}: ${line.text}`;
  }
  if (!reported && e.attribution.permission_target) {
    row(rule, 'Remember', e.attribution.permission_target.remember);
    if (e.attribution.permission_target.shared_with_note)
      row(rule, 'Shared', e.attribution.permission_target.shared_with_note);
    row(rule, 'Rule key', e.attribution.permission_target.key_basis);
  }
  row(rule, 'Asked by', '', 'askSource');
  row(rule, 'Scope', '', 'permissionTarget');
  addClass(row(rule, 'Preview', '', 'scopePreview'), 'scope-preview');
  row(rule, 'Overlaps', '', 'ruleOverlaps');
  if (e.previous_revision_rules?.length) {
    const notice = row(rule, 'Revision', PREVIOUS_REVISION_NOTICE + '\n' + previousRevisionTitle(e.previous_revision_rules), 'previousRevisionNotice');
    addClass(notice, 'previous-revision');
  }

  const statusSection = section(details, 'Why FlowGate asks', 'status', true),
    state = statusSection.list;
  if (o.popup) statusSection.box.append(status);
  row(state, 'Backend', e.reason, 'requestStatus');
  row(state, 'Last result', '', 'requestLastResult');
  row(state, 'Review', '', 'requestReviewDetail');
  addClass(row(state, 'Similar', '', 'similarRequests'), 'similar-requests');
  const failure = row(state, 'Failure', '', 'revalidationDetails');
  addClass(failure, 'scope-preview');
  const leases = el('div', '', 'lease-info', 'leaseInfo');
  statusSection.box.append(leases);
  card.append(details);

  // ---- decision row ----------------------------------------------------------
  const dock = el('div', '', 'decision-dock', 'decisionDock');
  const controls = el('div', '', 'decision-controls', 'decisionControls');
  const actions = el('div', '', '', 'decisionActions');
  const options = el('div', '', '', 'decisionOptions');
  controls.append(options);
  for (const [id, label] of [
    ['allow', 'Allow'],
    ['block', 'Block'],
  ] as const) {
    const caption = reported ? (id === 'block' ? 'Block once' : 'Allow') : o.popup ? label + ' always' : label;
    const button = el('button', caption, id, id);
    button.type = 'button';
    actions.append(button);
  }
  if (o.popup) {
    for (const [id, label, style] of [
      ['allowForAWhile', 'Allow once', 'allow'],
      ['blockForAWhile', 'Block once', 'block'],
    ] as const) {
      const button = el('button', label, style + ' while-action', id);
      button.type = 'button';
      button.disabled = true;
      actions.append(button);
    }
  }
  const summaryLine = el('div', '', 'decision-scope-summary', 'decisionScopeSummary');
  summaryLine.setAttribute('role', 'status');
  if (!reported) {
    const label = el('label', '', 'decision-duration', 'durationLabel');
    const caption = el('span', 'Apply to', '', 'durationCaption');
    label.append(caption);
    const select = el('select', '', '', 'decisionDuration');
    select.setAttribute('aria-label', 'Apply to');
    select.append(new Option('Once', 'once'));
    if (o.temporary && o.temporaryDurations?.length) {
      const timed = el('optgroup');
      timed.label = 'Temporary · no saved rule';
      for (const seconds of o.temporaryDurations)
        timed.append(new Option(temporaryDuration(seconds, true), 'temp-' + seconds));
      select.append(timed);
    } else if (o.forAWhile)
      for (const seconds of o.forAWhileDurations || [])
        select.append(new Option('For a while · ' + durationLabel(seconds), String(seconds)));
    if (o.session) select.append(new Option('Until this process exits', 'session'));
    else if (o.sessionSupported && restriction && e.state === 'awaiting-decision') {
      const needsOwner = e.attribution.runtime_table || e.attribution.owners.length > 1;
      const reason = needsOwner ? 'Needs one direct owner' : 'Unavailable · see Details';
      const unavailable = new Option('Until this process exits · ' + reason, 'session');
      unavailable.disabled = true;
      unavailable.title = restriction;
      select.append(unavailable);
      select.setAttribute('aria-describedby', 'processSessionReason');
    }
    if (o.rememberMode && (e.scope_previews.application || e.scope_previews.persistent ||
        e.scope_previews['process-remember'] || e.request_rule))
      select.append(new Option('Remember', 'remember'));
    label.append(select);
    options.append(label);
    effects.box.append(el('span', '', 'for-a-while-expiry', 'forAWhileExpiry'));
  }
  options.append(summaryLine);
  dock.append(controls);
  const onceNote = el('div', '', 'udp-effects', 'udpOnceNote');
  onceNote.hidden = true;
  effects.box.append(onceNote);
  if (o.forAWhile) {
    const note = el('p', FOR_A_WHILE_NOTE, 'for-a-while-note', 'forAWhileNote');
    note.hidden = true;
    effects.box.append(note);
  }
  if (o.rememberMode) {
    const panel = el('fieldset', '', 'remember-panel', 'rememberPanel');
    panel.hidden = true;
    const legend = el('legend');
    if (o.popup) legend.textContent = 'Rule scope';
    else legend.textContent = 'Create rule for:';
    panel.append(legend);
    // What the rule covers, concisely, before the click (helper/prefix scope).
    const target = el('p', rememberLabel(e.attribution.permission_target), 'remember-scope', 'rememberScope');
    if (e.attribution.permission_target?.shared_with_note) target.title = e.attribution.permission_target.shared_with_note;
    if (scope) scopeSection.box.append(target);
    else panel.append(target);
    const order = ['application', 'process', 'protocol', 'port', 'address'];
    const options = scope ? [...o.rememberOptions].sort((a, b) => order.indexOf(a.field) - order.indexOf(b.field))
      : o.rememberOptions;
    for (const option of options) {
      const label = el('label', '', 'remember-field'),
        input = el('input');
      input.type = 'checkbox';
      input.dataset.field = option.field;
      input.dataset.available = String(option.available);
      if (option.field === 'application') {
        input.checked = true;
        input.disabled = true;
        label.title = 'Application is always included';
      } else label.title = option.reason || '';
      if (scope) {
        const caption = option.field === 'application' ? 'Application'
          : option.field === 'protocol' ? 'Protocol ' + option.label : option.label;
        label.append(input, el('span', caption, 'scope-label'));
        input.setAttribute('aria-label', option.field === 'application' ? 'Application ' + option.label : caption);
        if (option.field !== 'application') label.title = option.reason || option.label;
      } else label.append(input, ' ' + option.label);
      panel.append(label);
    }
    if (!o.popup || e.scope_previews.application) {
      const label = el('label', o.popup ? 'Rule expiry ' : 'Rule expires after ', 'remember-duration'),
        duration = el('select', '', '', 'rememberDuration');
      for (const d of REMEMBER_DURATIONS) duration.append(new Option(d.label, String(d.seconds)));
      duration.title = 'The saved rule stops matching at expiry.';
      label.append(duration);
      panel.append(label);
    }
    const summary = el('p', '', 'remember-summary', 'rememberSummary');
    summary.setAttribute('role', 'status');
    const refresh = el('button', 'Refresh review', 'link-button', 'refreshDecision');
    refresh.type = 'button';
    refresh.hidden = true;
    panel.append(refresh);
    statusSection.box.append(summary);
    (scope || scopeSection.box).append(panel);
  }
  const note = el('p', '', 'decision-note', 'decisionNote'),
    review = el('p', '', 'decision-review', 'decisionReview'),
    result = el('p', '', 'request-result', 'requestResult');
  note.setAttribute('role', 'status');
  result.setAttribute('role', 'status');
  const reconcile = el('button', 'Check result', 'link-button', 'decisionReconcile'),
    future = el('button', 'Create application rule for future connections…', 'link-button', 'futureApplicationRule');
  reconcile.type = future.type = 'button';
  reconcile.hidden = future.hidden = true;
  statusSection.box.append(note, review, result);
  const preview = el('section', '', 'remember-preview', 'rememberPreview');
  preview.setAttribute('aria-label', 'Resulting rule');
  preview.setAttribute('aria-live', 'polite');
  preview.tabIndex = -1;
  preview.hidden = true;
  scopeSection.box.append(preview);
  const retained = el('button', 'Review future rule…', 'link-button', 'reviewRetained');
  retained.type = 'button';
  retained.hidden = true;
  notices.append(reconcile, future, retained);
  dock.append(actions);
  card.append(dock);

  // The disclosure is outside the scrollport, even at the last detail.
  const toggle = (open: boolean) => {
    details.hidden = !open;
    endpoint.hidden = open;
    more.setAttribute('aria-expanded', String(open));
    if (open) details.scrollTop = 0;
    else if (o.popup) card.scrollTop = 0;
  };
  more.onclick = () => {
    const open = details.hidden === true;
    toggle(open);
    o.onDetails?.(open);
    if (o.popup && open) details.scrollIntoView({ block: 'nearest' });
  };
  jump.onclick = () => {
    toggle(true);
    o.onDetails?.(true);
    scopeSection.box.open = true;
    const target = details.querySelector<HTMLElement>('#rememberPanel:not([hidden])') || preview;
    details.scrollTop = target.getBoundingClientRect().top - details.getBoundingClientRect().top + details.scrollTop;
    if (o.popup) details.scrollIntoView({ block: 'nearest' });
    details.focus({ preventScroll: true });
  };
  if (o.detailsOpen) toggle(true);
  return nodes;
}
