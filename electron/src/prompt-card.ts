import { accountLabel } from './accounts';
import { applicationHeading } from './application-heading';
import { attributionReasonLabel } from './attribution-reason';
import { connectionPresentation } from './connection-presentation';
import { REMEMBER_DURATIONS, type RememberOption } from './decision-remember';
import { FOR_A_WHILE_NOTE, FOR_A_WHILE_TOOLTIP, durationLabel } from './process-lease';
import { PREVIOUS_REVISION_NOTICE, previousRevisionTitle, wineChoices } from './prompt-decision';
import type { Application, ViewEvent } from './protocol';
import { gameIconApplication, provenanceDetails, targetLines } from './provenance';
import { pairDetailRows, type LocalPairView } from './local-pair';
import { connectionFields, connectionHeader, fromTo, promptSummary, rememberLabel } from './prompt-summary';

// Both surfaces use the same request content and controls. The popup exposes
// its sections to permission-popup.css. The renderer binds decision state.
export interface CardOptions {
  name: string;
  popup?: boolean;
  rememberMode: boolean;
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
function checkbox(id: string, label: string, className: string, title = '') {
  const wrap = el('label', '', className),
    box = el('input', '', '', id);
  box.type = 'checkbox';
  wrap.append(box, ' ' + label);
  if (title) wrap.title = title;
  return wrap;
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
    const tail = Math.ceil(count * .4);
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
      return label.scrollHeight <= Math.ceil(2 * line) + 1 && label.scrollWidth <= width + 1;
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
  const chevron = el('button', '', 'nl-chevron', 'cardCollapse');
  chevron.type = 'button';
  chevron.setAttribute('aria-label', 'Collapse connection details');
  chevron.setAttribute('aria-expanded', 'true');
  if (!o.popup) chevron.setAttribute('aria-controls', 'fromToBox connectionFields');
  const direction = e.flow.direction === 'incoming' ? 'Incoming' : e.flow.direction === 'outgoing' ? 'Outgoing' : 'Unknown';
  const family = e.flow.family === 'ipv4' ? 'IPv4' : e.flow.family === 'ipv6' ? 'IPv6' : '';
  const connectionLabel = o.popup
    ? connectionHeader(e.flow)
    : `${direction} connection · ${[protocol, family].filter(Boolean).join(' / ')}`;
  bar.append(chevron, el('span', '', `nl-direction nl-${e.flow.direction === 'incoming' ? 'in' : 'out'}`), el('span', connectionLabel, 'nl-bar-text'));
  if (o.popup && e.flow.family) {
    bar.append(el('span', `${direction} connection`, 'scope-layout-direction'),
      el('span', `${protocol} / ${e.flow.family === 'ipv4' ? 'IPv4' : 'IPv6'}`, 'scope-layout-protocol'));
  }
  const reported = e.attribution.reported_wine?.application;
  const sides = fromTo(e, summary);
  const programCell = () => {
    // The game's own metadata (icon) never renames the verified title.
    const game = summary.contextApplication || (summary.ownIdentity ? undefined : gameIconApplication(e.attribution.provenance) || o.gameApplication);
    const heading = reported
      ? applicationHeading(reported, reported.name, reported.name)
      : summary.contextApplication
      ? applicationHeading(summary.contextApplication, summary.title)
      : game
      ? applicationHeading(game, summary.title, summary.title)
      : applicationHeading(
          summary.ownIdentity
            ? e.attribution.application
            : { key: '', revision: '', name: summary.title, executable: e.attribution.application?.executable || '' },
          summary.title,
        );
    heading.id = 'requestApplication';
    heading.setAttribute('role', 'heading');
    heading.setAttribute('aria-level', o.popup ? '1' : '3');
    heading.firstElementChild?.setAttribute('aria-hidden', 'true');
    if (o.popup) {
      heading.setAttribute('aria-describedby', 'promptEndpoint');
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
    if (summary.launchedBy) {
      // Display only: the program that started this one (e.g. Heroic → nile).
      const parent = e.attribution.provenance?.parent;
      const by = el('span', '', 'request-owner nl-owner', 'requestLaunchedBy');
      const label = el('span', summary.launchedBy, 'nl-owner-name');
      by.append(el('span', 'launched by ', 'nl-owner-label'), label);
      by.title = `Started by ${parent?.name} (PID ${parent?.pid}). Rules apply to ${summary.owner || summary.title}.`;
      if (parent?.application?.key)
        void window.flowgate
          .applicationMetadata([JSON.stringify([parent.application.key, parent.application.revision, parent.application.executable])])
          .then((m) => {
            const name = Object.values(m)[0]?.name;
            if (name) label.textContent = name;
          })
          .catch(() => {});
      cell.append(by);
    }
    if (!reported && summary.note) {
      const note = el('span', summary.note, 'request-owner nl-owner nl-unverified', 'requestHostedNote');
      note.title = e.attribution.application?.hosted?.reason || '';
      cell.append(note);
    }
    return cell;
  };
  const peerCell = (text: string) => {
    const cell = el('div', '', 'nl-cell');
    cell.append(el('span', text, 'nl-peer', 'requestDestination'));
    return cell;
  };
  const box = el('div', '', 'nl-box', 'fromToBox');
  for (const [label, side] of [
    ['From', sides.from],
    ['To', sides.to],
  ] as const) {
    const r = el('div', '', 'nl-row');
    if (o.popup) r.id = side.kind === 'program' ? 'requestIdentity' : 'requestPeer';
    r.append(el('span', label, 'nl-label'), side.kind === 'program' ? programCell() : peerCell(side.text));
    if (side.kind === 'program') {
      if (o.popup) box.prepend(r);
      else {
        addClass(r, 'request-panel-identity');
        route.append(r);
      }
    } else box.append(r);
  }
  const f = connectionFields(e);
  const fields = el('dl', '', 'nl-fields', 'connectionFields');
  const empty = (label: string, id: string) => {
    const dd = el('dd', '', '', id);
    fields.append(el('dt', label), dd);
    return dd;
  };
  if (!reported) {
    const appField = empty('Application:', 'fieldApplication');
    appField.append(el('span', f.application, 'nl-link'));
    appField.title = f.executable;
    row(fields, 'Process Id:', f.process, 'fieldProcess');
  }
  for (const [label, id, ep] of [
    ['Local Address:', 'fieldLocal', f.local],
    ['Remote Address:', 'fieldRemote', f.remote],
  ] as const) {
    const dd = empty(label, id);
    dd.append(el('span', ep.address, 'nl-address'));
    if (ep.port) {
      const group = el('span', '', 'nl-port-group');
      group.append(el('span', 'Port:', 'nl-port-label'), el('span', ep.port, 'nl-port'));
      dd.append(group);
    }
  }
  const peer = sides.from.kind === 'peer' ? sides.from : sides.to;
  if (o.popup && peer.kind === 'peer' && peer.text === f.remote.address) addClass(box, 'peer-is-address');
  if (o.popup) route.append(box, bar, fields);
  else route.append(bar, box, fields);
  const meta = el('div', '', 'request-meta nl-links');
  const status = el('p', '', 'expiry request-status-line', 'requestStatusLine');
  status.setAttribute('role', 'status');
  const more = el('button', 'Details', 'link-button details-link', 'detailsToggle');
  more.type = 'button';
  more.setAttribute('aria-expanded', 'false');
  more.setAttribute('aria-controls', 'requestMore');
  meta.append(more);
  if (!o.popup) meta.append(status);
  const card = el('section', '', 'nl-card', 'requestCard');
  const nodes: HTMLElement[] = [card];
  card.append(route, meta);
  if (reported) {
    card.classList.add('reported-wine-request');
    const note = el('div', '', 'reported-consent-note');
    const choices = wineChoices(e, !!o.canSaveRules);
    if (choices.length) {
      const label = el('label', 'Permission ', 'reported-choice');
      const select = el('select', '', '', 'wineAllowScope');
      const labels = {
        'wine-always': 'Always allow',
        'wine-retries': '5 minutes',
        'wine-process': 'Until this program exits',
        'wine-remember': 'Remember for holder checks only',
      };
      for (const scope of choices) select.append(new Option(labels[scope], scope));
      label.append(select);
      note.append(label);
    }
    note.append(el('p', e.permission), el('p', e.scope_previews[choices[0]] || '', 'reported-scope', 'wineScopeText'));
    const paths = el('dl', '', 'reported-wine-paths');
    row(paths, 'Wine prefix', reported.prefix || '');
    note.append(paths);
    card.append(note);
  }
  // The popup also keeps the application and peer visible when collapsed.
  chevron.onclick = () => {
    const collapsed = !fields.hidden;
    fields.hidden = collapsed;
    if (o.popup) {
      meta.hidden = collapsed;
      o.onDetails?.(false);
    } else {
      box.hidden = collapsed;
      chevron.setAttribute('aria-label', (collapsed ? 'Expand' : 'Collapse') + ' connection details');
    }
    chevron.setAttribute('aria-expanded', String(!collapsed));
  };

  // ---- Details view (separate; hidden until Details is clicked) -------------
  const details = el('section', '', 'request-details-view', 'requestMore');
  details.hidden = true;
  details.setAttribute('aria-label', 'Request details');
  const back = el('button', '‹ Back', 'link-button details-back', 'detailsBack');
  back.type = 'button';
  const head = el('div', '', 'details-head');
  head.append(back, el('h4', 'Details'));
  details.append(head);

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
  row(conn, 'Remote', e.flow.remote);
  row(conn, 'Local', e.flow.local);
  row(conn, 'Protocol', protocol);
  row(conn, 'Network', p.zone);
  if (e.flow.network_scope?.reason) row(conn, 'Zone basis', e.flow.network_scope.reason);
  if (e.flow.netns) row(conn, 'Namespace', e.flow.netns);
  row(conn, 'Deadline', e.deadline);

  const app = section(details, 'Application', 'application', true).list;
  const identity = reported || e.attribution.application;
  row(app, reported ? 'Reported name' : 'Name', identity?.name || 'Unavailable', 'requestFullName');
  row(app, 'Displayed as', summary.title, 'requestDisplayedName');
  row(app, reported ? 'Executable reported by Wine' : 'Executable', identity?.executable || 'Unavailable', 'requestExecutable');
  if (identity?.revision) row(app, 'Revision', identity.revision);
  if (identity?.prefix) row(app, 'Wine prefix', identity.prefix);
  const prefix = e.attribution.permission_target?.prefix;
  if (prefix && prefix !== identity?.prefix) row(app, 'Prefix', prefix);
  row(
    app,
    'Process',
    e.attribution.owners.map((x) => `PID ${x.pid} · start ${x.start_ticks} · ${accountLabel(x.uid)}`).join('\n') || 'Unavailable',
  );
  row(app, 'Attribution', e.attribution.status);
  if (e.attribution.reason_code)
    row(app, 'Attribution category', attributionReasonLabel(e.attribution.reason_code)).title = e.attribution.reason_code;
  row(app, 'Reason', e.attribution.reason);
  const table=e.attribution.runtime_table;
  if(table){
    row(app,'Windows socket owner',table.windows_handle_holders.map(h=>`${h.image} · Windows PID ${h.pid} · creation ${h.creation_time}`).join('\n'));
    row(app,'Broker / socket',`PID ${table.broker_pid} · start ${table.broker_start_ticks} · cookie ${table.socket_cookie}`);
    row(app,'Verification',table.method);
  }
  row(
    app,
    'Coverage',
    e.attribution.visibility_complete ? 'Complete visibility' : 'Limited; hidden owners or races may remain',
  );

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

  const rule = section(details, 'Rule', 'rule').list;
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
  if (o.popup) row(rule, 'Scope', '', 'permissionTarget');
  addClass(row(rule, 'Preview', '', 'scopePreview'), 'scope-preview');
  row(rule, 'Overlaps', '', 'ruleOverlaps');
  if (e.previous_revision_rules?.length) {
    const notice = row(rule, 'Revision', PREVIOUS_REVISION_NOTICE + '\n' + previousRevisionTitle(e.previous_revision_rules), 'previousRevisionNotice');
    addClass(notice, 'previous-revision');
  }

  const statusSection = section(details, 'Status', 'status'),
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
  if (o.popup) card.append(details);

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
    const button = el('button', o.popup ? label + ' always' : label, id, id);
    button.type = 'button';
    actions.append(button);
  }
  if (!o.popup && o.rememberMode)
    options.append(checkbox('rememberToggle', 'Remember', 'remember-toggle', "Create rule and don't ask me again"));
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
  if (!o.popup && o.forAWhile)
    options.append(checkbox('forAWhileToggle', 'For a while', 'option-toggle for-a-while-toggle', FOR_A_WHILE_TOOLTIP));
  if (o.popup || (o.forAWhile && (o.forAWhileDurations?.length ?? 0) > 1)) {
    const wrap = el('span', '', 'for-a-while-duration', 'forAWhileDurationWrap'),
      select = el('select', '', '', 'forAWhileDuration');
    select.setAttribute('aria-label', o.popup ? 'Temporary duration' : 'For a while duration');
    if (o.popup) select.append(new Option(e.flow.protocol === 'udp' ? 'Once · UDP' : 'This connection only', 'once'));
    if (o.forAWhile)
      for (const d of o.forAWhileDurations!) select.append(new Option(durationLabel(d), String(d)));
    wrap.append(select, el('span', '', 'for-a-while-expiry', 'forAWhileExpiry'));
    wrap.hidden = true;
    options.append(wrap);
  }
  dock.append(controls);
  const onceNote = el('div', '', 'udp-effects', 'udpOnceNote');
  onceNote.hidden = true;
  dock.append(onceNote);
  if (o.forAWhile) {
    const note = el('p', FOR_A_WHILE_NOTE, 'for-a-while-note', 'forAWhileNote');
    note.hidden = true;
    dock.append(note);
  }
  if (o.rememberMode) {
    const panel = el('fieldset', '', 'remember-panel', 'rememberPanel');
    panel.hidden = !o.popup;
    const legend = el('legend');
    if (o.popup) legend.textContent = 'Rule scope';
    else legend.textContent = 'Create rule for:';
    panel.append(legend);
    // What the rule covers, concisely, before the click (helper/prefix scope).
    const target = el('p', rememberLabel(e.attribution.permission_target), 'remember-scope', 'rememberScope');
    if (e.attribution.permission_target?.shared_with_note) target.title = e.attribution.permission_target.shared_with_note;
    panel.append(target);
    for (const option of o.rememberOptions) {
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
      if (o.popup) {
        label.append(input, el('span', option.label, 'scope-label'),
          el('span', option.caption, 'scope-caption'), el('span', option.value || 'Unavailable', 'scope-value'));
      } else label.append(input, ' ' + option.label);
      panel.append(label);
    }
    if (!o.popup || e.scope_previews.application) {
      const label = el('label', 'Rule expires after ', 'remember-duration'),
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
    if (o.popup) dock.prepend(panel);
    else dock.append(panel);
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
  if (!o.popup) dock.append(el('p', '', 'request-panel-scope', 'permissionTarget'));
  const preview = el('section', '', 'remember-preview', 'rememberPreview');
  preview.setAttribute('aria-label', 'Resulting rule');
  preview.setAttribute('aria-live', 'polite');
  preview.tabIndex = -1;
  preview.hidden = true;
  dock.append(preview, actions);
  (o.popup ? statusSection.box : dock).append(reconcile, future);
  card.append(dock);
  if (!o.popup) card.append(details);

  // The dedicated popup swaps views; the sidebar keeps the request and actions in view.
  const toggle = (open: boolean) => {
    details.hidden = !open;
    if (o.popup) route.hidden = meta.hidden = open;
    more.setAttribute('aria-expanded', String(open));
  };
  more.onclick = () => {
    const open = details.hidden === true;
    toggle(open);
    if (open) {
      back.focus();
      if (o.popup) details.scrollIntoView({ block: 'start' });
    }
    o.onDetails?.(open);
  };
  back.onclick = () => {
    toggle(false);
    more.focus({ preventScroll: !!o.popup });
    o.onDetails?.(false);
  };
  if (o.detailsOpen) toggle(true);
  return nodes;
}
