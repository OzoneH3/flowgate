import { setupInspectorTabs } from './inspector-tabs';
import { accountLabel } from './accounts';
import { activityRuntimeFields } from './ownership';
import { refreshUpload } from "./upload-shaping-view";
import { zoneLabel } from './network-zones';
import { acceptsPublication } from './publication';
import { stateProtection } from './protection-model';
import { ActivityPolicy } from './activity-policy';
import { TrafficGraph } from './graph';
import { setupTooltips } from './tooltip';
import { DISPLAY_UNITS } from './display-units';
import type { PaneFrame, PolicyEntry } from './pane-model';
import { scopeZoneText } from './connection-presentation';
import { initiationPresentation } from './initiation';
import { trafficDetails, sum } from './model';
import { setupRuleEditor, updateRuleEditor } from './workflows';
const kind = new URL(location.href).searchParams.get('pane') === 'info' ? 'info' : 'chart';
const root = document.getElementById('app')!;
setupTooltips();
const el = (tag: string, text = '', cls = '') => {
  const e = document.createElement(tag);
  e.textContent = text;
  e.className = cls;
  return e;
};
root.innerHTML =
  '<header class="detached-heading"><h2></h2><button id="dockPane">Dock</button><button id="closePane" aria-label="Close pane">✕</button></header><div class="pane-presentation"><label>Units <select id="paneUnits" aria-label="Display units"></select></label><label>Source <select id="paneSource" aria-label="Accounting source"><option value="tcp">TCP</option><option value="udp">UDP</option></select></label></div><p id="paneEnforcement" class="pane-action-hint"></p><p id="paneMessage" role="status"></p><section id="paneContent"></section>';
root.querySelector('h2')!.textContent = kind === 'info' ? 'Info View' : 'Traffic chart';
const message = (e: unknown) => {
  document.getElementById('paneMessage')!.textContent = String(e);
};
(document.getElementById('dockPane') as HTMLButtonElement).onclick = () =>
  void window.flowgate.paneControl(kind, 'dock').catch(message);
(document.getElementById('closePane') as HTMLButtonElement).onclick = () =>
  void window.flowgate.paneControl(kind, 'close').catch(message);
const units = document.getElementById('paneUnits') as HTMLSelectElement,
  source = document.getElementById('paneSource') as HTMLSelectElement;
for (const u of DISPLAY_UNITS) units.add(new Option(u, u));
units.onchange = () =>
  void window.flowgate
    .paneUpdate({ unit: units.value as PaneFrame['presentation']['unit'] })
    .catch(message);
source.onchange = () =>
  void window.flowgate.paneUpdate({ source: source.value as 'tcp' | 'udp' }).catch(message);
const content = document.getElementById('paneContent')!;
let updateInspector: ReturnType<typeof setupInspectorTabs>;
let frame: PaneFrame | undefined,
  graph: TrafficGraph | undefined,
  policy: ActivityPolicy | undefined;
if (kind === 'chart') {
  const windowSelect = document.createElement('select');
  windowSelect.id = 'paneWindow';
  windowSelect.setAttribute('aria-label', 'History window');
  for (const n of [60, 300, 600]) windowSelect.add(new Option(n / 60 + ' min', String(n)));
  document.querySelector('.pane-presentation')!.append(windowSelect);
  windowSelect.onchange = () =>
    void window.flowgate
      .paneUpdate({ chart: { seconds: Number(windowSelect.value), end: undefined, paused: false } })
      .catch(message);
  graph = new TrafficGraph(
    content,
    {
      change: (chart) => void window.flowgate.paneUpdate({ chart }).catch(message),
      source: (source) => void window.flowgate.paneUpdate({ source }).catch(message),
    },
    root.querySelector<HTMLElement>('.detached-heading')!,
  );
} else {
  content.innerHTML =
    '<h3 id="selectedName"></h3><div id="selectedExecutable"></div><div class="info-scroll"><h3 class="info-section-title">Properties</h3><dl id="info"></dl><section id="infoRules"></section></div>';
  setupRuleEditor(document.getElementById('dockPane')!);
  updateInspector = setupInspectorTabs(document.getElementById('info')!);
  const delegate = (action: PolicyEntry) => {
    if (!frame) return;
    void window.flowgate
      .paneRule({
        ...action,
        selection: frame.presentation.selection,
        generation: frame.presentation.generation,
      })
      .then(() => message('Opened in Activity — review and act there.'))
      .catch(message);
  };
  policy = new ActivityPolicy(document.getElementById('infoRules')!, delegate);
}
let signature = '';
function consume(next: PaneFrame) {
  if (
    frame &&
    (next.presentation.revision < frame.presentation.revision ||
      !acceptsPublication(frame.state, next.state))
  )
    return;
  if (frame?.state.observation.context !== next.state.observation.context ||
      (frame?.state.observation.activity && !next.state.observation.activity)) graph?.clear();
  frame = next;
  if (kind === 'info') {
    refreshUpload(next.state);
    updateRuleEditor(next.state);
  }
  const p = next.presentation,
    s = next.state,
    r = p.row;
  document.getElementById('paneEnforcement')!.textContent = stateProtection(s);
  units.value = p.unit;
  source.value = p.source;
  if (graph) {
    if (!r) {
      graph.clear();
      return;
    }
    const windows = document.getElementById('paneWindow') as HTMLSelectElement;
    for (const option of [...windows.options]) if (option.dataset.zoom) option.remove();
    if (![60, 300, 600].includes(p.chart.seconds)) {
      const option = new Option(Math.round(p.chart.seconds) + ' s (zoom)', String(p.chart.seconds));
      option.dataset.zoom = 'true';
      windows.add(option);
    }
    windows.value = String(p.chart.seconds);
    graph.setUnit(p.unit);
    graph.setSource(p.source);
    graph.setPresentation(p.chart);
    void graph.update(
      p.selection,
      `${s.observation.generation}:${s.observation.activity?.sequence}:${s.observation.connected}`,
    );
    return;
  }
  const fields: [string, string][] = [];
  if (r) {
    fields.push(...activityRuntimeFields(r, s.observation.activity?.processes));
    if (r.kind !== 'application') fields.push(['Name', r.kind === 'process' ? r.process?.application.name || r.label : r.label]);
    if (r.process)
      fields.push(
        ['User', accountLabel(r.process.uid)],
        ...(r.kind === 'process' || r.kind === 'socket'
          ? [['Process', `${r.process.pid} · start ${r.process.start_ticks}`] as [string, string]]
          : []),
        [
          'Application identity',
          `${r.process.application.key}\n${r.process.application.revision}`,
        ],
      );
    if (r.process?.application.executable_status === 'deleted' || r.process?.executable.endsWith(' (deleted)'))
      fields.push(['Executable status', 'Replaced/deleted running image. Installed icon/name are display metadata only.']);
    fields.push(['Visible sockets', r.applicationZone?'—':String(r.rows.length)]);
    if(r.applicationZone){
      fields.push(['Scope',zoneLabel(r.applicationZone.zone)+' · '+r.applicationZone.model],['Measurement','Zone-attributed measurements are unavailable; parent lifetime counters are not relabelled.']);
    }
    const count = sum(r.rows, 'uploaded', p.source);
    fields.push([
      'Coverage',
      `${count.known}/${count.count} supported ${p.source.toUpperCase()} sockets`,
    ]);
    if (r.socket)
      fields.push(
        ['Local endpoint', r.socket.socket.local],
        ['Remote endpoint', r.socket.socket.remote],
        ['Initiation', initiationPresentation(r.socket).title],
        ['Ownership', r.socket.ownership],
        [
          'Network zone',
          scopeZoneText(r.socket.network_scope),
        ],
        ['Measurements', trafficDetails(r.socket.traffic)],
      );
    if (r.kind === 'network')
      fields.push([
        'Coverage',
        'Classification unavailable. No configured network-zone attribution; totals are unknown, not zero. Not a firewall target.',
      ]);
    if (!r.rows.length && r.process && !r.applicationZone)
      fields.push(['Observation', 'Process observed. No sockets listed.']);
  } else if (p.retainedLabel) {
    fields.push(['Last seen', p.retainedLabel], ['Observation', s.observation.activity?.complete
      ? 'No longer listed. Actions unavailable.' : 'Not in this partial list. The item may still be active.']);
  } else fields.push(['Selection', s.observation.activity
    ? 'Select an application, process or connection in Activity.' : s.observation.message]);
  const stamp = JSON.stringify([p.selection, p.generation, fields, r?.label, r?.presentationLabel, r?.process?.application.display_name, r?.process?.executable]);
  if (stamp !== signature) {
    signature = stamp;
    const title = document.getElementById('selectedName')!;
    title.textContent =
      r?.kind === 'application'
        ? (r.applicationZone ? r.label : r.process?.application.display_name || r.presentationLabel || r.label)
        : r?.kind === 'process'
          ? `Process ${r.pid}`
          : r?.kind === 'socket'
            ? 'Connection'
            : r?.label || 'FlowGate Activity';
    const appDisplay = r?.process?.application || r?.displayApplication;
    const executable =
      appDisplay?.display_executable ||
      (r?.process?.executable || r?.displayApplication?.executable || '').replace(
        / \(deleted\)$/,
        '',
      );
    document.getElementById('selectedExecutable')!.textContent = executable;
    const dl = document.createElement('dl');
    for (const [k, v] of fields) dl.append(el('dt', k), el('dd', v));
    updateInspector(dl, JSON.stringify([p.selection, p.generation]));
    const app =
      r && (!r.socket || r.socket.owners.length === 1)
        ? r.displayApplication || r.process?.application
        : undefined;
    if (app) {
      const key = JSON.stringify([app.key, app.revision, app.executable]);
      void window.flowgate
        .applicationMetadata([key])
        .then((icons) => {
          if (signature !== stamp) return;
          const metadata = icons[key];
          const url = metadata.icon;
          if (metadata.name && r?.kind === 'application' && !r.applicationZone) {
            title.textContent = metadata.name;
          } else if (metadata.name && r?.kind === 'process') {
            const value = document.querySelector('#info dd');
            if (value) value.textContent = metadata.name;
          }
          if (url) {
            const img = document.createElement('img');
            img.src = url;
            img.alt = '';
            img.width = img.height = 16;
            title.prepend(img);
          }
        })
        .catch(() => {});
    }
  }
  policy?.update(r, s);
}
window.addEventListener('flowgate-account-name', () => { if (frame) consume(frame); });
window.flowgate.onPaneFrame(frame => { if ('state' in frame) consume(frame); });
if(kind === "info") window.setInterval(()=>{if(frame && !document.hidden)refreshUpload(frame.state);},400);
void window.flowgate.paneSnapshot().then(consume).catch(message);
