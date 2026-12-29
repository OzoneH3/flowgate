import { contextBridge, ipcRenderer } from 'electron';
import type { Bridge } from './protocol';
import { requestBridge } from './request-bridge';
const api: Bridge = {
  ...requestBridge,
  revokeScopedTemporary: (d) => ipcRenderer.invoke('scoped-temporary:revoke', d),
  onTemporaryPermissions: (fn) => {
    const listener = () => fn();
    ipcRenderer.on('scoped-temporary:manage', listener);
    return () => ipcRenderer.removeListener('scoped-temporary:manage', listener);
  },
  revokeProcessSession: (d) => ipcRenderer.invoke('process-session:revoke', d),
  temporaryUDP: (intent) => ipcRenderer.invoke('udp:action', intent),
  onTemporaryUDP: (update) => { ipcRenderer.on('udp:frame', (_event, frame) => update(frame)); },
  uploadStatus: () => ipcRenderer.invoke("upload:status"),
  uploadConfigure: (v) => ipcRenderer.invoke("upload:configure", v),
  hostIdentity: () => ipcRenderer.invoke('host:identity'),
  guiBuild: () => ipcRenderer.invoke('app:build'),
  zoneMigrationState: () => ipcRenderer.invoke('zone-migration:state'),
  zoneMigrationPreview: (target) => ipcRenderer.invoke('zone-migration:preview', target),
  zoneMigrationConfirm: (token) => ipcRenderer.invoke('zone-migration:confirm', token),
  zoneMigrationReconcile: () => ipcRenderer.invoke('zone-migration:reconcile'),
  essentialState: () => ipcRenderer.invoke('essential:state'),
  essential: (action, value) => ipcRenderer.invoke('essential:action', action, value),
  paneSnapshot: () => ipcRenderer.invoke('pane:snapshot'),
  paneUpdate: (value) => ipcRenderer.invoke('pane:update', value),
  paneControl: (kind, action) => ipcRenderer.invoke('pane:control', kind, action),
  paneRule: (action) => ipcRenderer.invoke('pane:rule', action),
  onPaneFrame: (fn) => {
    const listener = (_e: unknown, frame: import('./pane-model').PaneUpdate) => fn(frame);
    ipcRenderer.on('pane:frame', listener);
    return () => ipcRenderer.removeListener('pane:frame', listener);
  },
  onPaneRule: (fn) => {
    const listener = (_e: unknown, action: import('./pane-model').PaneRuleAction) => fn(action);
    ipcRenderer.on('pane:rule-open', listener);
    return () => ipcRenderer.removeListener('pane:rule-open', listener);
  },
  onFutureApplicationRule: (fn) => {
    const listener = (_e: unknown, source: import('./protocol').ObservedSource) => fn(source);
    ipcRenderer.on('request:future-application-open', listener);
    return () => ipcRenderer.removeListener('request:future-application-open', listener);
  },
  ruleContext: () => ipcRenderer.invoke('rule:context'),
  graph: (value) => ipcRenderer.invoke('graph', value),
  backgroundStatus: () => ipcRenderer.invoke('background:status'),
  onBackgroundStatusChanged: (fn) => {
    const listener = () => fn();
    ipcRenderer.on('background:changed', listener);
    return () => ipcRenderer.removeListener('background:changed', listener);
  },
  quit: () => ipcRenderer.invoke('app:quit'),
  onNavigate: (fn) => {
    const listener = (_e: unknown, value: { tab: 'requests'; message: string }) => fn(value);
    ipcRenderer.on('navigate', listener);
    return () => ipcRenderer.removeListener('navigate', listener);
  },
  extended: (a) => ipcRenderer.invoke('extended:action', a),
  extendedState: () => ipcRenderer.invoke('extended:state'),
  endpointPreview: (v) => ipcRenderer.invoke('endpoint:preview', v),
  endpointSave: (v) => ipcRenderer.invoke('endpoint:save', v),
  endpointReconcile: (v) => ipcRenderer.invoke('endpoint:reconcile', v),
  ruleDraft: (v) => ipcRenderer.invoke('rule:draft', v),
  rulePreview: (v) => ipcRenderer.invoke('rule:preview', v),
  ruleSave: (v) => ipcRenderer.invoke('rule:save', v),
  ruleReconcile: (v) => ipcRenderer.invoke('rule:reconcile', v),
  ruleDelete: (v) => ipcRenderer.invoke('rule:delete', v),
  applicationRuleDelete: (v) => ipcRenderer.invoke('rule:delete-application', v),
  evaluation: (a, p) => ipcRenderer.invoke('evaluation:action', a, p),
  protection: (a, t) => ipcRenderer.invoke('protection:action', a, t),
  protectionState: () => ipcRenderer.invoke('protection:state'),
  evaluationState: () => ipcRenderer.invoke('evaluation:state'),
  preferences: (v) => ipcRenderer.invoke('preferences', v),
  openPrompt: (id: string) => ipcRenderer.invoke('prompt:open', id),
  decisionLog: () => ipcRenderer.invoke('log:state'),
  onDecisionLogAccessReset: (fn) => ipcRenderer.on('log:access-reset', (_event, revision: number) => fn(revision)),
  observedUsage: () => ipcRenderer.invoke('usage:read'),
  analyzeConnections: (mode) => ipcRenderer.invoke('activity:analyze-connections', mode),
  connectionChecks: (v) => ipcRenderer.invoke('connection-checks',v),
  decisionTimeout: (edit) => ipcRenderer.invoke('decision-timeout', edit),
  usageHistory: (q) => ipcRenderer.invoke('history:read', q),
  usageHistoryConfigure: (o) => ipcRenderer.invoke('history:configure', o),
  decisionLogVisible: (v) => ipcRenderer.invoke('log:visible', v),
  decisionLogFilter: (v) => ipcRenderer.invoke('log:filter', v),
  decisionLogOlder: () => ipcRenderer.invoke('log:older'),
  decisionLogLive: (v) => ipcRenderer.invoke('log:live', v),
  decisionLogOutcome: (id) => ipcRenderer.invoke('log:outcome', id),
  decisionLogDetail: (id) => ipcRenderer.invoke('log:detail', id),
  decisionLogCopy: (id, endpoint, outcomeOf) =>
    ipcRenderer.invoke('log:copy', { id, endpoint, outcomeOf }),
};
contextBridge.exposeInMainWorld('flowgate', Object.freeze(api));
