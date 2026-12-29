import { ipcRenderer } from 'electron';
import type { Bridge, ClientState, Decision } from './protocol';

// The main window and permission card share the same request operations.
export const requestBridge = {
  accountName: (uid) => ipcRenderer.invoke('account:name', uid),
  openFutureApplicationRule: (value) => ipcRenderer.invoke('request:future-application', value),
  applicationMetadata: (keys: unknown) => ipcRenderer.invoke('application:metadata', keys),
  applicationIcons: (keys) => ipcRenderer.invoke('application:icons', keys),
  snapshot: () => ipcRenderer.invoke('snapshot'),
  subscribe: (fn) => {
    const listener = (_event: unknown, state: ClientState) => fn(state);
    ipcRenderer.on('state', listener);
    return () => ipcRenderer.removeListener('state', listener);
  },
  onClock: (fn) => {
    const listener = (
      _e: unknown,
      clock: import('./state-clock').StateClock,
    ) => fn(clock);
    ipcRenderer.on('state:clock', listener);
    return () => ipcRenderer.removeListener('state:clock', listener);
  },
  decide: (d: Decision) => ipcRenderer.invoke('decide', d),
  decidePair: (d) => ipcRenderer.invoke('decide-pair', d),
  blockGroupOnce: (d) => ipcRenderer.invoke('block-group-once', d),
  scopedTemporaryPreview: (d) => ipcRenderer.invoke('scoped-temporary:preview', d),
  scopedTemporary: (d) => ipcRenderer.invoke('scoped-temporary:confirm', d),
  openTemporaryPermissions: (generation) => ipcRenderer.invoke('scoped-temporary:open', generation),
  processSessionPreview: (d) => ipcRenderer.invoke('process-session:preview', d),
  processSession: (d) => ipcRenderer.invoke('process-session:confirm', d),
  decisionPreview: (d) => ipcRenderer.invoke('decision:preview', d),
  decisionReconcile: (d) => ipcRenderer.invoke('decision:reconcile', d),
  requestRulePreview: (d) => ipcRenderer.invoke('request-rule:preview', d),
  requestRuleSave: (d) => ipcRenderer.invoke('request-rule:save', d),
  requestForAWhile: (d) => ipcRenderer.invoke('request:for-a-while', d),
  promptLayout: (value) => ipcRenderer.invoke('prompt:layout', value),
  dismissPrompt: (next) => ipcRenderer.invoke('prompt:dismiss', next),
} satisfies Partial<Bridge>;
