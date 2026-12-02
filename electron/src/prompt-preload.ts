import { contextBridge, ipcRenderer } from 'electron';
import { requestBridge } from './request-bridge';
import type { Preferences } from './protocol';

contextBridge.exposeInMainWorld('flowgate', Object.freeze({
  ...requestBridge,
  preferences: (value?: Pick<Preferences, 'forAWhileSeconds'>) => ipcRenderer.invoke('prompt:preferences', value),
}));
