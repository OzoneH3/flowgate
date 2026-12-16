// Replay the same validation and clocks as the Electron main process.
// Build the Electron test entries first. No lab socket or renderer access.
import api from '../../electron/dist/test/temporary-udp.cjs';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const { defaults, display, previewRemaining, parseTemporaryUDP, disclosure, availability } = api;

export function loadStates(desktop = false) {
  const file = new URL(desktop
    ? '../../electron/test/fixtures/temporary-udp-desktop-v1.json'
    : '../../electron/test/fixtures/temporary-udp-v1.json', import.meta.url);
  const frames = JSON.parse(readFileSync(file, 'utf8'));
  return Object.fromEntries(Object.entries(frames).map(([name, value]) => [name, parseTemporaryUDP(value)]));
}

// The selected link must come from the authoritative current inventory.
// Do not forward the entire snapshot or supply any implied consent.
export function stamp(state, selected) {
  const s = parseTemporaryUDP(state);
  if (!s.available || !s.attachments.some(a =>
      a.interface === selected.interface && a.attachment === selected.attachment)) {
    throw new Error('Refresh temporary UDP attachments');
  }
  const { session, revision, at_ns } = s;
  return { session, revision, at_ns, interface: selected.interface, attachment: selected.attachment };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  for (const [name, state] of Object.entries(loadStates())) {
    const view = display(state, 0);
    console.log(JSON.stringify({name, state: state.state, reason: state.reason, view}));
  }
}
