import type { Row } from './model';
import { hasObservedConnection } from './model';
import { appFastPathDetails, statusIconMarkup } from './fast-path';

export function updateConnectionStatus(slot: HTMLElement, row: Row) {
  const details = appFastPathDetails(row.rows);
  const application = row.kind === 'application' && !row.applicationZone;
  const mode = application && (details?.state === 'in-use' || details?.state === 'idle')
    ? details.state : hasObservedConnection(row) ? 'on' : 'off';
  if (slot.dataset.statusShape !== mode) {
    slot.innerHTML = statusIconMarkup(mode);
    slot.dataset.statusShape = mode;
    slot.className = 'connection-status-slot ' + mode;
  }
  const detail=details?.title||'Connected-peer observation; no UDP fast-path evidence.';
  const title=mode==='in-use'?'Recent UDP fast-path activity'
    :mode==='idle'?'UDP fast grant, idle'
    :details?.state==='normal'?'UDP uses normal checking'
    :details?.state==='unsupported'?'UDP fast path unsupported'
    :details?.state==='unknown'?'UDP fast-path status unknown'
    :mode==='on'?'Connected peer observed':'No connected peer observed';
  if (slot.title !== title) slot.title = title;
  if (application && slot.getAttribute('aria-label') !== 'Open Info: ' + detail)
    slot.setAttribute('aria-label', 'Open Info: ' + detail);
}

