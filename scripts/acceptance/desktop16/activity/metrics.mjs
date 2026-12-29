// Stage-level read probes installed in an isolated CDP context against synthetic data.
export function instrument() {
  const track = (window.qaState = {
    shifts: 0,
    long: 0,
    maxLong: 0,
    rafGap: 0,
    adds: 0,
    removes: 0,
    changes: 0,
  });
  let previous = performance.now();
  function frame() {
    const now = performance.now();
    track.rafGap = Math.max(track.rafGap, now - previous);
    previous = now;
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
  for (const type of ['layout-shift', 'longtask'])
    if (PerformanceObserver.supportedEntryTypes.includes(type))
      new PerformanceObserver((list) => {
        for (const entry of list.getEntries()) {
          if (type === 'layout-shift') track.shifts += entry.value;
          else {
            track.long++;
            track.maxLong = Math.max(track.maxLong, entry.duration);
          }
        }
      }).observe({ type });
  new MutationObserver((changes) => {
    for (const entry of changes) {
      track.adds += entry.addedNodes.length;
      track.removes += entry.removedNodes.length;
    }
  }).observe(document.querySelector('#rows'), { childList: true });
  new MutationObserver(() => {
    track.changes++;
    track.summaryAt = performance.timeOrigin + performance.now();
  }).observe(document.querySelector('#activitySummary'), { attributes: true, attributeFilter: ['title'] });
}
export function readFrame({ targets, reset }) {
  const q = (s) => document.querySelector(s),
    rows = [...document.querySelectorAll('#rows tr[data-id]')];
  const body = q('#tree').parentElement,
    scroll = body.scrollTop;
  // Sticky column cells remain pinned even when the header row itself scrolls away.
  const rect = body.getBoundingClientRect();
  const top = Math.max(
    rect.top + q('#headers').offsetHeight,
    q('#headers th').getBoundingClientRect().bottom,
  );
  const bottom = rect.bottom;
  if (top < rect.top || top >= rect.bottom || bottom - top > body.clientHeight + 1)
    throw Error('Invalid Activity viewport geometry');
  const position = (r) => (r ? Math.round(r.getBoundingClientRect().top) : null);
  const index = new Map(rows.map((n) => [n.dataset.id, n]));
  const label = (e) =>
    [e?.id || e?.tagName, e?.closest('tr')?.dataset.id, e?.className].filter(Boolean).join(':');
  const selected = q('#rows tr[aria-selected="true"]');
  const prior = !reset && window.qaPrior;
  const all = [...index.keys()];
  const fields = {
    app: (k) => k.startsWith('app:'),
    proc: (k) => k.startsWith('process:'),
    socket: (k) => k.startsWith('socket-'),
  };
  const counts = {};
  for (const [category, accept] of Object.entries(fields)) {
    const ids = all.filter(accept),
      old = prior ? [...prior.index.keys()].filter(accept) : [];
    const same = ids.filter((k) => prior && prior.index.has(k)),
      kept = old.filter((k) => index.has(k));
    counts[category] = {
      size: ids.length,
      joined: prior ? ids.length - same.length : 0,
      left: old.length - kept.length,
      surviving: same.length,
      replaced: same.filter((k) => prior.index.get(k) !== index.get(k)).length,
      rankChanged: same.filter((k, i) => kept[i] !== k).length,
    };
  }
  const expanded = rows.filter((r) => r.ariaExpanded === 'true').map((r) => r.dataset.id);
  const title = q('#selectedName')?.innerText;
  const headers = [...document.querySelectorAll('#headers th')].map((e) =>
    Math.round(e.getBoundingClientRect().width),
  );
  const fixed = rows.filter((r) => r.matches('.row-selected,[aria-selected="true"]')).length;
  const current = [];
  for (const r of rows) {
    const y = r.getBoundingClientRect().top;
    if (y >= bottom) break;
    if (y >= top) current.push([r.dataset.id, Math.round(y)]);
  }
  const firstInView = current.length ? index.get(current[0][0]) : null;
  const kept = prior && prior.current.find(([id]) => index.has(id));
  const live =
    prior && prior.current.find(([id]) => index.has(id) && !index.get(id).hasAttribute('data-retained'));
  const oldAnchor = prior && index.get(prior.anchor);
  const result = {
    counts,
    fixed,
    viewportAnchor: firstInView?.dataset.id,
    viewportTop: top,
    keptVisibleDelta: kept ? position(index.get(kept[0])) - kept[1] : null,
    keptLiveDelta: live ? position(index.get(live[0])) - live[1] : null,
    anchorDelta: oldAnchor ? position(oldAnchor) - prior.anchorY : null,
    unstyled: q('#rows').childElementCount - rows.length,
    rows: rows.length,
    duplicates: rows.length - index.size,
    scroll,
    expandedCount: expanded.length,
    selected: selected?.dataset.id || null,
    title,
    focusControl: label(document.activeElement),
    headers,
    visibleHeight: bottom - top,
    inspectorHidden: q('#activityDetails').hidden,
    changedWidths: !!prior && JSON.stringify(headers) !== JSON.stringify(prior.headers),
    expansionLost: prior ? prior.expanded.filter((k) => index.has(k) && !expanded.includes(k)) : [],
    stableApps: all.filter((k) => k?.startsWith('app:')),
    summary: q('#activitySummary').innerText,
    retained: rows.filter((n) => n.hasAttribute('data-retained')).length,
    unsafeRetained: rows.filter(
      (n) =>
        n.hasAttribute('data-retained') &&
        (n.getAttribute('aria-disabled') !== 'true' ||
          n.querySelector('button,[tabindex],a,.rate-value,.rule-status')),
    ).length,
    wallAt: performance.timeOrigin + performance.now(),
    ...window.qaState,
  };
  for (const [key, id] of Object.entries(targets)) {
    const r = index.get(id),
      y = position(r);
    result[key] = {
      index: all.indexOf(id),
      y,
      inView: y !== null && y >= top - 1 && y < bottom,
      live: !!r && !r.hasAttribute('data-retained'),
      retained: !!r && r.hasAttribute('data-retained'),
      expanded: r?.ariaExpanded ?? null,
      rate: r?.querySelector('.rate-value')?.innerText ?? null,
      sameNode: !!prior && !!r && prior.index.get(id) === r,
    };
  }
  for (const k in window.qaState) window.qaState[k] = 0;
  window.qaPrior = {
    index,
    headers,
    expanded,
    current,
    anchor: firstInView?.dataset.id,
    anchorY: position(firstInView),
  };
  return result;
}
export function changes(a, b) {
  return {
    selectionReset: a.selected !== b.selected,
    lostFocus: a.focusControl !== b.focusControl,
    inspectorChanged: a.title !== b.title || a.inspectorHidden !== b.inspectorHidden,
    anchorShift: Number.isFinite(a.game.y) && Number.isFinite(b.game.y) ? b.game.y - a.game.y : null,
    scrollDelta: b.scroll - a.scroll,
    anchorLost: a.game.inView && !b.game.inView,
    focusLost: a.focus?.inView && !b.focus?.inView,
  };
}
