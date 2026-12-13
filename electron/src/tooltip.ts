export function setupTooltips() {
  const tooltip = document.createElement('div');
  tooltip.id = 'flowgateTooltip';
  tooltip.className = 'ui-readout';
  tooltip.setAttribute('popover', 'manual');
  tooltip.setAttribute('role', 'tooltip');
  document.body.append(tooltip);
  let anchor: HTMLElement | undefined;
  let title = '';
  let keyboard: { at: number; left: number; top: number } | undefined;
  let previousMotion: { id: number; left: number; top: number } | undefined;
  let pendingHover: PointerEvent | undefined;
  let resized = false;
  let point: { x: number; y: number } | undefined;

  function position() {
    if (!anchor) return;
    const bounds = anchor.getBoundingClientRect();
    tooltip.style.maxHeight = '';
    const { width, height } = tooltip.getBoundingClientRect();
    const x = point ? point.x + 12 : bounds.left;
    const below = point ? point.y + 16 : bounds.bottom + 6;
    const above = (point ? point.y - 10 : bounds.top - 6) - height;
    tooltip.style.left = Math.max(8, Math.min(x, innerWidth - width - 8)) + 'px';
    let top = Math.max(8, Math.min(below + height + 8 <= innerHeight ? below : above, innerHeight - height - 8));
    // Keep decision labels and both endpoint values readable during native
    // keyboard focus or hover. The footer can wrap on a short or scaled screen.
    const shell = anchor.closest('.prompt-shell');
    if (shell) {
      const protectedRows = [...shell.querySelectorAll('footer, #decisionActions')]
        .map(row => row.getBoundingClientRect())
        .filter(row => row.height > 0 && row.bottom > 0 && row.top < innerHeight);
      const boundary = Math.min(innerHeight, ...protectedRows.map(row => Math.max(0, row.top)));
      if (top + height + 4 > boundary) {
        tooltip.style.maxHeight = Math.max(0, boundary - 12) + 'px';
        top = Math.max(8, boundary - tooltip.getBoundingClientRect().height - 4);
      }
    }
    tooltip.style.top = top + 'px';
  }

  const watchTitle = new MutationObserver(() => {
    const next = anchor?.getAttribute('title');
    if (!next?.trim()) return hide(false);
    if (point) {
      anchor!.title = '';
      watchTitle.takeRecords();
    }
    if (next === title) return;
    title = next;
    tooltip.textContent = title;
    position();
  });
  const watchAnchor = new MutationObserver(() => { if (anchor && !anchor.isConnected) hide(); });

  function hide(restoreTitle = true) {
    if (!anchor) return;
    watchTitle.disconnect();
    watchAnchor.disconnect();
    if (restoreTitle && point && anchor.getAttribute('title') === '') anchor.title = title;
    const description = (anchor.getAttribute('aria-describedby') || '')
      .split(/\s+/).filter((id) => id && id !== tooltip.id).join(' ');
    if (description) anchor.setAttribute('aria-describedby', description);
    else anchor.removeAttribute('aria-describedby');
    anchor = undefined;
    keyboard = undefined;
    pendingHover = undefined;
    tooltip.hidePopover();
  }

  function show(target: EventTarget | null, pointer?: typeof point) {
    const next = target instanceof Element ? target.closest('[title]') : null;
    if (next === anchor && Boolean(pointer) === Boolean(point)) return;
    hide();
    if (!(next instanceof HTMLElement) || !next.title.trim()) return;
    anchor = next;
    title = next.title;
    point = pointer;
    tooltip.textContent = title;
    if (point) next.title = '';
    next.setAttribute('aria-describedby', [next.getAttribute('aria-describedby'), tooltip.id].filter(Boolean).join(' '));
    watchTitle.observe(next, { attributes: true, attributeFilter: ['title'] });
    watchAnchor.observe(document.body, { childList: true, subtree: true });
    tooltip.showPopover();
    position();
  }

  function hover(event: PointerEvent) {
    if (event.pointerType !== 'touch') show(event.target, { x: event.clientX, y: event.clientY });
  }
  // Tiling can rebase a stationary pointer from another surface while both
  // windows still report origin (0, 0). Only discount the resize sample if
  // its movement could not have started inside the current viewport.
  function startedOutside(event: PointerEvent) {
    const x = event.clientX - event.movementX;
    const y = event.clientY - event.movementY;
    return x < 0 || y < 0 || x >= innerWidth || y >= innerHeight;
  }
  // Opening a menu or expanding a row can move content under a stationary
  // pointer. Keep keyboard help until the user actually moves the pointer.
  document.addEventListener('pointerover', (event) => {
    if (!anchor || point) hover(event);
  });
  document.addEventListener('pointermove', (event) => {
    if (event.pointerType === 'touch') return;
    // The window can move before focus and the corresponding pointer update
    // arrive afterwards. Compare with the last sample from this pointer as
    // well as the window position at focus. A crossing alone is not a sample.
    const left = window.screenX, top = window.screenY;
    const previous = previousMotion;
    previousMotion = { id: event.pointerId, left, top };
    const changedSize = resized;
    resized = false;
    if (!keyboard) return;
    const moved = keyboard.left !== left || keyboard.top !== top ||
      (previous && previous.id === event.pointerId && (previous.left !== left || previous.top !== top));
    keyboard.left = left;
    keyboard.top = top;
    if (moved || event.timeStamp < keyboard.at || !(event.movementX || event.movementY) ||
        (changedSize && startedOutside(event))) return;
    // A compositor can enter and leave a surface without physical motion.
    // Chromium reports a move between them, even at a fixed window origin.
    // Let the pointer take over only if it stays until the next paint.
    if (!pendingHover) requestAnimationFrame(() => {
      const motion = pendingHover;
      pendingHover = undefined;
      if (keyboard && motion && motion.timeStamp >= keyboard.at &&
          motion.target instanceof Element && motion.target.isConnected) hover(motion);
    });
    pendingHover = event;
  });
  document.addEventListener('pointerout', (event) => {
    if (pendingHover?.pointerId === event.pointerId) pendingHover = undefined;
    if (point && anchor && (!(event.relatedTarget instanceof Node) || !anchor.contains(event.relatedTarget)))
      hide();
  });
  document.addEventListener('focusin', (event) => {
    if (event.target instanceof HTMLElement && event.target.matches(':focus-visible')) {
      show(event.target);
      if (anchor && !point) keyboard = { at: event.timeStamp, left: window.screenX, top: window.screenY };
    }
  });
  document.addEventListener('focusout', () => { if (!point) hide(); });
  document.addEventListener('pointerdown', () => hide(), true);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') hide();
    else if (keyboard) keyboard.at = Math.max(keyboard.at, event.timeStamp);
  });
  document.addEventListener('wheel', () => hide(), { capture: true, passive: true });
  // The final window size or a panel scroll can arrive after Tab has
  // focused an action. Reposition help only if the action is still visible.
  function onLayoutChange() {
    if (anchor && !point && anchor.matches(':focus-visible')) {
      const { left, top, width, height } = anchor.getBoundingClientRect();
      const hit = document.elementFromPoint(left + width / 2, top + height / 2);
      if (anchor.contains(hit)) return position();
    }
    hide();
  }
  document.addEventListener('scroll', onLayoutChange, true);
  window.addEventListener('resize', () => {
    resized = true;
    if (pendingHover && startedOutside(pendingHover)) pendingHover = undefined;
    onLayoutChange();
  });
  window.addEventListener('blur', () => hide());
}
