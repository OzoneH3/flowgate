import type { BlockGroupChoice } from './block-group';

export function sameChoice(a?: BlockGroupChoice, b?: BlockGroupChoice) {
  if (!a || !b) return a === b;
  return a.generation === b.generation && a.id === b.id && a.block_group === b.block_group &&
    a.ids.length === b.ids.length && a.ids.every(id => b.ids.includes(id));
}

// Keep the labelled, one-click group action in its original slot. The adjacent
// disclosure never decides anything. Both choices use the card's press guards.
export function blockSplit(primary: HTMLButtonElement) {
  const slot = document.createElement('span');
  slot.className = 'blockSplit';
  primary.replaceWith(slot);
  const button = (id: string, label: string) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'block';
    b.id = id;
    b.textContent = label;
    return b;
  };
  const trigger = button('blockChoices', '▾');
  trigger.className = '';
  trigger.hidden = true;
  trigger.setAttribute('aria-label', 'Block options');
  trigger.setAttribute('aria-haspopup', 'dialog');
  trigger.setAttribute('aria-controls', 'blockOptions');
  trigger.setAttribute('aria-expanded', 'false');
  const dialog = document.createElement('dialog');
  dialog.id = 'blockOptions';
  dialog.setAttribute('aria-label', 'Block options');
  dialog.setAttribute('closedby', 'any');
  const one = button('blockOne', 'Block once');
  const group = button('blockMatching', '');
  dialog.append(one, group);
  slot.append(primary, trigger, dialog);

  let offer: BlockGroupChoice | undefined;
  let reviewed: BlockGroupChoice | undefined;
  function close() {
    if (!reviewed && !dialog.open) return;
    reviewed = undefined;
    trigger.setAttribute('aria-expanded', 'false');
    if (dialog.open) dialog.close();
  }
  function open() {
    if (!offer || trigger.hidden || trigger.disabled || primary.disabled || !primary.isConnected || dialog.open) return;
    reviewed = offer;
    trigger.setAttribute('aria-expanded', 'true');
    dialog.showModal();
    one.focus({ preventScroll: true });
    const anchor = trigger.getBoundingClientRect();
    const top = anchor.top - dialog.offsetHeight - 4;
    dialog.style.left = Math.max(4, anchor.right - dialog.offsetWidth) + 'px';
    dialog.style.top = (top >= 4 ? top : Math.min(anchor.bottom + 4, innerHeight - dialog.offsetHeight - 4)) + 'px';
  }
  trigger.onclick = open;
  dialog.onclose = () => { if (!dialog.open) close(); };
  for (const b of [primary, trigger]) b.addEventListener('keydown', event => {
    if (event.key !== 'ArrowDown' || !offer) return;
    event.preventDefault();
    if (!event.repeat) open();
  });
  dialog.onkeydown = event => {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      close();
    } else if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
      event.preventDefault();
      const first = event.key === 'Home' || (event.key !== 'End' && document.activeElement === group);
      (first ? one : group).focus();
    }
  };
  return {
    one, group, close,
    update(next?: BlockGroupChoice) {
      if (reviewed && (!sameChoice(reviewed, next) || primary.disabled || primary.hidden)) close();
      if (!sameChoice(offer, next)) {
        offer = next;
        trigger.hidden = !offer;
        if (offer) {
          group.textContent = 'Block ' + offer.ids.length + ' once';
          trigger.title = 'Block just this request or all ' + offer.ids.length + ' matching requests';
        }
      }
      const disabled = !offer || primary.disabled || !!primary.hidden;
      if (trigger.disabled !== disabled) trigger.disabled = one.disabled = group.disabled = disabled;
    },
    accept(choice?: BlockGroupChoice) {
      const valid = dialog.open && !!reviewed && sameChoice(reviewed, choice);
      close();
      return valid;
    },
  };
}
