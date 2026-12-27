// Replace an invalidated row before the ordering pass. Keeping its old node in
// the parent offsets every later sibling and turns one change into a full move.
export function replaceKeyedRow(previous: Pick<ChildNode, 'replaceWith'> | undefined, next: Node) {
  previous?.replaceWith(next);
}

// Pointer and arrow-key navigation change selection without sorting or
// rebuilding the tree. Either side may be missing after a filter change.
export function selectKeyedRow(
  rows: ReadonlyMap<string, { node: HTMLTableRowElement }>,
  previous: string,
  next: string,
) {
  if (previous !== next) {
    rows.get(previous)?.node.setAttribute('aria-selected', 'false');
    rows.get(next)?.node.setAttribute('aria-selected', 'true');
  }
  return next;
}
