// These labels contain plain text only. Replacing the child on each clock or
// metric sample can make Chromium recalculate styles across the Activity tree.
export function setLiveText(element: Element, value: string) {
  const child = element.firstChild;
  if (child?.nodeType === 3 && !child.nextSibling && value) {
    if (child.nodeValue !== value) child.nodeValue = value;
  } else if (element.textContent !== value) {
    element.textContent = value;
  }
}
