// Passive tracking only in the private virtual display. Wayland activation and
// geometry reports in BrowserWindow may lag compositor state.
function record(event, w) {
  if (!w || !w.normalWindow) return;
  const g = w.frameGeometry;
  print(
    'POPUP_AUDIT',
    JSON.stringify({
      event,
      at: Date.now(),
      id: String(w.internalId),
      title: w.caption,
      active: w.active,
      minimized: w.minimized,
      rect: [g.x, g.y, g.width, g.height],
    }),
  );
}
workspace.windowAdded.connect((w) => {
  record('added', w);
  w.frameGeometryChanged.connect(() => record('geometry', w));
  w.minimizedChanged.connect(() => record('minimized', w));
  w.captionChanged.connect(() => record('title', w));
});
workspace.windowActivated.connect((w) => record('activation', w));
