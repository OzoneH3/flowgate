import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import type { Rect } from './pane-model';
import { kwin as dbus, runKWinScript, unloadKWinScript } from './kwin';
// Wayland clients cannot choose global coordinates. KDE provides a compositor API.
// No installed desktop rules. Match only our own PID and exact permission window caption.
export const PROMPT_TITLE = 'FlowGate — connection permission';
export function promptTitle(windowID: number) {
  if (!Number.isSafeInteger(windowID) || windowID <= 0) throw Error('Invalid permission window');
  return `${PROMPT_TITLE} · ${windowID}`;
}
// Shared by startup QML and one-shot resizes. Fullscreen is compositor evidence,
// independent of application identity. KWin 6.6 has a shared current desktop,
// while KWin 6.7 can select one independently on each output.
function outputSelection(pid: number, outputName?: string, retainOutput = false) {
  return `const primary=workspace.screens.find(o=>o.name===${JSON.stringify(outputName || '')}) || workspace.screens[0];
    const candidates=typeof workspace.windowList==='function'?workspace.windowList():workspace.stackingOrder;
    const coversOutput=(c,output)=>{
      const g=c.frameGeometry, a=output.geometry;
      return c.normalWindow && c.noBorder && g && a && ['x','y','width','height'].every(k=>Math.abs(g[k]-a[k])<=1);
    };
    const desktopFor=(output)=>typeof workspace.currentDesktopForScreen==='function' ? workspace.currentDesktopForScreen(output) : workspace.currentDesktop;
    const covers=(c,output)=>c.pid!==${pid} && !c.minimized && !c.deleted && !c.specialWindow && c.opacity!==0 && c.output===output &&
      (!workspace.currentActivity || !c.activities || !c.activities.length || c.activities.includes(workspace.currentActivity)) &&
      (c.fullScreen || coversOutput(c,output)) && (c.onAllDesktops || !c.desktops || !c.desktops.length || c.desktops.includes(desktopFor(output)));
    const fullscreenOn=(output)=>candidates.some(c=>covers(c,output));
    const current=${retainOutput ? "workspace.screens.includes(w.output) && w.output!==primary && !fullscreenOn(w.output) ? w.output : null" : "null"};
    const output=current || (primary && fullscreenOn(primary) ? (workspace.screens.find(o=>o!==primary && !fullscreenOn(o)) || primary) : primary);`;
}
const WARM_TICKS = 10;
// Restore the already mapped surface immediately and check its first frames
// at display cadence. Give slow Wayland configures the same full second.
const OPEN_INTERVAL = 16;
const OPEN_TICKS = Math.ceil(1000 / OPEN_INTERVAL);
// Signal completion through KWin's own, uniquely named script registration.
// The renderer must wait for the real reveal. A zero-opacity Wayland surface
// can still receive input.
function unloadCall(name: string) {
  return `property DBusCall unload: DBusCall {
    service: "org.kde.KWin"
    path: "/Scripting"
    dbusInterface: "org.kde.kwin.Scripting"
    method: "unloadScript"
    arguments: [${JSON.stringify(name)}]
  }`;
}
export function placementScript(pid: number, windowID: number, bounds: Rect, outputName?: string, retainOutput = false) {
  if (
    !Number.isSafeInteger(pid) ||
    pid <= 0 ||
    Object.values(bounds).some((v) => !Number.isFinite(v))
  )
    throw Error('Invalid placement');
  const routed = `${outputSelection(pid, outputName, retainOutput)} if(!output)throw new Error('Configured primary output unavailable'); workspace.sendClientToScreen(w,output); const area=workspace.clientArea(KWin.PlacementArea,output,desktopFor(output)); const width=Math.min(${bounds.width},area.width),height=Math.min(${bounds.height},area.height); w.frameGeometry={x:area.x+area.width-width,y:area.y+area.height-height,width:width,height:height};`;
  const placement = outputName ? routed : `if(workspace.screens && workspace.screens.length) { ${routed} } else { w.frameGeometry = ${JSON.stringify(bounds)}; }`;
  return `for (const w of workspace.windowList()) { if (w.pid === ${pid} && w.caption === ${JSON.stringify(promptTitle(windowID))}) { ${placement} print("FLOWGATE_PROMPT_PLACED_${pid}", ${JSON.stringify(outputName || 'native-primary')}, JSON.stringify(w.frameGeometry)); } }`;
}
// Bounded startup handshake. KWin/Wayland configure is asynchronous and a desktop
// restore script can overwrite the first request. Bind one native window, settle
// its initial output/geometry, then verify the compact frame; never run on polls.
export function placementQML(
  pid: number,
  windowID: number,
  bounds: Rect,
  outputName?: string,
  reveal = true,
  warm = false,
  retainOutput = warm,
  registration?: string,
  preserveFrame = false,
) {
  placementScript(pid, windowID, bounds, outputName); // validate fixed numeric input
  const opening = warm && !retainOutput;
  const idle = !reveal && !warm;
  const maxTicks = warm ? (opening ? OPEN_TICKS : WARM_TICKS) : 40;
  const finish = registration ? 'clock.stop(); unload.call();' : 'clock.stop();';
  return `import QtQuick
import org.kde.kwin
QtObject {
  id: root
  property var workspace: Workspace
  property var target: null
  ${registration ? unloadCall(registration) : ''}
  ${idle ? `// A transparent window can still take the keyboard. Minimize it on
  // arrival and resist a late restore only while preparing the idle shell.
  property Connections idleGuard: Connections {
    target: clock.running ? root.target : null
    function onMinimizedChanged() {
      const w=root.target;
      if(clock.running && w && !w.minimized) w.minimized=true;
    }
  }` : ''}
  function added(w) {
    if(w.pid!==${pid} || w.caption!==${JSON.stringify(promptTitle(windowID))}) return;
    target=w; w.keepAbove=true; w.opacity=0;
    ${idle ? 'w.minimized=true; w.skipTaskbar=true; w.skipSwitcher=true;' : ''}
    console.log("FLOWGATE_PROMPT_HELD",${pid},${windowID},w.output.name,w.opacity);
  }
  ${warm ? '' : `Component.onCompleted: { workspace.windowAdded.connect(root.added); for(const w of workspace.stackingOrder) added(w); }
  Component.onDestruction: { workspace.windowAdded.disconnect(root.added); if(target) target.opacity=${reveal ? 1 : 0}; }`}
  property var state: ({ticks:0, nativeID:null, previous:"", stable:0, applied:0, waited:0, confirmed:0, output:null})
  property Timer clock: Timer { interval:${opening ? OPEN_INTERVAL : 50}; ${opening ? 'triggeredOnStart:true; ' : ''}repeat:true; running:true; onTriggered:root.tick() }
  function tick() {
    const s=state;
    if (++s.ticks>${maxTicks}) {
      ${opening ? `const w=workspace.stackingOrder.find(w=>w.pid===${pid} && w.caption===${JSON.stringify(promptTitle(windowID))} && String(w.internalId)===s.nativeID);
      if(!w) { clock.stop(); return; }
      w.keepAbove=true; w.opacity=1; w.minimized=false; w.skipTaskbar=false; w.skipSwitcher=false;` : warm ? '' : `console.log("FLOWGATE_PROMPT_UNCONFIRMED",${pid},${windowID}); if(target) target.opacity=${reveal ? 1 : 0};`}
      ${finish} return;
    }
    const matches=workspace.stackingOrder.filter(w=>w.pid===${pid} && w.caption===${JSON.stringify(promptTitle(windowID))});
    if(matches.length!==1) return;
    const w=matches[0], nativeID=String(w.internalId);
    if(s.nativeID!==null && s.nativeID!==nativeID) { clock.stop(); return; }
    ${opening ? `
    // A minimized Wayland surface may defer its configure. Restore it
    // invisibly so it can commit the measured frame before the first reveal.
    if(s.nativeID===null) {
      s.nativeID=nativeID;
      w.opacity=0; w.skipTaskbar=true; w.skipSwitcher=true; w.minimized=false;
      return;
    }
    ` : ''}
    s.nativeID=nativeID;
    ${outputSelection(pid, outputName, retainOutput).replace("const output=", "const selectedOutput=")}
    if(!s.output || !workspace.screens.includes(s.output) || (fullscreenOn(s.output) && selectedOutput && !fullscreenOn(selectedOutput))) {
      s.output=selectedOutput; s.applied=0; s.confirmed=0; s.waited=0;
    }
    const output=s.output;
    if(!output) { clock.stop(); return; }
    const area=workspace.clientArea(KWin.PlacementArea,output,desktopFor(output));
    const width=Math.min(${bounds.width},area.width), height=Math.min(${bounds.height},area.height);
    const desired={x:area.x+area.width-width,y:area.y+area.height-height,width:width,height:height};
    const g=w.frameGeometry, stamp=JSON.stringify(g);
    ${warm ? `
    ${opening && preserveFrame ? `
    // Wayland clients cannot read the global position. Keep a user-moved or
    // resized frame across hide/reveal if the selected work area still fits.
    if(w.output===output && !s.applied && g.width>0 && g.height>0 &&
       g.x>=area.x && g.y>=area.y && g.x+g.width<=area.x+area.width && g.y+g.height<=area.y+area.height) {
      if(++s.confirmed<2) return;
      w.keepAbove=true; w.opacity=1; w.minimized=false; w.skipTaskbar=false; w.skipSwitcher=false;
      ${finish} return;
    }` : ''}
    // KWin can apply a new position before the Wayland client commits the new size.
    // Anchor the resize to a point that fits both the current and requested frame.
    if(w.output!==output) { workspace.sendClientToScreen(w,output); return; }
    const x=Math.max(area.x,area.x+area.width-Math.max(width,g.width));
    const y=Math.max(area.y,area.y+area.height-Math.max(height,g.height));
    if(!s.applied) {
      w.frameGeometry={x:x,y:y,width:width,height:height};
      s.applied=1;
      return;
    }
    const sized=Math.abs(g.width-width)<=1 && Math.abs(g.height-height)<=1;
    ${opening ? `
    if(!sized && s.ticks<${Math.ceil(900 / OPEN_INTERVAL) + 1}) {
      s.confirmed=0;
      if(++s.waited===${Math.ceil(400 / OPEN_INTERVAL)}) w.frameGeometry={x:x,y:y,width:width,height:height};
      return;
    }
    ` : 'if(!sized && s.ticks<8) return;'}
    // After a timeout, keep clearance for a configure that could still arrive.
    if(Math.abs(g.x-x)>1 || Math.abs(g.y-y)>1) {
      s.confirmed=0;
      w.frameGeometry={x:x,y:y,width:g.width,height:g.height};
      return;
    }
    ${opening ? 'if(sized && ++s.confirmed<2) return;' : ''}
    w.keepAbove=true; w.opacity=1; w.minimized=false; w.skipTaskbar=false; w.skipSwitcher=false;
    console.log("FLOWGATE_PROMPT_RESIZED",JSON.stringify({pid:${pid},windowID:${windowID},area:area,geometry:g}));
    ${finish}
    ` : `
    if(!s.applied) {
      if(w.output!==output) { workspace.sendClientToScreen(w,output); s.stable=0; return; }
      s.stable=stamp===s.previous?s.stable+1:0; s.previous=stamp;
      if(s.stable<3) return;
      w.setMaximize(false,false);
      w.frameGeometry=desired; s.applied=1; return;
    }
    const correct=w.output===output && ["x","y","width","height"].every(k=>Math.abs(g[k]-desired[k])<=1);
    s.confirmed=correct?s.confirmed+1:0;
    if(s.confirmed>=3) {
      w.keepAbove=true; w.opacity=${reveal ? 1 : 0}; w.minimized=${!reveal}; w.skipTaskbar=${!reveal}; w.skipSwitcher=${!reveal};
      console.log("FLOWGATE_PROMPT_CONFIRMED",JSON.stringify({pid:${pid},windowID:${windowID},nativeID:nativeID,output:output.name,area:area,geometry:g,attempts:s.applied}));
      ${finish} return;
    }
    // One bounded correction for a late initial restore/configure, never a poll loop.
    if(!correct && ++s.waited===8 && s.applied===1) { w.frameGeometry=desired; s.applied=2; }
    `}
  }
}`;
}
// A game can enter fullscreen after the one-shot placement. Bind to the exact
// native window, watch only while it is visible and unload on its destruction.
// A fullscreen layer can outrank keepAbove. If there is no uncovered display,
// show a review-only affordance there, never take the keyboard automatically.
export function promptVisibilityQML(pid: number, windowID: number, name: string) {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw Error('Invalid permission window owner');
  return `import QtQuick
import QtQuick.Window as Windows
import org.kde.kwin
Windows.Window {
  id: notice
  property var workspace: Workspace
  property var target: null
  property string nativeID: ""
  property bool stopped: false
  property bool live: !!target && !stopped && !target.minimized && target.opacity >= 1
  ${unloadCall(name)}
  Component.onCompleted: {
    const matches=workspace.stackingOrder.filter(w=>w.pid===${pid} && w.caption===${JSON.stringify(promptTitle(windowID))});
    if(matches.length!==1) { stop(); return; }
    nativeID=String(matches[0].internalId);
    target=matches[0];
    check.restart();
  }
  function stop() {
    if(stopped) return;
    stopped=true;
    notice.visible=false;
    check.stop();
    unload.call();
  }
  onTargetChanged: if(!target && nativeID) stop()
  onLiveChanged: {
    if(live) check.restart();
    else notice.visible=false;
  }
  Connections {
    target: notice.workspace
    ignoreUnknownSignals: true
    function onWindowRemoved(w) { if(w===notice.target) notice.stop(); }
    function onStackingOrderChanged() { if(notice.live) check.start(); }
    function onWindowActivated() { if(notice.live) check.start(); }
    function onScreensChanged() { if(notice.live) check.start(); }
    function onCurrentActivityChanged() { if(notice.live) check.start(); }
    function onCurrentDesktopChanged() { if(notice.live) check.start(); }
  }
  Connections {
    target: notice.live ? notice.workspace.activeWindow : null
    ignoreUnknownSignals: true
    function onFullScreenChanged() { check.start(); }
    function onFrameGeometryChanged() { check.start(); }
    function onOutputChanged() { check.start(); }
  }
  Timer { id: check; interval: 32; onTriggered: notice.route(false) }
  function route(review) {
    const w=target;
    if(!live || w.deleted || w.pid!==${pid} || w.caption!==${JSON.stringify(promptTitle(windowID))} ||
       (workspace.currentActivity && w.activities && w.activities.length && !w.activities.includes(workspace.currentActivity)) ||
       String(w.internalId)!==nativeID || !workspace.screens.includes(w.output)) {
      notice.visible=false; return;
    }
    ${outputSelection(pid, undefined, true)}
    const here=w.output;
    if(!fullscreenOn(here) || (w.desktops && w.desktops.length && !w.onAllDesktops && !w.desktops.includes(desktopFor(here)))) {
      notice.visible=false; return;
    }
    if(output && output!==here && !fullscreenOn(output)) {
      notice.visible=false;
      const area=workspace.clientArea(KWin.PlacementArea,output,desktopFor(output));
      const width=Math.min(w.frameGeometry.width,area.width), height=Math.min(w.frameGeometry.height,area.height);
      workspace.sendClientToScreen(w,output);
      w.frameGeometry={x:area.x+area.width-width,y:area.y+area.height-height,width:width,height:height};
      return;
    }
    const stack=workspace.stackingOrder;
    const index=stack.indexOf(w);
    const covered=index>=0 && stack.slice(index+1).some(c=>covers(c,here));
    if(!covered) { notice.visible=false; return; }
    if(review && notice.visible) {
      notice.visible=false;
      workspace.activeWindow=w;
      return;
    }
    const area=workspace.clientArea(KWin.PlacementArea,here,desktopFor(here));
    notice.x=area.x+Math.max(0,area.width-notice.width-16);
    notice.y=area.y+16;
    notice.visible=true;
  }
  title: "FlowGate review"
  width: 286; height: 60
  visible: false
  flags: Qt.FramelessWindowHint | Qt.WindowDoesNotAcceptFocus | Qt.BypassWindowManagerHint | Qt.WindowStaysOnTopHint
  color: "#243348"
  Rectangle {
    anchors.fill: parent
    color: pointer.containsMouse ? "#26476a" : "#1e3046"
    border.color: "#81bcff"
    Text {
      anchors.left: parent.left; anchors.leftMargin: 16; anchors.verticalCenter: parent.verticalCenter
      text: "FlowGate"; color: "#ffffff"; font.bold: true; font.pixelSize: 16
    }
    Text {
      anchors.right: parent.right; anchors.rightMargin: 16; anchors.verticalCenter: parent.verticalCenter
      text: "Review request  →"; color: "#b8dcff"; font.pixelSize: 15
    }
    MouseArea {
      id: pointer
      anchors.fill: parent; hoverEnabled: true; cursorShape: Qt.PointingHandCursor
      onClicked: notice.route(true)
    }
  }
}`;
}

export function primaryOutputName(raw: unknown) {
  const outputs = (raw as { outputs?: unknown[] })?.outputs;
  if (!Array.isArray(outputs) || outputs.length > 64) return;
  const candidates = outputs
    .filter(
      (o): o is { name: string; priority: number; connected: boolean } =>
        !!o &&
        typeof o === 'object' &&
        typeof (o as any).name === 'string' &&
        (o as any).name.length <= 128 &&
        (o as any).connected === true &&
        (o as any).enabled !== false &&
        Number.isSafeInteger((o as any).priority) &&
        (o as any).priority > 0,
    )
    .sort((a, b) => a.priority - b.priority);
  return candidates[0]?.name;
}
async function configuredPrimaryOutput(): Promise<string | undefined> {
  return new Promise((resolve) =>
    execFile(
      'kscreen-doctor',
      ['-j'],
      {
        timeout: 1500,
        maxBuffer: 1024 * 1024,
        env: {
          ...process.env,
          QT_QPA_PLATFORM: 'wayland',
          WAYLAND_DISPLAY: process.env.WAYLAND_DISPLAY || 'wayland-0',
          XDG_RUNTIME_DIR: process.env.XDG_RUNTIME_DIR || `/run/user/${process.getuid?.()}`,
        },
      },
      (err, out) => {
        try {
          if (err) console.info('FlowGate: KDE primary discovery unavailable:', err.message);
          resolve(err ? undefined : primaryOutputName(JSON.parse(out)));
        } catch {
          resolve(undefined);
        }
      },
    ),
  );
}
// Do not hold the renderer acknowledgement until the full configure timeout.
// KWin unloads the named script at the reveal, after geometry confirmation.
// Bound both the number of probes and time, including on an older compositor.
async function waitForPlacement(name: string, budget: number, firstProbe: number) {
  const deadline = performance.now() + budget;
  await new Promise((resolve) => setTimeout(resolve, firstProbe));
  for (let delay = 12; performance.now() < deadline; delay = Math.min(80, delay + 4)) {
    try {
      if (await dbus(['/Scripting', 'org.kde.kwin.Scripting.isScriptLoaded', name]) === 'false')
        return true;
    } catch {
      // Do not mistake a transport error for a successful reveal.
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, delay));
  }
  await unloadKWinScript(name);
  return false;
}

export async function placeKDEPrompt(
  profile: string,
  pid: number,
  windowID: number,
  bounds: Rect,
  isLive: () => boolean,
  onPrepared: (installed: boolean) => void = () => {},
  reveal = true,
) {
  if (process.platform !== 'linux') {
    onPrepared(false);
    return;
  }
  let prepared = false;
  const dir = await fs.mkdtemp(path.join(profile, 'prompt-placement-'));
  const name = `flowgate-prompt-${pid}-${path.basename(dir)}`;
  const file = path.join(dir, 'place.qml');
  const watch = path.join(dir, 'visible.qml');
  const guard = name + '-visibility';
  try {
    if (!isLive()) return;
    const outputName = await configuredPrimaryOutput();
    if (!isLive()) return;
    // Qt caches the directory listing when reading the first QML file.
    if (!reveal) await fs.writeFile(watch, '', { mode: 0o600 });
    const registration = await runKWinScript(
      file, name,
      (key) => placementQML(pid, windowID, bounds, outputName, reveal, false, false, key),
      reveal ? undefined : isLive,
    );
    prepared = true;
    onPrepared(true);
    await waitForPlacement(registration, 2300, 270);
    if (!reveal && isLive()) {
      await runKWinScript(watch, guard, (key) => promptVisibilityQML(pid, windowID, key));
      // KWin reads the QML asynchronously after Script.run returns.
      await new Promise((resolve) => setTimeout(resolve, 120));
    }
  } catch (error) {
    console.info('FlowGate: compositor controls prompt placement:', String(error));
  } finally {
    if (!prepared) onPrepared(false);
    await fs.rm(dir, { recursive: true, force: true });
  }
}

// A successful Script.run alone does not establish that a matching window
// existed. Acknowledge only after the compositor has hidden our exact prompt.
export function hidePromptQML(pid: number, windowID: number, registration: string) {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw Error('Invalid permission window owner');
  return `import QtQuick
import org.kde.kwin
QtObject {
  ${unloadCall(registration)}
  Component.onCompleted: {
    const matches=Workspace.stackingOrder.filter(w=>w.pid===${pid} && w.caption===${JSON.stringify(promptTitle(windowID))});
    if(matches.length!==1) return;
    const w=matches[0];
    w.opacity=0; w.minimized=true; w.skipTaskbar=true; w.skipSwitcher=true;
    if(w.minimized && w.opacity===0) unload.call();
  }
}`;
}

// In-place resizes keep a connected secondary output. Opening a new request
// rechecks fullscreen routing before revealing the reused native window.
export async function resizeKDEPrompt(
  profile: string,
  pid: number,
  windowID: number,
  bounds: Rect,
  visible = true,
  retainOutput = true,
  preserveFrame = false,
) {
  if (process.platform !== 'linux') return;
  const dir = await fs.mkdtemp(path.join(profile, 'prompt-resize-'));
  const name = `flowgate-resize-${pid}-${path.basename(dir)}`;
  try {
    const file = path.join(dir, visible ? 'resize.qml' : 'hide.qml');
    const output = visible ? await configuredPrimaryOutput() : undefined;
    const registration = await runKWinScript(file, name, (key) =>
      visible
        ? placementQML(pid, windowID, bounds, output, true, true, retainOutput, key, preserveFrame)
        : hidePromptQML(pid, windowID, key),
    );
    if (!visible) return await waitForPlacement(registration, 600, 40);
    if (retainOutput) return await waitForPlacement(registration, (WARM_TICKS + 1) * 50 + 250, 80);
    return await waitForPlacement(registration, OPEN_TICKS * OPEN_INTERVAL + 250, 3 * OPEN_INTERVAL);
  } catch (error) {
    console.info('FlowGate: compositor resize unavailable:', String(error));
    return false;
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}
