import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';

const callTimeout = 1500;
export const kwin = (args: string[], timeout = callTimeout) =>
  new Promise<string>((resolve, reject) =>
    execFile('qdbus6', ['org.kde.KWin', ...args], { timeout, maxBuffer: 65536 }, (err, out) => {
      if (!err) return resolve(out.trim());
      if (err.killed && err.signal === 'SIGTERM' && err.code == null)
        return reject(Error(`KWin ${args[1]} timed out (${timeout} ms)`, { cause: err }));
      reject(err);
    }),
  );

export const unloadKWinScript = (name: string) =>
  kwin(['/Scripting', 'org.kde.kwin.Scripting.unloadScript', name]).catch(() => {});

// KWin can reuse an occupied numeric D-Bus path after another script exits.
// Never invoke that path. Hold conflicting registrations only until a free
// path is obtained, and release scripts exclusively by their own random name.
export async function runKWinScript(
  file: string,
  base: string,
  source: (name: string) => string,
  startupLive?: () => boolean,
) {
  const operation = file.endsWith('.qml') ? 'loadDeclarativeScript' : 'loadScript';
  const registrations: string[] = [];
  // Cold startup can stall any one of the three calls. Share their existing
  // time budget, even across ID collisions. Never retry a load or run on timeout.
  const deadline = startupLive ? performance.now() + 3 * callTimeout : 0;
  const budget = () => {
    if (!startupLive) return callTimeout;
    const remaining = Math.ceil(deadline - performance.now());
    if (remaining <= 0 || !startupLive()) throw Error('KWin prompt setup expired');
    return remaining;
  };
  try {
    for (let attempt = 0; attempt < 8; attempt++) {
      const name = attempt ? base + '-' + attempt : base;
      await fs.writeFile(file, source(name), { mode: 0o600 });
      const objects = await kwin(['/Scripting', 'org.freedesktop.DBus.Introspectable.Introspect'], budget());
      const occupied = new Set(Array.from(objects.matchAll(/<node name="Script(\d+)"/g), (m) => m[1]));
      const timeout = budget();
      registrations.push(name);
      const id = await kwin(['/Scripting', 'org.kde.kwin.Scripting.' + operation, file, name], timeout);
      if (!/^\d+$/.test(id)) throw Error('KWin script unavailable');
      if (occupied.has(id)) continue;
      await kwin([`/Scripting/Script${id}`, 'org.kde.kwin.Script.run'], budget());
      registrations.pop();
      return name;
    }
    throw Error('KWin script paths unavailable');
  } finally {
    for (const name of registrations) await unloadKWinScript(name);
  }
}

export function mainActivationScript(pid: number, title: string) {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw Error('Invalid window owner');
  return `const matches = workspace.windowList().filter(w =>
    w.pid === ${pid} && w.normalWindow && w.caption === ${JSON.stringify(title)});
    if (matches.length === 1) {
      const main = matches[0];
      if (main.minimized) main.minimized = false;
      workspace.activeWindow = main;
    }`;
}

// KWin can minimize a Wayland toplevel without updating Electron's state.
// Only an explicit tray Open asks KWin to restore and activate the main window.
export async function activateKDEMain(profile: string, pid: number, title: string) {
  const dir = await fs.mkdtemp(path.join(profile, 'main-activation-'));
  const name = `flowgate-main-${pid}-${path.basename(dir)}`;
  try {
    const file = path.join(dir, 'activate.js');
    const registration = await runKWinScript(file, name, () => mainActivationScript(pid, title));
    await unloadKWinScript(registration);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}
