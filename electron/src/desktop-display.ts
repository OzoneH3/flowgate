import path from 'node:path';

export function desktopDisplay(nativeWayland: boolean, runtime: string, env: NodeJS.ProcessEnv) {
  if (nativeWayland) return path.resolve(runtime, env.WAYLAND_DISPLAY || 'wayland-0');
  // X11 uses screen zero when DISPLAY omits its screen suffix.
  return (env.DISPLAY || '').replace(/(:[0-9]+)\.0+$/, '$1');
}
