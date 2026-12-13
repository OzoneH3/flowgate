import { PROTECTION_CAPABILITY, protectionActive, stateProtection } from './protection-model';
import { Tray, Menu, Notification, nativeImage, BrowserWindow } from 'electron';
import { execFile } from 'node:child_process';
import path from 'node:path';
import type { ClientState } from './protocol';
import { RequestNotifications, pending, type RequestRef } from './notifications';
export class Background {
  private tray?: Tray;
  private host = false;
  private hostChecked = false;
  private checking = false;
  private closed = false;
  private timer: NodeJS.Timeout;
  private menuSignature = '';
  private notifications: RequestNotifications;
  private quitDialog?: BrowserWindow;
  get reviewingQuit() { return !!this.quitDialog; }
  // Blue shield while protection is active, red otherwise (nothing is being blocked).
  private icons = {
    tray: { on: nativeImage.createFromPath(path.join(__dirname, 'flowgate-tray.png')), off: nativeImage.createFromPath(path.join(__dirname, 'flowgate-tray-off.png')) },
    window: { on: nativeImage.createFromPath(path.join(__dirname, 'flowgate.png')), off: nativeImage.createFromPath(path.join(__dirname, 'flowgate-off.png')) },
  };
  private shieldOn?: boolean;
  constructor(
    private main: BrowserWindow,
    private windows: Set<BrowserWindow>,
    private state: () => ClientState,
    private show: (list?: boolean, message?: string) => void,
    private review: (ref: RequestRef) => void,
    private quit: () => void,
    private openFromTray: () => void,
    notifyForAutomaticPrompt: () => boolean | undefined,
    private suspendPrompt: () => void,
    private backgroundLogin = false,
  ) {
    const icon = nativeImage.createFromPath(path.join(__dirname, 'flowgate-tray.png'));
    try {
      // Red until protection is confirmed active.
      this.tray = new Tray(this.icons.tray.off);
      this.tray.setToolTip('FlowGate');
      this.tray.on('click', () => this.openFromTray());
    } catch {}
    this.notifications = new RequestNotifications(
      () => Notification.isSupported(),
      (content) =>
        new Notification({
          ...content,
          icon,
          silent: true,
          urgency: 'normal',
          timeoutType: 'default',
        }),
      (ref) => (ref ? this.review(ref) : this.show(true)),
      Date.now,
      notifyForAutomaticPrompt,
    );
    void this.checkHost();
    this.timer = setInterval(() => void this.checkHost(), 10000);
  }
  private async checkHost() {
    if (this.checking) return;
    this.checking = true;
    const previousHost = this.host;
    this.host = await new Promise<boolean>((resolve) =>
      execFile(
        'dbus-send',
        [
          '--session',
          '--print-reply',
          '--dest=org.kde.StatusNotifierWatcher',
          '/StatusNotifierWatcher',
          'org.freedesktop.DBus.Properties.Get',
          'string:org.kde.StatusNotifierWatcher',
          'string:IsStatusNotifierHostRegistered',
        ],
        { timeout: 1500, maxBuffer: 8192 },
        (err, out) => resolve(!err && /boolean true/.test(out)),
      ),
    );
    this.checking = false;
    if (this.closed) return;
    const hostChanged = !this.hostChecked || this.host !== previousHost;
    this.hostChecked = true;
    // A login listener stays unmapped. Even showInactive() can take the seat
    // on Wayland when a no-tray main window acquires its first surface.
    if (!this.backgroundLogin && !this.available() && !this.main.isDestroyed() && !this.main.isVisible())
      this.main.showInactive();
    this.update(this.state());
    if (hostChanged && !this.main.isDestroyed()) this.main.webContents.send('background:changed');
  }
  available() {
    return this.host && !!this.tray && !this.tray.isDestroyed();
  }
  status() {
    const trayAvailable = this.available();
    return { trayAvailable, trayPending: !this.hostChecked, notifications: this.notifications.status(trayAvailable) };
  }
  update(state: ClientState) {
    const active = [...this.windows].some(
      (w) =>
        !w.isDestroyed() &&
        w.isVisible() &&
        !w.isMinimized() &&
        w.isFocused() &&
        w.webContents.getURL().startsWith('flowgate://app/index.html'),
    );
    this.notifications.update(state, active);
    const on = protectionActive(state);
    if (on !== this.shieldOn) {
      this.shieldOn = on;
      if (this.tray && !this.tray.isDestroyed()) this.tray.setImage(on ? this.icons.tray.on : this.icons.tray.off);
      if (!this.main.isDestroyed()) this.main.setIcon(on ? this.icons.window.on : this.icons.window.off);
    }
    if (!this.tray || this.tray.isDestroyed()) return;
    const c = state.control;
    const count = c.connected ? pending(state).length : undefined;
    const enforcement = c.capabilities?.includes(PROTECTION_CAPABILITY)
      ? stateProtection(state)
      : c.connected
        ? `Enforcement: ${c.enforcement?.state || c.mode || 'unknown'}`
        : 'Enforcement: unknown / disconnected';
    const udp = state.observation.connected
      ? state.observation.trafficMonitor?.state ||
        state.observation.activity?.udp?.state ||
        'unavailable'
      : 'unknown / observer disconnected';
    const signature = JSON.stringify([count, enforcement, udp]);
    if (signature === this.menuSignature) return;
    this.menuSignature = signature;
    const requests = count === undefined ? 'Pending count unknown' : `${count} pending`;
    this.tray.setToolTip(`FlowGate · ${requests} · ${enforcement}`);
    this.tray.setContextMenu(
      Menu.buildFromTemplate([
        { label: 'Open FlowGate', click: () => this.openFromTray() },
        { label: `Pending requests (${count ?? 'unknown'})`, click: () => this.show(true) },
        { type: 'separator' },
        { label: enforcement, enabled: false },
        { label: `Extended monitoring: ${udp}`, enabled: false },
        { type: 'separator' },
        { label: 'Daemon protection keeps running if active.', enabled: false },
        { label: 'Quit FlowGate UI', click: () => void this.requestQuit() },
      ]),
    );
  }
  async requestQuit(fromFileMenu = false) {
    if (this.quitDialog) {
      this.quitDialog.focus();
      return;
    }
    const state = this.state();
    // A verified continuous daemon is independent; a normal UI Quit needs no extra confirmation.
    if (
      state.control.connected &&
      state.control.capabilities?.includes(PROTECTION_CAPABILITY) &&
      state.control.protection &&
      !pending(state).length
    ) {
      this.quit();
      return;
    }
    const dialog = new BrowserWindow({
      parent: this.main, modal: true, show: false, title: 'Quit FlowGate UI',
      width: 480, height: 245, autoHideMenuBar: true,
      icon: this.icons.window[this.shieldOn ? 'on' : 'off'],
      webPreferences: {
        preload: path.join(__dirname, 'quit-preload.cjs'),
        sandbox: true, contextIsolation: true, nodeIntegration: false, spellcheck: false,
      },
    });
    this.quitDialog = dialog;
    this.suspendPrompt();
    if (!fromFileMenu || !this.main.isVisible() || this.main.isMinimized() || !this.main.isFocused())
      this.show();
    dialog.setMenu(null);
    dialog.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
    dialog.webContents.on('will-navigate', event => event.preventDefault());
    const closed = new Promise<void>(resolve => dialog.once('closed', () => {
      this.quitDialog = undefined;
      resolve();
    }));
    dialog.webContents.ipc.on('quit:choose', (event, choice) => {
      if (event.senderFrame !== dialog.webContents.mainFrame ||
          event.senderFrame.url !== 'flowgate://app/quit.html') return;
      if (choice === 'quit') this.quit();
      else if (choice === 'keep') dialog.close();
    });
    try {
      await dialog.loadURL('flowgate://app/quit.html');
      if (!dialog.isDestroyed()) {
        dialog.show();
        dialog.focus();
      }
      await closed;
    } catch (error) {
      if (!dialog.isDestroyed()) dialog.destroy();
      console.error('FlowGate: Quit review could not open', error);
    }
  }
  close() {
    this.closed = true;
    clearInterval(this.timer);
    this.notifications.close();
    this.tray?.destroy();
  }
}
