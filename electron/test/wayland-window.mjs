import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';

// A hidden, preloaded permission window can finish loading before Activity.
export async function waylandDashboard(desktop) {
  const platform = await desktop.evaluate(({ app }) => app.commandLine.getSwitchValue('ozone-platform'));
  assert.equal(platform, 'wayland');
  for (let i = 0; i < 200; i++) {
    const page = desktop.windows().find((w) => w.url() === 'flowgate://app/index.html');
    if (page) {
      await desktop.evaluate(({ BrowserWindow }) =>
        BrowserWindow.getAllWindows().find((w) => w.webContents.getURL() === 'flowgate://app/index.html').show(),
      );
      // Let the compositor finish restoring the saved window size before resizing.
      await page.waitForFunction(() => !document.hidden && document.querySelector('#extendedBadge[aria-description]'),
        null, { timeout: 10000 });
      return page;
    }
    await delay(50);
  }
  throw Error('FlowGate dashboard did not open');
}

export async function resizeDashboard(desktop, page, width, height) {
  await desktop.evaluate(({ BrowserWindow }, [w, h]) => {
    const main = BrowserWindow.getAllWindows().find((win) => win.webContents.getURL() === 'flowgate://app/index.html');
    main.setContentSize(w, h);
  }, [width, height]);
  // A Wayland configure acknowledgement can follow Chromium's provisional
  // resize. Wait for the compositor and the content to agree before measuring.
  await page.waitForFunction(([w, h]) => innerWidth === w && innerHeight === h, [width, height], { timeout: 5000 });
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
}
