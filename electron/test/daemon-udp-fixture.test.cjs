const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { once } = require('node:events');
const { endpoints } = require('./daemon-udp-fixture.cjs');

test('UDP desktop preflight refuses foreign and aliased endpoints before connection', async (t) => {
  const root = path.resolve(__dirname, '../../.workspace');
  fs.mkdirSync(root, { recursive: true });
  const dir = fs.mkdtempSync(path.join(root, 'udp-guard-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const primary = path.join(dir, 's');
  const monitor = primary + '.monitor';
  const sockets = [];
  let connections = 0;
  t.after(() => sockets.forEach((server) => server.close()));
  for (const socket of [primary, monitor]) {
    const server = net.createServer(() => connections++);
    sockets.push(server);
    // Keep the bound Unix pathname short in deeply nested private checkouts.
    server.listen(path.relative(process.cwd(), socket));
    await once(server, 'listening');
  }
  endpoints(root, primary);
  assert.throws(() => endpoints(root, '/run/flowgate-api/daemon.sock'), /inside this checkout/);
  assert.throws(() => endpoints(root, root + '-sibling/s'), /inside this checkout/);
  assert.throws(() => endpoints(root, dir + '/../' + path.basename(dir) + '/s'), /canonical/);
  const alias = path.join(dir, 'alias');
  fs.symlinkSync(primary, alias);
  assert.throws(() => endpoints(root, alias), /canonical/);
  fs.renameSync(monitor, monitor + '.real');
  fs.symlinkSync(monitor + '.real', monitor);
  assert.throws(() => endpoints(root, primary), /canonical/);
  fs.unlinkSync(monitor);
  fs.writeFileSync(monitor, '');
  assert.throws(() => endpoints(root, primary), /required type/);
  assert.equal(connections, 0);
});
