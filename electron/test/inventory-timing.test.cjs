const assert = require('node:assert/strict');
const { mkdtemp, rm } = require('node:fs/promises');
const net = require('node:net');
const path = require('node:path');
const { test } = require('node:test');
const { setTimeout: delay } = require('node:timers/promises');
const { journeys } = require('../inventory/expected.json');

function capture(journey, id) {
  return journeys.find((j) => j.id === journey).states.find((s) => s.id === id);
}

test('active UDP menu focuses the live badge and captures its keyboard description', () => {
  const state = capture('udp-active', 'udp-active-menu');
  assert.equal(state.udpBadgeReady, true);
  assert.equal(state.tooltipAnchor, 'extendedBadge');
  assert.deepEqual(state.steps, [
    { wait: { selector: '#extendedBadge', text: 'UDP measurement: On' } },
    { press: '#monitoringMenu > summary' },
  ]);
  assert.deepEqual(state.ready, { selector: '#extendedStop', enabled: true });
  assert.ok(state.expect.some((e) => e.selector === '#flowgateTooltip:popover-open' && e.contains === 'UDP measurement: On Counts bytes per UDP socket'));
});

test('protocol capture waits for both persistent actions on the selected request', () => {
  const state = capture('requests', 'outgoing-rule-protocol-checked');
  const box = '#rememberPanel input[data-field="protocol"]';
  assert.deepEqual(state.steps, [{ press: '#promptReviewJump' }, { wait: { selector: box, enabled: true } }, { press: box, key: ' ' }]);
  assert.equal(
    state.ready.selector,
    'body:has(#requestDetails[data-event-id="inventory-request-atlas"]):has(' +
      box +
      ':checked):has(#allow:enabled):has(#block:enabled)',
  );
});

async function analyzer(t) {
  const { startSeed } = await import('../inventory/seeds.mjs');
  const scratch = path.relative(process.cwd(), path.join(__dirname, '../../.workspace'));
  const dir = await mkdtemp(path.join(scratch, 'watch-'));
  const observer = dir + '/o';
  const seed = await startSeed('populated', dir + '/c', observer);
  t.after(async () => {
    await seed.close();
    await rm(dir, { recursive: true, force: true });
  });
  function analyze(ms) {
    return new Promise((resolve, reject) => {
      const sock = net.connect(observer, () => {
        const request = { operation: 'connection-analyze', connection_analysis: { watch_ms: ms } };
        sock.write(JSON.stringify(request) + '\n');
      });
      let body = '';
      sock.setEncoding('utf8');
      sock.on('data', (data) => (body += data));
      sock.on('error', reject);
      sock.on('end', () => resolve(body));
    }).then((body) => JSON.parse(body).connection_analysis);
  }
  return { seed, analyze };
}

test('a slow capture keeps its watch pending until the next stage, without blocking snapshots', { timeout: 7000 }, async (t) => {
  const { seed, analyze } = await analyzer(t);
  let complete = false;
  const watch = analyze(10000).then((result) => {
    complete = true;
    return result;
  });
  assert.ok(await analyze(0));
  assert.equal(seed.calls.length, 2);
  // Reproduce a capture slower than the former unconditional 1600 ms reply.
  await delay(1750);
  assert.equal(complete, false);
  seed.setStage(capture('analysis', 'analyzer-watch-complete').seedStage);
  assert.ok(await watch);
  // A request reaching the socket just after the transition must also finish.
  assert.ok(await analyze(10000));
  assert.equal(seed.calls.length, 3);
});

test('watch still completes at the requested bound if the recorder never advances', { timeout: 1500 }, async (t) => {
  const { analyze } = await analyzer(t);
  assert.ok(await analyze(30));
});
