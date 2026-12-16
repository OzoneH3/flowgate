const test = require('node:test');
const assert = require('node:assert/strict');
const {
  measurementIndicator,
  permissionIndicator,
  updateUDPIndicators,
} = require('../dist/test/udp-indicators.cjs');

const collector = {
  mode: 'daemon',
  state: 'unsupported',
  canView: true,
  collectorReason: 'helper_missing',
  message: 'raw system error',
};
const ready = { available: true, authorized: true, attachments: [{ interface: 'eth0' }] };
const current = { auto: true, fresh: true, pending: false, waiting: false, active: 1 };
test('socket measurement and temporary permission inventory can disagree', () => {
  const bytes = measurementIndicator(collector),
    access = permissionIndicator(ready, current);
  assert.equal(bytes.label, 'UDP measurement: Unavailable');
  assert.match(bytes.detail, /measurement helper is missing/);
  assert.doesNotMatch(bytes.detail, /raw system/);
  assert.equal(access.label, 'Temporary UDP · 1 active');
  assert.match(access.detail, /Automatic reviews: off/);
  const review = permissionIndicator({ ...ready, auto_review: {} }, { ...current, pending: true });
  assert.equal(review.label, 'Temporary UDP · Review · 1 active · Auto');
  assert.match(review.detail, /without granting access/);
  assert.doesNotMatch(
    permissionIndicator(ready, { ...current, active: 0, waiting: true }).label,
    /active|Auto/,
  );
  assert.doesNotMatch(permissionIndicator(ready, { ...current, fresh: false }).label, /active/);
  assert.match(
    permissionIndicator(
      { ...ready, available: false },
      { ...current, unavailable: 'Unsupported network.' },
    ).detail,
    /Unsupported network/,
  );
  assert.match(
    permissionIndicator({ ...ready, authorized: false }, { ...current, active: 0 }).detail,
    /administrator/,
  );
  assert.match(
    permissionIndicator(undefined, { ...current, problem: 'Disconnected.' }).detail,
    /Disconnected/,
  );
  assert.match(
    permissionIndicator(ready, { ...current, auto: false }).detail,
    /reviews: unsupported/,
  );
});
test('measurement labels use the selected source and explain incomplete evidence', () => {
  assert.equal(
    measurementIndicator({ ...collector, state: 'active' }).label,
    'UDP measurement: On',
  );
  assert.equal(
    measurementIndicator({ ...collector, state: 'disabled' }).label,
    'UDP measurement: Off',
  );
  assert.equal(
    measurementIndicator({ ...collector, state: 'unknown', canView: false }).label,
    'UDP measurement: Offline',
  );
  assert.match(measurementIndicator({ ...collector, canView: false }).detail, /cannot view/);
  assert.match(
    measurementIndicator({ ...collector, mode: 'legacy' }, { state: 'partial' }).label,
    /On \(partial\)/,
  );
  assert.match(
    measurementIndicator(
      { ...collector, mode: 'legacy' },
      { state: 'failed', reason: 'Legacy service unavailable' },
    ).detail,
    /Legacy service unavailable/,
  );
  assert.equal(measurementIndicator().label, 'UDP measurement: Unavailable');
});
test('compact labels retain full descriptions and report protection only from its own update', (t) => {
  const elements = Object.fromEntries(
    ['extendedBadge', 'udpEntry'].map((id) => [
      id,
      {
        setAttribute(k, v) {
          this[k] = v;
        },
        getAttribute(k) {
          return this[k];
        },
      },
    ]),
  );
  global.document = { getElementById: (id) => elements[id] };
  global.window = { innerWidth: 800 };
  t.after(() => {
    delete global.window;
    delete global.document;
  });
  updateUDPIndicators({
    measurement: measurementIndicator(collector),
    permissions: permissionIndicator(ready, current),
  });
  const { extendedBadge, udpEntry } = elements;
  assert.equal(extendedBadge.textContent, 'UDP bytes: N/A');
  assert.equal(udpEntry.textContent, 'Temp UDP · 1 active');
  assert.equal(udpEntry['aria-label'], 'Temporary UDP · 1 active');
  assert.match(extendedBadge.title, /Firewall status unconfirmed/);
  assert.match(extendedBadge.title, /Available for eligible unidentified/);
  assert.match(udpEntry.title, /UDP measurement: Unavailable/);
  updateUDPIndicators({ protection: 'Firewall: active in both directions.' });
  assert.match(udpEntry['aria-description'], /active in both directions/);
  global.window.innerWidth = 1024;
  updateUDPIndicators({
    permissions: permissionIndicator({ ...ready, auto_review: {} }, { ...current, pending: true }),
  });
  assert.equal(udpEntry.textContent, 'Temp UDP · Review · 1 active · Auto');
  assert.equal(extendedBadge.textContent, 'UDP bytes: N/A');
  updateUDPIndicators({ permissions: permissionIndicator(ready, current) });
  global.window.innerWidth = 1280;
  updateUDPIndicators({ protection: 'Firewall: Off.' });
  assert.doesNotMatch(extendedBadge.title, /active in both directions/);
  assert.equal(extendedBadge.textContent, 'UDP measurement: Unavailable');
  assert.equal(udpEntry.textContent, 'Temporary UDP · 1 active');
});
