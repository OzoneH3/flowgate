const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  udpOnce,
  udpRemember,
  connectionPresentation,
  permissionTarget,
  parseConnectionZone,
  scopeZoneText,
} = require('../dist/test/connection-presentation.cjs');
const { parseReply } = require('../dist/test/protocol.cjs');
const effects = {
  once_scope: 'This flow, user and app version only.',
  once_window_seconds: 47,
  allow_once: 'recheck',
  block_once: 'discard',
  allow_remember: 'recheck',
  block_remember: 'discard',
};
function udp(direction, data, overrides = {}) {
  const request = {
    id: 'id',
    deadline: new Date(Date.now() + 8200).toISOString(),
    flow: { direction, protocol: 'udp', remote: '192.0.2.4:4242', local: '192.0.2.2:5278' },
    attribution: {},
    scope_previews: { once: 'Legacy text for 30 seconds; may prompt again.' },
    decision_effects: data,
    ...overrides,
  };
  return parseReply({
    version: 1,
    generation: 'g',
    mode: 'enforce',
    read_only: false,
    server_time: new Date().toISOString(),
    events: [request],
  }).events[0];
}
test('UDP Once keeps the reported window independent from deadline and English text', () => {
  for (const dir of ['outgoing', 'incoming']) {
    const info = udpOnce(udp(dir, effects));
    assert.equal(info.scope, effects.once_scope);
    assert.match(info.allow, /47 s.*may proceed.*checks.*unconfirmed/);
    assert.match(info.block, /47 s.*discarded/);
    assert.match(info.title, /no saved rule/);
    assert.equal(info.legacy, undefined);
  }
  const ask = udp(
    'outgoing',
    { ...effects, allow_once: 'discard_future_only' },
    { ask_rule: { id: 'ask', version: 2 } },
  );
  assert.match(udpOnce(ask).allow, /47 s.*Future sends only.*discarded.*must retry/);
  const incoming = udp('incoming', { ...effects, block_once: 'discard_may_reprompt' });
  assert.match(udpOnce(incoming).block, /Held packets only.*discarded.*prompt again/);
  assert.doesNotMatch(udpOnce(incoming).block, /47 s/);
  assert.match(udpOnce(incoming).allow, /47 s/);
  assert.equal(udpOnce({ ...ask, flow: { ...ask.flow, protocol: 'tcp' } }), undefined);
  assert.equal(udpOnce({ ...ask, attribution: { reported_wine: {} } }), undefined);
});
test('unknown packet evidence stays unavailable, even with an old whole-application sentence', () => {
  const once =
    'Allow Once permits later datagrams on this UDP tuple for 30 seconds. Already queued datagrams will be discarded.';
  for (const data of [
    undefined,
    null,
    [],
    {},
    { once_scope: 1, once_window_seconds: 0, allow_once: 'future', block_once: 'recheck' },
    { once_window_seconds: '52', block_once: 'new', allow_once: 'discard' },
  ]) {
    const info = udpOnce(
      udp('outgoing', data, { scope_previews: { once }, ask_rule: { id: 'ask', version: 2 } }),
    );
    assert.equal(info.legacy, once);
    assert.match(info.allow, /Duration unavailable.*effect unavailable/);
    assert.match(info.block, /Duration unavailable.*effect unavailable/);
  }
});
test('Remember uses the reviewed filter and lifetime, including expiry and process binding', () => {
  const now = Date.now();
  const event = udp('incoming', { ...effects, block_once: 'discard_may_reprompt' });
  const review = (action) => ({
    event_id: event.id,
    action,
    scope: 'persistent',
    network_zone: 'any',
    expires_at: new Date(now + 2300).toISOString(),
    rule: {
      expires: '0001-01-01T00:00:00Z',
      filter: { direction: 'incoming', protocol: '*', remote_address: '*', uid: 1002 },
    },
  });
  const reviews = { allow: review('allow'), block: review('block') };
  let info = udpRemember(event, reviews, now);
  assert.match(info.title, /permanent rule/);
  assert.match(
    info.scope,
    /UID 1002.*any protocol.*Any remote address.*Local port any.*Any network/,
  );
  assert.match(info.block, /Permanent.*discarded/);
  assert.doesNotMatch(info.block, /47 s|prompt again/);
  assert.equal(udpRemember(event, reviews, now + 2400), undefined);
  assert.equal(udpRemember({ ...event, id: 'new' }, reviews, now), undefined);
  for (const p of Object.values(reviews)) {
    p.scope = 'application';
    p.duration_seconds = 180;
    p.network_zone = 'local';
    p.rule.expires = new Date(now + 180000).toISOString();
    Object.assign(p.rule.filter, {
      remote_address: '192.0.2.4',
      protocol: 'udp',
      local_port: 5278,
      process: { pid: 973 },
    });
  }
  info = udpRemember(event, reviews, now);
  assert.match(info.scope, /PID 973.*exit.*UDP.*192.0.2.4.*Local port 5278.*Local Network/);
  assert.match(info.allow, /3 min.*may proceed/);
  assert.match(info.block, /3 min.*discarded/);
  assert.equal(udpRemember(event, { block: reviews.block }, now).allow, 'Review unavailable');
  reviews.block.replaces = { id: 'existing', version: 3 };
  reviews.block.rule.filter.interface_name = 'eth0';
  info = udpRemember(event, reviews, now);
  assert.equal(info.scope, '');
  assert.match(info.block, /Update existing rule.*Interface eth0/);
  assert.doesNotMatch(info.allow, /existing rule|eth0/);
  const old = udpRemember(udp('incoming', undefined), reviews, now);
  assert.match(old.allow, /3 min.*effect unavailable/);
  assert.match(old.block, /effect unavailable/);
});

test('direction is evidence, independent of endpoints and byte flow', () => {
  const flow = {
    direction: 'incoming',
    local: '[::1]:2',
    remote: '[2001:db8::1]:80',
    protocol: 'tcp',
  };
  assert.equal(connectionPresentation(flow).direction, 'Incoming');
  assert.match(
    connectionPresentation({ ...flow, direction: 'outgoing' }).relation,
    /This program → remote/,
  );
  assert.equal(
    connectionPresentation({ ...flow, direction: 'Unknown' }).direction,
    'Unknown direction',
  );
});
test('classification is not the scope of a remembered decision', () => {
  const zone = parseConnectionZone({
    state: 'known',
    zone: 'local',
    revision: 'r',
    source: 'configured-prefix',
    reason: 'Explicit',
  });
  assert.equal(
    connectionPresentation({ direction: 'incoming', network_scope: zone }).zone,
    'Local Network',
  );
  assert.match(permissionTarget('application', 'udp'), /Application.*Any network.*see rule expiry/);
  assert.match(permissionTarget('once', 'tcp'), /TCP connection/);
  assert.match(permissionTarget('once', 'udp'), /UDP.*daemon scope/);
  assert.equal(connectionPresentation({ direction: 'incoming' }).zone, 'Zone unavailable');
  assert.throws(() => parseConnectionZone({ state: 'known', zone: 'private' }));
});
test('pending event parser preserves authoritative classification, no guessed zone', () => {
  const reply = {
    version: 1,
    generation: 'g',
    mode: 'enforce',
    read_only: false,
    server_time: new Date().toISOString(),
    events: [
      {
        id: 'e',
        deadline: new Date(Date.now() + 10000).toISOString(),
        flow: {
          direction: 'incoming',
          protocol: 'udp',
          local: '127.0.0.1:1',
          remote: '10.0.0.1:2',
          network_scope: { state: 'unavailable', reason: 'Not configured' },
        },
        attribution: {},
        scope_previews: { once: 'Backend text' },
      },
    ],
  };
  const event = parseReply(reply).events[0];
  assert.equal(event.flow.network_scope.state, 'unavailable');
  assert.equal(event.flow.network_scope.zone, undefined);
  assert.equal(event.scope_previews.once, 'Backend text');
});
test('custom prefix classification is shown separately from automatic scope', () => {
  const scope = (basis, zone = 'local') =>
    parseConnectionZone({
      state: 'known',
      zone,
      revision: 'r',
      source: 'automatic-peer-v1',
      reason: 'x',
      basis,
    });
  assert.equal(scopeZoneText(scope('custom')), 'Local Network · custom classification');
  assert.equal(scopeZoneText(scope('automatic', 'internet')), 'Internet · automatic');
  assert.equal(scopeZoneText(scope(undefined)), 'Local Network · configured policy zone');
  assert.equal(scope('bogus').basis, undefined);
  assert.equal(
    scopeZoneText(
      parseConnectionZone({ state: 'unavailable', revision: 'r', source: 's', reason: 'no route' }),
    ),
    'no route',
  );
  const flow = { direction: 'outgoing', network_scope: scope('custom') };
  assert.equal(connectionPresentation(flow).zone, 'Local Network (custom)');
  assert.equal(
    connectionPresentation({ ...flow, network_scope: scope('automatic') }).zone,
    'Local Network',
  );
});
