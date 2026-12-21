const { test } = require('node:test');
const assert = require('node:assert/strict');
const { describeRemember, checkReviewPair } = require('../dist/test/remember-preview.cjs');
const { parseDecisionPreview } = require('../dist/test/decision-remember.cjs');

const event = {
  id: 'q', flow: { protocol: 'udp', direction: 'outgoing' },
  attribution: { application: { name: 'Atlas', revision: 'r' } },
  ask_rule: { id: 'prompt', version: 3 },
  decision_effects: { allow_remember: 'discard_future_only', block_remember: 'discard' },
};
function preview(action, fields = {}, impact = 1) {
  const filter = {
    application: 'key', uid: 1001, revision: 'r', direction: 'outgoing', protocol: 'udp',
    remote_address: '203.0.113.7', remote_port: 443, ...fields,
  };
  return {
    token: 'token-' + action, event_id: event.id, action, scope: 'persistent', generation: 'gen',
    network_zone: filter.network_zone || 'any', zone_revision: 'zones', matching_pending: impact,
    connection_network: { state: 'known', zone: 'internet', revision: 'zones' },
    scope_preview: 'Not a scope input', summary: 'TCP incoming port 999 all users',
    expires_at: '2026-03-16T14:40:00Z',
    rule: {
      id: 'rule-' + action, version: 1, schema: filter.network_zone ? 4 : 2, action, filter,
      executable: '/opt/example', created: '2026-03-16T14:39:30Z', expires: '0001-01-01T00:00:00Z',
    },
  };
}
const pair = (filter, count) => ['allow','block'].map(a => preview(a, filter, count));
const fields = p => Object.fromEntries(p.fields);
test('the structured preview, never the prose, identifies the exact outgoing rule and both actions', () => {
  const p = describeRemember(event, ...pair({ network_zone: 'internet' }));
  assert.deepEqual(fields(p), {
    Application: 'Atlas', Account: 'UID 1001', Direction: 'Outgoing', Protocol: 'UDP',
    'Remote address': '203.0.113.7', 'Remote port': '443', Network: 'Internet', Revision: 'r',
  });
  assert.equal(p.title, 'Permanent rule');
  assert.equal(p.duration, 'No expiry');
  assert.deepEqual(p.changes, ['Keeps the Ask rule']);
  assert.equal(p.impact, '1 pending request matches');
  assert.equal(p.broad, false);
  assert.match(p.effects[0][1], /Future sends only.*retry/);
  assert.deepEqual(p.effects[1], ['Block', 'Queued packets discarded.']);
});
test('application-wide scope makes each wildcard explicit, including local vs remote service ports', () => {
  const broad = { protocol: '*', remote_address: '*', remote_port: 0 };
  const out = describeRemember(event, ...pair(broad, 2));
  assert.equal(fields(out)['Remote port'], 'Any');
  assert.equal(fields(out)['Remote address'], 'Any');
  assert.equal(fields(out).Protocol, 'Any (TCP or UDP)');
  assert.equal(fields(out).Network, 'Any');
  assert.equal(out.impact, '2 pending requests match');
  assert.equal(out.broad, true);
  const single = describeRemember(event, ...pair(broad, 1));
  assert.equal(single.matches, 1);
  assert.equal(out.matches, 2);
  assert.equal(single.notice, out.notice, 'live totals do not reflow the scope and TCP warning');
  assert.match(out.effects[1][1], /disconnect verified TCP/);
  for (const [port, expected] of [[0,'Any'], [3721,'3721']]) {
    const incoming = describeRemember({ ...event, flow: { direction: 'incoming', protocol: 'udp' } },
      ...pair({ ...broad, direction: 'incoming', local_port: port, network_zone: 'local' }));
    assert.equal(fields(incoming)['Local port'], expected);
    assert.ok(!('Remote port' in fields(incoming)));
    assert.equal(fields(incoming).Network, 'Local Network');
  }
});
test('temporary rule shows actual expiry, unreported count, Wine prefix and version behavior', () => {
  const e = { ...event, attribution: { application: { name: 'Example.exe', prefix: '/bottles/example' } } };
  const p = pair({ remote_address: '*', remote_port: 443 });
  for (const v of p) {
    delete v.matching_pending;
    v.scope = 'application';
    v.duration_seconds = 3600;
    v.rule.expires = '2026-03-16T15:39:30Z';
    v.rule.follows_updates = true;
  }
  const timed = describeRemember(e, ...p);
  assert.equal(timed.title, 'Temporary rule');
  assert.match(timed.duration, /^1 h/);
  assert.ok(timed.duration.includes(new Date(p[0].rule.expires).toLocaleString()));
  assert.equal(timed.impact, 'Match count unavailable');
  assert.equal(fields(timed)['Wine prefix'], '/bottles/example');
  assert.equal(fields(timed).Updates, 'Follow verified updates');
  assert.equal(fields(timed)['Remote port'], '443');
  for (const v of p) v.rule.follows_updates = false;
  assert.equal(fields(describeRemember(e, ...p)).Updates, 'This revision only');
});
test('process-lifetime rules describe one instance and do not claim a permanent application grant', () => {
  const previews = pair({ process: { pid: 44, start_ticks: '426', executable: '/opt/example' } });
  const result = describeRemember(event, ...previews);
  assert.equal(result.title, 'Process rule');
  assert.equal(result.duration, 'Until exit or restart');
  assert.equal(fields(result).Process, 'PID 44 · Atlas');
  assert.equal(fields(result).Instance, 'Start 426');
  assert.ok(!('Updates' in fields(result)));
  for (const p of previews) {
    p.duration_seconds = 600;
    p.rule.expires = '2026-03-16T14:49:30Z';
  }
  assert.match(describeRemember(event, ...previews).duration, /^10 min .*or until exit or restart/);
});
test('refuse incompatible action previews, including changes in scope, lifetime, update or impact', () => {
  for (const edit of [
    p => p.rule.filter.uid++, p => p.rule.filter.remote_port = 0, p => p.matching_pending++,
    p => p.duration_seconds = 600, p => p.rule.follows_updates = true,
    p => p.event_id = 'next', p => p.replaces = { id: 'prompt', version: 3 },
    p => p.zone_revision = 'new', p => p.token = 'token-allow',
  ]) {
    const [a,b] = pair();
    edit(b);
    assert.throws(() => checkReviewPair(a,b), /changed/);
  }
  for (const invalid of [{ uid: undefined }, { network_zone: 'unknown' }, { local_port: '443' }, { remote_port: -1 }])
    assert.throws(() => parseDecisionPreview({ ...preview('allow', invalid), network_zone: 'any' }), /Invalid decision preview scope/);
});
test('a legacy exact endpoint includes its port and never reads as an unrestricted port', () => {
  const legacy = pair({ remote: '[2001:db8::1]:443', remote_address: '', remote_port: 0 });
  const summary = fields(describeRemember(event, ...legacy));
  assert.equal(summary['Remote endpoint'], '[2001:db8::1]:443');
  assert.ok(!('Remote port' in summary));
});
test('unreported packet effects and a changed Ask revision remain explicit', () => {
  const actions = pair();
  for (const p of actions) p.replaces = { id: 'prompt', version: 4 };
  const p = describeRemember({ ...event, decision_effects: undefined }, ...actions);
  assert.deepEqual(p.changes, ['Updates an existing rule']);
  assert.deepEqual(p.effects.map(x => x[1]), ['Queued packet effect unavailable.', 'Queued packet effect unavailable.']);
});
