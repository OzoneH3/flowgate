const test = require('node:test');
const assert = require('node:assert/strict');
const {
  TemporaryReview, narrowTemporary, offeredMatch, temporarySeconds, temporaryDuration, temporarySummary,
} = require('../dist/test/temporary-review.cjs');
const { remainingTime, temporaryForRow } = require('../dist/test/temporary-list.cjs');

const offer = {
  identities: ['application', 'process'], protocols: ['current', 'both'], networks: ['current'],
  ports: ['current', 'any'], addresses: ['current', 'any'],
};
const p = {
  id: 'key', lifetime: 'fixed', duration_seconds: 300, identity_scope: 'process',
  uid: 1001, pid: 24, start: '1', application: 'A', revision: 'r1', kind: 'wine',
  executable: '/fixture/a.exe', prefix: '/prefix/one', network_revision: 'n1',
  remote_address: '2001:db8::1', service_port: 443, protocol: 'udp',
};
const date = ms => new Date(ms).toISOString();
const preview = (action, changes = {}) => ({
  permission: { ...p, action, id: action, ...changes }, token: action, matching: action === 'allow' ? 8 : 9,
  expires_at: date(action === 'allow' ? 1000 : 900),
});

test('one selector distinguishes scoped time, legacy time, process, Once and saved rules', () => {
  for (const [value, label] of [[15, '15 s'], [30, '30 s'], [60, '1 min'], [300, '5 min'],
    [600, '10 min'], [1800, '30 min'], [3600, '1 hour']]) {
    assert.equal(temporarySeconds('temp-' + value), value);
    assert.equal(temporaryDuration(value), label);
  }
  for (const other of ['once', '300', 'session', 'temp-0', 'temp-0300', 'temp-300s', 'remember'])
    assert.equal(temporarySeconds(other), 0);
});

test('application-only eligibility requires a deliberate selection, never an implicit promotion', () => {
  assert.deepEqual(offeredMatch(narrowTemporary(offer), offer), {
    identity: 'process', address: 'current', port: 'current', protocol: 'current', network: 'current',
  });
  const only = { ...offer, identities: ['application'] };
  const draft = narrowTemporary(only);
  assert.equal(draft.identity, '');
  assert.equal(offeredMatch(draft, only), undefined);
  assert.equal(offeredMatch(narrowTemporary(offer), only), undefined);
  draft.identity = 'application';
  assert.deepEqual(offeredMatch(draft, only), draft);
  for (const [key, value] of Object.entries({ identity: 'user', network: 'any', protocol: 'tcp',
    address: '*', port: 'remote' }))
    assert.equal(offeredMatch({ ...draft, [key]: value }, only), undefined);
});

test('a late pair and an intervening draft reset cannot restore a previous action', async () => {
  const review = new TemporaryReview();
  let resolve;
  const delayed = new Promise(r => resolve = r);
  const old = review.prepare('A', async action => { await delayed; return preview(action); });
  await review.prepare('B', async action => preview(action, { service_port: 0 }));
  resolve();
  await old;
  assert.equal(review.reviewed('A', 50), undefined);
  assert.equal(review.reviewed('B', 50).block.permission.service_port, 0);
  review.reset();
  assert.equal(review.reviewed('B', 50), undefined);
});

test('matching estimates can drift while scope is fixed, earliest expiry and policy limit retire both actions', async () => {
  const review = new TemporaryReview();
  await review.prepare('A', async action => preview(action));
  assert.equal(review.reviewed('A', 899).block.matching, 9);
  assert.equal(review.reviewed('B', 899), undefined);
  assert.equal(review.reviewed('A', 900), undefined);
  await review.prepare('A', async action => preview(action, { policy_expires_at: date(125) }));
  assert.ok(review.reviewed('A', 124));
  assert.equal(review.reviewed('A', 125), undefined);
});

test('conflicts, asymmetric wildcard, action, process, prefix and network drift disable both choices', async () => {
  const review = new TemporaryReview();
  for (const edit of [{ identity_scope: 'application' }, { duration_seconds: 60 }, { action: 'allow' },
      { protocol: 'both' }, { remote_address: '*' }, { service_port: 0 }, { network_revision: 'other' },
      { wine_execution: { windows_pid: 20 } }, { prefix: '/prefix/two' }, { start: '20' }, { revision: 'r2' }]) {
    await review.prepare('K', async action => preview(action, action === 'block' ? edit : {}));
    assert.equal(review.reviewed('K', 10), undefined);
    assert.match(review.message, /changed/);
  }
  await review.prepare('K', async action => {
    if (action === 'block') throw Error('Conflicting permission');
    return preview(action);
  });
  assert.equal(review.reviewed('K', 10), undefined);
  assert.match(review.message, /Conflicting/);
});

test('scope disclosure distinguishes each wildcard combination and future launches', () => {
  for (const remote_address of ['*', p.remote_address]) for (const service_port of [0, 443]) {
    const text = temporarySummary({ ...p, remote_address, service_port });
    assert.match(text, remote_address === '*' ? /Any address/ : /This address/);
    assert.match(text, service_port ? /443/ : /[Aa]ny port|& port/);
  }
  assert.match(temporarySummary({ ...p, identity_scope: 'application', protocol: 'both' }), /instances.*launches.*TCP.*UDP/);
});

test('active inventory expires on daemon time and stays bound to executable, prefix, account and process generation', () => {
  const permission = { ...p, expires_at: date(300000) };
  assert.equal(remainingTime(permission, 28000), '4 min 32 s remaining');
  assert.equal(remainingTime(permission, 299999), '1 s remaining');
  assert.equal(remainingTime(permission, 300000), '');
  const app = { key: 'A', revision: p.revision, kind: p.kind, executable: p.executable, prefix: p.prefix };
  const proc = { uid: p.uid, pid: p.pid, start_ticks: p.start, application: app };
  const row = process => ({ kind: 'process', process });
  assert.ok(temporaryForRow(p, row(proc)));
  const other = row({ ...proc, start_ticks: '9' });
  assert.equal(temporaryForRow(p, other), false);
  const wide = { ...p, identity_scope: 'application' };
  assert.ok(temporaryForRow(wide, other));
  for (const changes of [{ key: 'B', executable: '/fixture/b.exe' }, { prefix: '/prefix/two' }, { revision: 'r2' }])
    assert.equal(temporaryForRow(wide, row({ ...proc, application: { ...app, ...changes } })), false);
  assert.equal(temporaryForRow(wide, row({ ...proc, uid: 1002 })), false);
  assert.equal(temporaryForRow(wide, null), false);
});
