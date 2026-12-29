const { test } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { RequestNotifications, plain, pending } = require('../dist/test/notifications.cjs');
const event = (id) => ({
  id,
  state: 'awaiting-decision',
  remainingMs: 10000,
  attribution: { application: { name: '<img> App\nName' } },
  flow: { direction: 'incoming', protocol: 'udp', remote: '[2001:db8::1]:44001' },
});
const state = (ids, generation = 'g') => ({
  control: { connected: true, readOnly: false, generation, events: ids.map(event) },
});
function setup(enabled = true) {
  let time = 0,
    notices = [],
    clicked = [],
    supported = true;
  const manager = new RequestNotifications(
    () => supported,
    (c) => {
      const n = new EventEmitter();
      n.content = c;
      n.show = () => {};
      n.close = () => n.emit('close');
      notices.push(n);
      return n;
    },
    (r) => clicked.push(r),
    () => time,
    () => enabled,
  );
  return {
    manager,
    notices,
    clicked,
    advance: (n) => (time += n),
    unsupported: () => (supported = false),
  };
}
test('generation identities deduplicate polls/reconnect; expiry and external resolution close notices', () => {
  const t = setup(),
    s = state(['a']);
  assert.equal(t.manager.status(false), 'Notifications follow desktop delivery and Do Not Disturb settings.');
  t.manager.update(s, false);
  assert.equal(t.manager.status(false), 'Notifications requested when inactive; desktop settings control delivery. Pending list remains authoritative.');
  assert.equal(t.manager.status(true), t.manager.status(false));
  for (let i = 0; i < 20; i++) t.manager.update(s, false);
  assert.equal(t.notices.length, 1);
  t.manager.update({ ...s, control: { ...s.control, connected: false } }, false);
  assert.equal(t.manager.counts().live, 0);
  t.advance(5000);
  t.manager.update(s, false);
  assert.equal(t.notices.length, 1);
  t.manager.update(state(['a'], 'new'), false);
  assert.equal(t.notices.length, 2);
  t.notices[0].emit('click');
  assert.deepEqual(t.clicked, [], 'Closed notification cannot open a replacement generation');
  t.notices[1].emit('click');
  assert.deepEqual(t.clicked[0], { generation: 'new', id: 'a', group: 'e:a' });
  t.manager.update(state([], 'new'), false);
  assert.equal(t.manager.counts().live, 0);
});
test('bursts summarized/rate-limited; active view no notification; all retention bounded', () => {
  const t = setup();
  t.manager.update(state(['active']), true);
  t.manager.update(state(['active']), false);
  assert.equal(t.notices.length, 0);
  t.manager.update(state(['1']), false);
  t.manager.update(state(['1', '2', '3']), false);
  assert.equal(t.notices.length, 1);
  t.advance(3000);
  t.manager.update(state(['1', '2', '3']), false);
  assert.match(t.notices[1].content.title, /3 pending/);
  t.notices[1].emit('click');
  assert.equal(t.clicked[0], undefined);
  for (let i = 0; i < 1000; i++) {
    t.advance(3000);
    t.manager.update(state([String(i)], String(i)), false);
  }
  assert(t.manager.counts().seen <= 512);
  assert(t.manager.counts().live <= 3);
  assert(t.manager.counts().queued <= 256);
});
test('suppression/failure keeps pending authoritative; metadata never carries markup', () => {
  const t = setup(),
    s = state(['a']);
  t.unsupported();
  t.manager.update(s, false);
  assert.equal(t.notices.length, 0);
  assert.equal(pending(s).length, 1);
  assert.equal(t.manager.status(true), 'Desktop notifications unavailable. Use the tray pending list.');
  assert.equal(t.manager.status(false), 'Desktop notifications unavailable. Open Pending requests in FlowGate.');
  assert.equal(plain('<b>name</b>\n'), ' b name /b ');
  const u = setup();
  u.manager.update(s, false);
  u.notices[0].emit('failed');
  assert.match(u.manager.status(true), /failed/);
  assert.equal(u.manager.status(false), u.manager.status(true));
  u.advance(10000);
  u.manager.update(s, false);
  assert.equal(u.notices.length, 1);
});

test('notices summarize by request group: 51 identical attempts are one notice', () => {
  const t = setup();
  const burst = (n) => ({
    control: {
      connected: true,
      readOnly: false,
      generation: 'g',
      events: Array.from({ length: n }, (_, i) => ({
        ...event('r' + i),
        request_group: 'same',
        first_seen: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString(),
      })),
    },
  });
  for (let n = 1; n <= 51; n++) {
    t.advance(5000);
    t.manager.update(burst(n), false);
  }
  assert.equal(t.notices.length, 1);
  t.advance(5000);
  t.manager.update(burst(51), false);
  assert.equal(t.notices.length, 1);
  t.notices[0].emit('click');
  assert.deepEqual(t.clicked[0], { generation: 'g', id: 'r0', group: 'g:same' });
  const u = setup(),
    s = burst(51);
  s.control.events.push(event('x'), event('y'));
  u.manager.update(s, false);
  assert.match(u.notices[0].content.title, /3 pending requests/);
  assert.match(u.notices[0].content.body, /53 connection attempts/);
  const v = setup();
  v.manager.update(burst(51), false);
  assert.match(v.notices[0].content.body, /51 similar requests/);
  // Settled by policy re-evaluation: the group is gone and its notice closes.
  const settled = burst(51);
  for (const e of settled.control.events) e.state = 'allowed';
  v.manager.update(settled, false);
  assert.equal(v.manager.counts().live, 0);
});


test('a live burst stays coalesced and a later equivalent retry waits at most 30 s from dispatch', () => {
  const t = setup();
  const batch = (ids, token) => {
    const s = state(ids);
    for (const e of s.control.events) {
      e.request_group = 'app';
      e.block_group = token.repeat(128);
      e.block_group_count = ids.length;
    }
    return s;
  };
  const first = batch(['a','b'], 'a');
  t.manager.update(first, false);
  t.advance(4000);
  t.manager.update(batch(['b','c','d'], 'b'), false);
  assert.equal(t.notices.length, 1);
  for (const control of [{ connected: false }, { readOnly: true }, { reconciling: true }]) {
    t.manager.update({ control: { ...state([]).control, ...control } }, false);
    t.manager.update(first, false);
  }
  for (const e of first.control.events) e.attempt = { phase: 'submitting' };
  t.manager.update(first, false);
  t.manager.update(batch(['b','c'], 'c'), false);
  assert.equal(t.notices.length, 1);
  t.manager.update(state([]), false);
  t.manager.update(batch(['e','f'], 'd'), false);
  assert.equal(t.notices.length, 1);
  assert.equal(t.manager.counts().queued, 1);
  t.advance(25999);
  t.manager.update(batch(['f','g'], 'e'), false);
  assert.equal(t.notices.length, 1, 'retries do not reset or bypass the cooldown');
  t.advance(1);
  t.manager.update(batch(['g','h'], 'f'), false);
  assert.equal(t.notices.length, 2);
  t.notices[1].emit('click');
  assert.deepEqual(t.clicked, [{ generation: 'g', id: 'g', group: 'g:app' }]);
});
function retry(id, remainingMs = 45000) {
  const s = state([id]);
  Object.assign(s.control.events[0], { request_group: 'app', remainingMs });
  return s;
}
test('approaching deadlines release a retry early, and expiry or foreground review cancels it', () => {
  const t = setup();
  t.manager.update(retry('first'), false);
  t.manager.update(state([]), false);
  t.advance(5000);
  const s = retry('later', 5000);
  t.manager.update(s, false);
  assert.equal(pending(s).length, 1);
  assert.equal(t.notices.length, 1);
  t.advance(2000);
  t.manager.update(retry('later', 3000), false);
  assert.equal(t.notices.length, 2);
  t.manager.update(state([]), false);
  t.advance(4000);
  t.manager.update(retry('expired'), false);
  t.manager.update(retry('expired', 0), false);
  assert.equal(t.manager.counts().queued, 0);
  t.manager.update(retry('active'), false);
  t.manager.update(retry('active'), true);
  t.advance(30000);
  t.manager.update(retry('active'), false);
  assert.equal(t.notices.length, 2);
  assert.equal(t.manager.counts().recent, 0);
});
test('the cooldown never covers another destination, local service, policy, group or daemon', () => {
  for (const change of [
    (e) => { e.flow.remote = '[2001:db8::2]:443'; },
    // A changed incoming peer port still merits a notice, even at the
    // same peer address and the same local service.
    (e) => { e.flow.remote = '[2001:db8::1]:44002'; },
    (e) => { e.flow.local = '[2001:db8::1]:8080'; },
    (e) => { e.flow.protocol = 'tcp'; },
    (e) => { e.flow.direction = 'outgoing'; },
    (e) => { e.ask_rule = { id: 'new', version: 1 }; },
    (e) => { e.request_group = 'other'; },
    (_, c) => { c.generation = 'next'; },
  ]) {
    const t = setup(), s = retry('other');
    t.manager.update(retry('first'), false);
    t.manager.update(state([]), false);
    t.advance(3500);
    change(s.control.events[0], s.control);
    t.manager.update(s, false);
    assert.equal(t.notices.length, 2);
  }
});
test('ephemeral source ports do not re-alert, unrelated arrivals do and reconnect preserves a waiting retry', () => {
  const t = setup();
  const send = (id, port) => {
    const s = retry(id);
    Object.assign(s.control.events[0].flow, { direction: 'outgoing', local: '127.0.0.1:' + port });
    return s;
  };
  t.manager.update(send('first', 45001), false);
  t.manager.update(state([]), false);
  t.advance(4500);
  const s = send('retry', 45002);
  s.control.events.push(event('unrelated'));
  t.manager.update(s, false);
  assert.equal(t.notices.length, 2);
  t.notices[1].emit('click');
  assert.equal(t.clicked[0].id, 'unrelated');
  t.manager.update({ control: { ...state([]).control, connected: false } }, false);
  t.advance(4000);
  t.manager.update(send('retry', 45002), false);
  assert.equal(t.notices.length, 2);
  t.advance(22000);
  t.manager.update(send('retry', 45002), false);
  assert.equal(t.notices.length, 3);
  t.notices[2].emit('click');
  assert.equal(t.clicked[1].id, 'retry');
});
test('a different destination joining a queued retry is advertised with its own request id', () => {
  const t = setup();
  t.manager.update(retry('first'), false);
  t.manager.update(state([]), false);
  t.advance(4000);
  const s = retry('cooling');
  t.manager.update(s, false);
  const other = retry('other').control.events[0];
  other.flow.remote = '[2001:db8::99]:8443';
  s.control.events.push(other);
  t.manager.update(s, false);
  assert.equal(t.notices.length, 2);
  assert.match(t.notices[1].content.body, /::99\]:8443/);
  t.notices[1].emit('click');
  assert.equal(t.clicked[0].id, 'other');
});
test('an imminent deadline can precede the ordinary batch interval without starving other groups', () => {
  const t = setup();
  t.manager.update(retry('first'), false);
  t.advance(1000);
  const ordinary = event('ordinary');
  t.manager.update({ control: { ...state([]).control, events: [ordinary] } }, false);
  const s = retry('urgent', 1800);
  s.control.events.push(ordinary);
  t.manager.update(s, false);
  t.notices[1].emit('click');
  assert.equal(t.clicked[0].id, 'urgent');
  t.advance(2000);
  t.manager.update(state(['ordinary']), false);
  t.notices[2].emit('click');
  assert.equal(t.clicked[1].id, 'ordinary');
});
test('delivery failures do not silence later equivalent bursts and cooldown entries are bounded', () => {
  const t = setup();
  t.manager.update(retry('first'), false);
  t.notices[0].emit('failed');
  t.manager.update(state([]), false);
  t.advance(4000);
  t.manager.update(retry('later'), false);
  assert.equal(t.notices.length, 2);
  for (let i = 0; i < 6; i++) {
    const s = state(Array.from({ length: 150 }, (_, j) => i + '-' + j));
    for (const e of s.control.events) e.request_group = e.id;
    t.advance(3100);
    t.manager.update(s, false);
  }
  assert.equal(t.manager.counts().recent, 512);
  t.manager.close();
  assert.equal(t.manager.counts().recent, 0);
});
test('reported Wine retries coalesce by live presentation group without a block set', () => {
  const t = setup();
  const show = (ids, group) => {
    const s = state(ids);
    for (const e of s.control.events) {
      e.request_group = group;
      e.attribution = { reported_wine: { application: { name: 'Viewer.exe', prefix: '/prefix' } } };
    }
    t.manager.update(s, false);
    t.advance(4000);
  };
  show(['a','b'], 'a');
  show(['b','c'], 'a');
  assert.equal(t.notices.length, 1);
  show(['d'], 'd');
  assert.equal(t.notices.length, 2);
  assert.equal(t.manager.counts().live, 1);
});
test('popup-only delivery creates no desktop notifications while requests remain pending', () => {
  const t = setup(false);
  for (let i = 0; i < 20; i++) {
    t.manager.update(state(['a','b']), false);
    t.advance(5000);
  }
  assert.equal(t.notices.length,0);
  assert.deepEqual(t.manager.counts(),{seen:0,queued:0,live:0,recent:0});
  assert.equal(pending(state(['a','b'])).length,2,'pending requests still feed tray/popup');
  assert.equal(t.manager.status(true), 'System notifications off; permission requests use the popup and tray.');
  assert.equal(t.manager.status(false), 'System notifications off; permission requests use the popup.');
});

test('Wayland route preparation preserves the first pending request for notification after detection', () => {
  let enabled;
  const notices = [];
  const manager = new RequestNotifications(() => true, () => {
    const n = new EventEmitter();
    n.show = () => notices.push(n);
    n.close = () => {};
    return n;
  }, () => {}, () => 0, () => enabled);
  assert.match(manager.status(false), /^Checking/);
  manager.update(state(['first']), false);
  assert.equal(notices.length, 0);
  enabled = true;
  manager.update(state(['first']), false);
  manager.update(state(['first']), false);
  assert.equal(notices.length, 1);
  assert.match(manager.status(false), /^Notifications requested/);
});

test('temporary inventory and expiry cannot generate notices or suppress fresh actionable traffic', () => {
  const t = setup();
  const active = [{ id: 'temporary', action: 'block', identity_scope: 'application',
    direction: 'incoming', protocol: 'udp', remote_address: '*', service_port: 0 }];
  const inventory = (s, rows = active) => {
    s.control.scoped_temporary_capability = 'scoped-temporary-v1';
    s.control.scopedTemporaryPermissions = rows;
    return s;
  };
  const initial = state(Array.from({ length: 8 }, (_, i) => String(i)));
  for (const e of initial.control.events) e.request_group = 'app';
  t.manager.update(inventory(initial, []), false);
  assert.equal(pending(initial).length, 8);
  assert.equal(t.notices.length, 1);
  const closed = inventory(initial);
  for (const e of closed.control.events) e.state = 'blocked';
  t.manager.update(closed, false);
  assert.equal(t.manager.counts().live, 0);
  assert.equal(pending(closed).length, 0);
  for (let i = 0; i < 59; i++) {
    t.advance(5000);
    t.manager.update(inventory(state([])), false);
  }
  assert.equal(t.notices.length, 1);
  // A new daemon request always goes to review, regardless of what the
  // displayed application-wide permission might appear to cover.
  const different = inventory(retry('other'));
  different.control.events[0].flow.remote = '[2001:db8::8]:44001';
  t.manager.update(different, false);
  assert.equal(pending(different).length, 1);
  assert.equal(t.notices.length, 2);
  t.advance(5000);
  t.manager.update(inventory(state([]), []), false);
  assert.equal(t.notices.length, 2);
  t.manager.update(inventory(retry('post-expiry'), []), false);
  assert.equal(t.notices.length, 3);
  t.notices.at(-1).emit('click');
  assert.equal(t.clicked.at(-1).id, 'post-expiry');
});
