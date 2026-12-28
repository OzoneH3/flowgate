const { socketDirectory } = require('./socket-directory.cjs');
// Synthetic transport faults only. Real enforcement evidence is acceptance.mjs.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { Backend, call } = require('../dist/test/backend.cjs');
async function fixture(t, handler) {
  const dir = socketDirectory();
  const endpoint = path.join(dir, 'api');
  const server = net.createServer((s) => s.once('data', (data) => handler(s, JSON.parse(data))));
  await new Promise((r) => server.listen(endpoint, r));
  t.after(() => {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return endpoint;
}
const event = () => ({
  id: 'request-1',
  state: 'awaiting-decision',
  deadline: new Date(Date.now() + 60000).toISOString(),
  flow: {},
  attribution: {},
  scope_previews: { once: 'Exact backend scope' },
});
const response = (e) => ({
  version: 1,
  generation: 'gen-1',
  read_only: false,
  mode: 'isolated-lab',
  server_time: new Date().toISOString(),
  events: [e],
});
const answer = { generation: 'gen-1', id: 'request-1', action: 'allow', scope: 'once' };

test('clock provenance follows the accepted primary list while a newer reply is in flight', async t => {
  const { b, next } = await wakeFixture(t, false);
  const first = b.pollControl();
  const at = new Date(Date.now() - 10).toISOString();
  (await next('list')).reply(17, { server_time: at });
  await first;
  const pending = b.pollControl();
  const later = await next('list');
  const frame = b.view();
  const newer = new Date().toISOString();
  later.reply(18, { server_time: newer });
  await pending;
  assert.deepEqual(frame.control.clockAnchor, { serverTime: at, snapshotRevision: '17' });
  assert.deepEqual(b.view().control.clockAnchor, { serverTime: newer, snapshotRevision: '18' });
});

test('one publication uses one server clock even across a countdown boundary', () => {
  const b = new Backend('', undefined, () => {});
  const start = Date.parse('2026-03-01T12:00:00Z');
  const current = { ...event(), deadline: new Date(start + 1001).toISOString() };
  b.reply = { ...response(current), events: [current, { ...current, id: 'two' },
    { ...current, id: 'ended', deadline: new Date(start).toISOString() }] };
  let time = start + 0.75;
  b.now = () => time++;
  const { control } = b.view();
  assert.equal(control.serverNow, start + 0.75);
  assert.deepEqual(control.events.map(e => e.remainingMs), [1000.25, 1000.25, 0]);
  assert.deepEqual(b.view().control.events.map(e => e.remainingMs), [999.25, 999.25, 0]);
});

// Keep the regular list timer under test control. Any extra list below must
// have come from the hint or an explicit refresh.
async function wakeFixture(t, capable = true) {
  const requests = [];
  const until = async (fn) => {
    for (let i = 0; i < 200; i++) {
      if (fn()) return;
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.fail('Timed out waiting for control request');
  };
  const endpoint = await fixture(t, (socket, q) => {
    assert(['list', 'pending-wait'].includes(q.operation), 'no decision from a hint');
    requests.push({socket, q});
  });
  const b = new Backend(endpoint + '-offline', endpoint, () => {});
  const next = async (operation) => {
    await until(() => requests.length);
    const {socket, q} = requests.shift();
    assert.equal(q.operation, operation);
    return {
      q, socket,
      reply(revision, override = {}) {
        socket.end(JSON.stringify({
          ...response(event()), events: [], read_only: operation === 'pending-wait',
          capabilities: capable ? ['pending-wakeup-v1'] : [],
          snapshot_revision: String(revision), snapshot_at: new Date().toISOString(),
          ...override,
        }) + '\n');
      },
    };
  };
  t.mock.timers.enable({apis: ['setInterval']});
  t.after(() => b.stop());
  b.start();
  (await next('list')).reply(1);
  await until(() => b.view().control.connected);
  return {b, next, requests, until};
}

test('a pending wake only reads the list, which owns the request and its generation', async (t) => {
  const {b, next, until} = await wakeFixture(t);
  const first = await next('pending-wait');
  assert.equal(first.q.after_snapshot, '1');
  assert.equal(first.q.generation, 'gen-1');
  first.reply(2, {events: [{...event(), id: 'hint-only'}]});
  const list = await next('list');
  assert.equal(b.view().control.events.length, 0);
  list.reply(2, {events: [event()]});
  const second = await next('pending-wait');
  assert.equal(second.q.after_snapshot, '2');
  assert.deepEqual(b.view().control.events.map(e => e.id), ['request-1']);
  b.stop();
  await until(() => second.socket.destroyed);
});

for (const fresh of [false, true]) {
  test('pending wake during a ' + (fresh ? 'fresh' : 'stale') + ' list coalesces correctly', async (t) => {
    const {b, next} = await wakeFixture(t);
    const waiting = await next('pending-wait');
    const refresh = b.pollControl();
    const running = await next('list');
    waiting.reply(3);
    running.reply(fresh ? 3 : 2);
    await refresh;
    if (!fresh) (await next('list')).reply(3);
    assert.equal((await next('pending-wait')).q.after_snapshot, '3');
  });
}

test('lost and wrong-generation hints leave regular polling and the pending list intact', async (t) => {
  const {b, next, until} = await wakeFixture(t);
  (await next('pending-wait')).socket.destroy();
  await until(() => !b.pendingWait);
  t.mock.timers.tick(750);
  (await next('list')).reply(2, {events: [event()]});
  (await next('pending-wait')).reply(3, {generation: 'wrong'});
  await until(() => !b.pendingWait);
  assert.equal(b.view().control.events[0].id, 'request-1');
  assert.equal(b.view().control.generation, 'gen-1');
  assert.equal(b.view().control.connected, true);
  t.mock.timers.tick(750);
  (await next('list')).reply(1, {generation: 'gen-2'});
  const nextWait = await next('pending-wait');
  assert.equal(nextWait.q.after_snapshot, '1');
  assert.equal(nextWait.q.generation, 'gen-2');
});

test('a daemon without the pending capability receives only regular lists', async (t) => {
  const {b, next, requests} = await wakeFixture(t, false);
  t.mock.timers.tick(750);
  (await next('list')).reply(2, {events: [event()]});
  await b.pollControl();
  assert.equal(b.view().control.events.length, 1);
  assert.equal(requests.length, 0);
});

test('ambiguous acknowledgement locks request, reconnect never replays', async (t) => {
  let decisions = 0;
  const e = event();
  const endpoint = await fixture(t, (s, q) => {
    if (q.operation === 'decide') {
      assert.equal(q.generation, 'gen-1');
      decisions++;
      s.end();
    } else s.end(JSON.stringify(response(e)) + '\n');
  });
  const b = new Backend(endpoint, endpoint, () => {});
  await b.pollControl();
  const result = await b.decide(answer);
  assert.equal(result.phase, 'unknown');
  await new Promise((r) => setTimeout(r, 30));
  await b.pollControl();
  await assert.rejects(() => b.decide(answer));
  assert.equal(decisions, 1);
  b.stop();
});
test('simultaneous opposing clicks send one backend operation', async (t) => {
  let decisions = 0;
  const e = event();
  const endpoint = await fixture(t, (s, q) => {
    if (q.operation === 'decide') {
      decisions++;
      setTimeout(
        () =>
          s.end(
            JSON.stringify({
              ...response(e),
              decision: { ...e, state: 'allowed', reason: 'ack' },
            }) + '\n',
          ),
        30,
      );
    } else s.end(JSON.stringify(response(e)) + '\n');
  });
  const b = new Backend(endpoint, endpoint, () => {});
  await b.pollControl();
  const results = await Promise.allSettled([
    b.decide(answer),
    b.decide({ ...answer, action: 'block' }),
  ]);
  assert.equal(decisions, 1);
  assert.equal(results.filter((r) => r.status === 'rejected').length, 1);
  b.stop();
  await new Promise((r) => setTimeout(r, 30));
});
test('wrong generation acknowledgement is never reported as success', async (t) => {
  const e = event();
  const endpoint = await fixture(t, (s, q) =>
    s.end(
      JSON.stringify(
        q.operation === 'decide'
          ? { ...response(e), generation: 'new', decision: { ...e, state: 'allowed' } }
          : response(e),
      ) + '\n',
    ),
  );
  const b = new Backend(endpoint, endpoint, () => {});
  await b.pollControl();
  assert.equal((await b.decide(answer)).phase, 'unknown');
  b.stop();
  await new Promise((r) => setTimeout(r, 30));
});

test('host-control response without active status cannot enable decisions', async (t) => {
  let decisions = 0;
  const e = event();
  const endpoint = await fixture(t, (s, q) => {
    if (q.operation === 'decide') decisions++;
    s.end(JSON.stringify({ ...response(e), mode: 'host-enforcement' }) + '\n');
  });
  const b = new Backend(endpoint, endpoint, () => {});
  await b.pollControl();
  assert.equal(b.view().control.readOnly, true);
  await assert.rejects(() => b.decide(answer));
  assert.equal(decisions, 0);
  b.stop();
});
test('daemon stored-rule grant is independent of decisions; companion and malformed grants fail closed', async (t) => {
  let role = 'primary',
    mutations = 0;
  const endpoint = await fixture(t, (s, q) => {
    if (q.operation !== 'list') mutations++;
    const r = {
      ...response(event()),
      mode: role === 'companion' ? 'host-monitor' : 'daemon-monitor',
      backend_mode: 'daemon-monitor',
      read_only: role === 'companion',
      capabilities: ['explicit-administrator-v1'],
      permissions: {
        role: 'administrator',
        observation_scope: 'machine',
        policy_scope: 'machine',
        can_manage_rules: role !== 'companion',
        can_decide: false,
      },
      enforcement: { state: 'stopped' },
      rules: [
        {
          id: 'stored',
          version: 0,
          filter: {
            application: 'a',
            revision: 'r',
            uid: 0,
            direction: 'incoming',
            protocol: 'tcp',
          },
        },
      ],
    };
    if (role === 'invalid') r.permissions.can_decide = 'true';
    if (role === 'missing') delete r.permissions;
    s.end(JSON.stringify(r) + '\n');
  });
  const b = new Backend(endpoint, endpoint, () => {});
  const { Rules } = require('../dist/test/rules.cjs');
  const rules = new Rules(b);
  await b.pollControl();
  assert.equal(b.view().control.connected, true);
  assert.equal(b.view().control.readOnly, false);
  assert.equal((await rules.draft({ id: 'stored' })).rule.id, 'stored');
  await assert.rejects(() => b.decide(answer), /no longer actionable/);
  assert.equal(mutations, 0);
  role = 'companion';
  await b.pollControl();
  await assert.rejects(() => rules.draft({ id: 'stored' }), /read-only/);
  assert.equal(b.view().control.enforcement.state, 'stopped');
  for (role of ['invalid', 'missing']) {
    await b.pollControl();
    assert.equal(b.view().control.connected, false);
    await assert.rejects(() => b.decide(answer));
  }
  assert.equal(mutations, 0);
  b.stop();
});

test('popup refresh joins policy in flight then obtains a corresponding Activity snapshot', async () => {
  const b = Object.create(Backend.prototype),
    trace = [];
  b.readPolicy = async () => {
    trace.push('policy-start');
    await new Promise((r) => setTimeout(r, 5));
    trace.push('policy-end');
  };
  b.readObserver = async () => {
    trace.push('activity-after-policy');
  };
  b.pollControl = async () => {
    void b.pollPolicy();
  };
  b.publishPair = () => {};
  b.emit = () => {};
  b.view = () => ({ ready: true });
  const first = b.pollPolicy(),
    second = b.pollPolicy(true);
  assert.equal(first, second);
  assert.deepEqual(await b.refreshRuleContext(), { ready: true });
  assert.deepEqual(trace, ['policy-start', 'policy-end', 'activity-after-policy']);
});

test('a retained failed connection keeps its separate retry grant only for this generation', async t => {
  const scope = 'wine-process';
  const request = {
    ...event(), wine_retry_review_until: new Date(Date.now() + 90000).toISOString(),
    attribution: { reported_wine: { application: { key: 'alpha', name: 'Alpha.exe', executable: '/a/Alpha.exe', revision: 'v1', kind: 'wine' } } },
    scope_previews: { [scope]: 'This running process' },
  };
  let generation = 'gen-1', events = [request], choices = 0;
  const endpoint = await fixture(t, (s, q) => {
    const r = { ...response(request), generation, events, capabilities: ['wine-retry-consent-v1'] };
    if (q.operation === 'wine-retry-consent') {
      choices++;
      r.wine_retry_scope = scope;
      r.decision = { ...request, state: 'rechecking', scope_previews: {} };
      events = [{ ...request, state: 'expired', wine_retry_review_until: undefined,
        revalidation: {code: 'identity_changed', reason: 'Binding changed', checked_at: r.server_time, changes: []} }];
    }
    s.end(JSON.stringify(r) + '\n');
  });
  const b = new Backend(endpoint, endpoint, () => {});
  t.after(() => b.stop());
  await b.pollControl();
  const grant = await b.decide({ ...answer, scope });
  assert.equal(grant.phase, 'acknowledged');
  await b.pollControl();
  assert.equal(b.view().control.events[0].reviewFailure.code, 'identity_changed');
  events = [];
  await b.pollControl();
  assert.deepEqual(b.view().control.events[0].attempt, grant);
  generation = 'gen-2';
  events = [request];
  await b.pollControl();
  assert.equal(b.view().control.events[0].attempt, undefined);
  assert.equal(choices, 1);
});

for (const scope of ['wine-retries', 'wine-process']) {
  test(scope + ' records retry consent after the packet deadline', async t => {
    const e = { ...event(), state: 'expired', deadline: new Date(Date.now() - 1000).toISOString(),
      wine_retry_review_until: new Date(Date.now() + 29000).toISOString(),
      attribution: { reported_wine: { application: { key: 'alpha', name: 'Alpha.exe', executable: '/a/Alpha.exe', revision: 'v1', kind: 'wine' } } },
      scope_previews: { once: 'This connection', [scope]: 'This running process' } };
    let choices = 0;
    const endpoint = await fixture(t, (s, q) => {
      const r = { ...response(e), capabilities: ['wine-retry-consent-v1'] };
      if (q.operation === 'wine-retry-consent') {
        choices++;
        assert.deepEqual([q.generation, q.id, q.action, q.scope], ['gen-1', e.id, 'allow', scope]);
        r.wine_retry_scope = scope;
        r.decision = { ...e, state: 'expired' };
      }
      s.end(JSON.stringify(r) + '\n');
    });
    const b = new Backend(endpoint, endpoint, () => {});
    await b.pollControl();
    const result = await b.decide({ ...answer, scope });
    assert.equal(result.phase, 'acknowledged');
    assert.match(result.message, /Retry permission recorded/);
    assert.equal(choices, 1);
    b.stop();
    await new Promise(resolve => setTimeout(resolve, 30));
  });
}

for (const mode of ['saved', 'read-only', 'not offered', 'lost reply', 'old generation', 'wrong scope', 'wrong prefix', 'wrong port', 'wrong uid', 'wrong zone', 'publication error']) {
  test('Always allow Wine · ' + mode, async t => {
    const app = { name:'alpha.exe', executable:'/apps/alpha.exe', key:'key', revision:'v1', kind:'wine', prefix:'/prefix-a' };
    const e = {...event(), attribution:{reported_wine:{application:app, uid:1000}},
      flow:{protocol:'tcp',direction:'outgoing',local:'192.0.2.1:3100',remote:'198.51.100.2:443',
        network_scope:{state:'known',zone:'internet',source:'automatic-peer-v1',revision:'zone1'}}};
    if (mode !== 'not offered') e.scope_previews['wine-always'] = 'Future launches';
    const permissions = {role:'user',observation_scope:'self',policy_scope:'self',can_manage_rules:mode!=='read-only',can_decide:true};
    const request = {...answer, scope:'wine-always'};
    let sends = 0;
    const endpoint = await fixture(t, (s,q) => {
      const r = {...response(e),permissions};
      if (q.operation === 'decide') {
        sends++;
        assert.deepEqual([q.id,q.generation,q.action,q.scope],[request.id,request.generation,'allow','wine-always']);
        if (mode === 'lost reply') return s.end();
        const rule = {schema:10,id:'user:'+e.id,priority:100,version:1,action:'allow',executable:app.executable,
          filter:{uid:1000,application:app.key,revision:app.revision,direction:'outgoing',protocol:'tcp',remote_port:443,
            network_zone:'internet',zone_model:'automatic-peer-v1',wine_reported_prefix:app.prefix}};
        if (mode === 'wrong scope') rule.schema = 9;
        if (mode === 'wrong prefix') rule.filter.wine_reported_prefix='/prefix-b';
        if (mode === 'wrong port') rule.filter.remote_port=8443;
        if (mode === 'wrong uid') rule.filter.uid=1001;
        if (mode === 'wrong zone') rule.filter.network_zone='local';
        if (mode === 'old generation') r.generation='old';
        if (mode === 'publication error') Object.assign(r, {error_code:'snapshot_unavailable',error:'Refresh to verify'});
        r.decision = {...e,state:'allowed',rule:rule.id};
        r.saved_rule = rule;
      }
      s.end(JSON.stringify(r)+'\n');
    });
    const b = new Backend(endpoint,endpoint,()=>{});
    t.after(()=>b.stop());
    await b.pollControl();
    assert.equal(sends,0);
    if (mode === 'read-only' || mode === 'not offered') {
      await assert.rejects(() => b.decide(request));
      assert.equal(sends,0);
      return;
    }
    const result = await b.decide(request);
    assert.equal(result.phase, mode==='saved'?'acknowledged':'unknown', result.message);
    await b.pollControl();
    assert.equal(sends,1);
  });
}

test('large inventories include every rule and state while other replies stay bounded', async t => {
  const rules = Array.from({ length: 8300 }, (_, i) => ({
    id: 'entry-' + i, schema: 2, version: 1, action: 'block', executable: '/' + 'x'.repeat(150),
    priority: 100, disabled: false, created: '2026-01-01T00:00:00Z', expires: '0001-01-01T00:00:00Z',
    filter: { application: 'fixture', revision: 'v1', uid: 1000, direction: 'outgoing', protocol: 'tcp', remote_port: i + 1 },
  }));
  const rule_states = Object.fromEntries(rules.map(({ id }) =>
    [id, { target_scope: 'application', state: 'active', reason: 'fixture' }]));
  const payload = JSON.stringify({ ...response(event()), rules, rule_states }) + '\n';
  assert.ok(Buffer.byteLength(payload) > 4 * 1024 * 1024);
  assert.ok(Buffer.byteLength(JSON.stringify(rules)) < 4 * 1024 * 1024);
  const api = await fixture(t, socket => {
    socket.on('error', () => {}); // The oversized unrelated reply closes early.
    socket.end(payload);
  });
  const result = await call(api, { operation: 'list' });
  assert.equal(result.rules.length, rules.length);
  assert.equal(result.rule_states['entry-8299'].state, 'active');
  await assert.rejects(call(api, { operation: 'rule-preview' }), /exceeds 4 MiB/);
});

test('hidden dashboards cancel inventory reads, keep control live and share one loop on restore', async t => {
  const reads = [];
  const observer = await fixture(t, socket => reads.push(socket));
  const control = await fixture(t, socket => socket.end(JSON.stringify(response(event()))+'\n'));
  const b = new Backend(observer,control,()=>{});
  t.after(() => b.stop());
  t.mock.timers.enable({apis:['setInterval']});
  b.start(false);
  await b.pollControl();
  assert.equal(b.view().control.events[0].id,'request-1');
  t.mock.timers.tick(3000);
  await b.pollControl();
  assert.equal(reads.length,0);
  const wait = async n => {
    for(let i=0;i<100 && reads.length<n;i++) await new Promise(resolve=>setTimeout(resolve,5));
    assert.equal(reads.length,n);
  };
  for (let i=1;i<=5;i++) {
    b.setActivityVisible(true);
    b.setActivityVisible(true);
    await wait(i);
    const flight = b.pollObserver();
    b.setActivityVisible(false);
    await flight;
    assert.equal(b.view().observation.activity,undefined);
    assert.equal(b.view().observation.connected,false);
    t.mock.timers.tick(1500);
    await b.pollControl();
    assert.equal(reads.length,i);
  }
  b.setActivityVisible(true);
  await wait(6);
  const now=new Date().toISOString();
  reads[5].end(JSON.stringify({...response(event()),mode:'host-monitor',read_only:true,
    activity:{complete:true,sequence:1,collected:now,rows:[],processes:{}}})+'\n');
  await b.pollObserver();
  assert.equal(b.view().observation.activity.sequence,1);
  b.setActivityVisible(false);
  assert.equal(b.view().observation.activity,undefined);
});

const observerReply = (sequence, activity={}, fields={}) => {
  const now=new Date().toISOString();
  return {version:1, generation:'gen-1', read_only:true, mode:'host-monitor', peer_uid:42,
    permissions:{role:'administrator',observation_scope:'machine',policy_scope:'machine',
      can_manage_rules:false, can_decide:false}, capabilities:['explicit-administrator-v1'],
    server_time:now, activity:{sequence,collected:now,complete:true,rows:[],processes:{},...activity},...fields};
};
test('current partial observations, scoped size failures, recovery and authoritative empty', async t=>{
  let reply;
  const path=await fixture(t, socket=>reply ? socket.end(JSON.stringify(reply)+'\n') : socket.destroy());
  const b=new Backend(path,undefined,()=>{});
  t.after(()=>b.stop());
  const read=async r=>{reply=r;await b.pollObserver();return b.view().observation;};
  const rows=[{id:'one',socket:{protocol:'tcp'},traffic:{},owners:[]}];
  const full=await read(observerReply(1,{rows}));
  assert.equal(full.activity.rows.length,1);
  const large={complete:false,error:'Snapshot exceeded 3 MiB response budget'};
  const previous=await read(observerReply(2,large));
  assert.equal(previous.connected,false);
  assert.equal(previous.activity,undefined);
  assert.equal(previous.lastVerifiedAt,full.activity.collected);
  const issues=['Activity truncated at 3 MiB snapshot budget'];
  const partial=await read(observerReply(3,{rows,complete:false,issues}));
  assert.equal(partial.activity.rows.length,1);
  assert.deepEqual(partial.activity.issues,issues);
  assert.equal(partial.lastVerifiedAt,undefined);
  assert.equal((await read(observerReply(4,{complete:false,issues}))).activity.complete,false);
  const empty=await read(observerReply(5));
  assert.equal(empty.connected,true);
  assert.equal(empty.activity.complete,true);
  assert.equal(empty.activity.rows.length,0);
  assert.match((await read(observerReply(2,{rows}))).message,/Older/);
  assert.equal((await read(observerReply(6,{rows}))).activity.sequence,6);
  assert.equal((await read(null)).capabilities,undefined);
  assert.equal((await read(observerReply(7,large))).lastVerifiedAt,undefined);
  assert.match((await read(observerReply(8,{}, {activity:undefined}))).message,/does not provide/);
  assert.equal((await read(observerReply(1,{rows},{generation:'gen-2'}))).activity.sequence,1);
  const legacy=await read(observerReply(2,{rows},{generation:'gen-2',capabilities:[],permissions:undefined,peer_uid:undefined}));
  assert.equal(legacy.activity.rows.length,1);
  assert.equal((await read(observerReply(3,large,{generation:'gen-2',capabilities:[],permissions:undefined,peer_uid:undefined}))).lastVerifiedAt,undefined);
});
test('legacy last-seen permission cannot cross contexts or outlive the freshness bound', async t=>{
  let reply;
  const path=await fixture(t,socket=>socket.end(JSON.stringify(reply)+'\n'));
  const b=new Backend(path,undefined,()=>{});
  t.after(()=>b.stop());
  const reduced={...observerReply(1).permissions,observation_scope:'self',role:'user'};
  let i=0;
  for (const fields of [{permissions:reduced},{peer_uid:53},{generation:'gen-2'},
    {capabilities:[]},{server_time:new Date(Date.now()+60000).toISOString()},{error:'forbidden'}]) {
    reply=observerReply(++i);
    await b.pollObserver();
    const before=b.view().observation;
    reply=observerReply(++i,{complete:false,error:'Snapshot exceeded 3 MiB response budget'},fields);
    await b.pollObserver();
    const after=b.view().observation;
    assert.equal(after.activity,undefined);
    assert.equal(after.lastVerifiedAt,undefined);
    assert.notEqual(after.context,before.context);
  }
  reply=observerReply(++i);
  await b.pollObserver();
  const before=b.view().observation;
  reply=observerReply(i,{}, {permissions:reduced});
  await b.pollObserver();
  assert.notEqual(b.view().observation.context,before.context);
});
test('hidden reviews release one-shot data and launch artwork wakes without waiting to show a card',async t=>{
  let launch=false, generation='gen-1', reads=0;
  const observer=await fixture(t,socket=>socket.end(JSON.stringify(observerReply(++reads,{}, {generation}))+'\n'));
  const control=await fixture(t,socket=>{
    const e=event();
    if(launch)e.attribution.provenance={evidence:'verified',group:'g',role:'helper',
      launch:{kind:'umu',game:{status:'verified-file',name:'A'}}};
    socket.end(JSON.stringify({...response(e),generation})+'\n');
  });
  const b=new Backend(observer,control,()=>{});
  t.after(()=>b.stop());
  t.mock.timers.enable({apis:['setInterval']});
  b.start(false);
  await b.pollControl();
  assert.equal(b.view().observation.paused,true);
  await b.ruleMutation(async()=>{});
  assert.equal(reads,1);
  assert.equal(b.view().observation.paused,true);
  await b.openFutureRule(()=>assert.equal(b.view().observation.connected,true));
  assert.equal(b.view().observation.activity,undefined);
  launch=true;
  await b.pollControl();
  for(let i=0;i<100&&!b.view().observation.connected;i++)await new Promise(r=>setTimeout(r,5));
  assert.equal(b.view().observation.connected,true);
  launch=false;
  await b.pollControl();
  assert.equal(b.view().observation.paused,true);
  generation='gen-2';
  await b.pollControl();
  b.setActivityVisible(true);
  await b.pollObserver();
  assert.equal(b.view().observation.generation,'gen-2');
});
test('omit Activity only after negotiation on this control endpoint, reset on failure',async t=>{
  const seen=[];
  let capability=true, fail=false;
  const control=await fixture(t,(socket,q)=>{
    seen.push(q);
    if(fail)return socket.destroy();
    socket.end(JSON.stringify({...response(event()),mode:'host-enforcement',
      capabilities:capability?['list-omit-activity-v1']:[],activity:q.omit_activity?undefined:observerReply(1).activity})+'\n');
  });
  const b=new Backend(control+'-offline',control,()=>{});
  t.after(()=>b.stop());
  await b.pollControl();
  await b.pollControl();
  fail=true;
  await b.pollControl();
  fail=false;
  capability=false;
  await b.pollControl();
  await b.pollControl();
  assert.deepEqual(seen.map(q=>q.omit_activity),[undefined,true,true,undefined,undefined]);
  assert.equal(b.view().observation.activity,undefined);
  assert.equal(b.view().control.events[0].id,'request-1');
});
test('transport interruption retires data but only the same principal can recover selection',async t=>{
  let reply;
  const path=await fixture(t,socket=>reply?socket.end(JSON.stringify(reply)+'\n'):socket.destroy());
  const b=new Backend(path,undefined,()=>{});
  t.after(()=>b.stop());
  async function read(next){
    reply=next;
    await b.pollObserver();
    return b.view().observation;
  }
  const first=await read(observerReply(1));
  const lost=await read(null);
  assert.notEqual(lost.context,first.context);
  assert.equal(lost.activity,undefined);
  assert.equal(lost.lastVerifiedAt,undefined);
  const resumed=await read(observerReply(2));
  assert.equal(resumed.selectionContext,first.selectionContext);
  const other=await read(observerReply(3,{}, {peer_uid:1001}));
  assert.notEqual(other.selectionContext,first.selectionContext);
});
