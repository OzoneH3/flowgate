const { socketDirectory } = require('./socket-directory.cjs');
// Synthetic transport faults only. Real enforcement evidence is acceptance.mjs.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { Backend } = require('../dist/test/backend.cjs');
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
