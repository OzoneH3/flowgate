const { socketDirectory } = require('./socket-directory.cjs');
// Synthetic transport/protocol cases; real Electron/controller evidence is delete.mjs.
const { test } = require('node:test'),
  assert = require('node:assert/strict'),
  net = require('node:net'),
  fs = require('node:fs'),
  path = require('node:path');
const { Rules } = require('../dist/test/rules.cjs');
const { call } = require('../dist/test/backend.cjs');
test('conditional delete: exact zero tokens, capabilities, errors, acknowledgements, response loss and uint64 refusal', async () => {
  const dir = socketDirectory(),
    socket = path.join(dir, 's');
  let mode = 'success',
    sent = [],
    polls = 0;
  const base = () => ({
    version: 1,
    generation: 'g',
    read_only: false,
    mode: 'host-enforcement',
    server_time: new Date().toISOString(),
  });
  const server = net.createServer((s) =>
    s.once('data', (b) => {
      const q = JSON.parse(b);
      sent.push(q);
      if (mode === 'lost') {
        s.destroy();
        return;
      }
      let r = { ...base(), deleted_rule: { id: q.id, version: q.expected_version } };
      if (mode.startsWith('error:'))
        r = { ...base(), error_code: mode.slice(6), error: 'Actual backend failure' };
      if (mode === 'wrong-id') r.deleted_rule.id = 'other';
      if (mode === 'wrong-version') r.deleted_rule.version = 1;
      if (mode === 'wrong-generation') r.generation = 'new';
      if (mode === 'missing-version') delete r.deleted_rule.version;
      if (mode === 'unsafe') {
        s.end(
          '{"version":1,"generation":"g","read_only":false,"server_time":"2026-10-17T12:00:00Z","rules":[{"version":18446744073709551615}]}\n',
        );
        return;
      }
      if (mode === 'legacy-zero') r = { ...base(), rules: [{ id: 'old' }] };
      s.end(JSON.stringify(r) + '\n');
    }),
  );
  await new Promise((r) => server.listen(socket, r));
  let control = {
    connected: true,
    readOnly: false,
    generation: 'g',
    capabilities: ['conditional-rule-delete-v1'],
  };
  const rules = new Rules({
      controller: socket,
      view: () => ({ control }),
      pollControl: async () => {
        polls++;
      },
    }),
    tokens = { generation: 'g', id: 'old', version: 0 };
  try {
    assert.equal((await rules.delete(tokens)).phase, 'acknowledged');
    assert.deepEqual(sent[0], {
      version: 1,
      operation: 'rule-delete',
      generation: 'g',
      id: 'old',
      expected_version: 0,
    });
    control.capabilities = [];
    await assert.rejects(() => rules.delete(tokens), /conditional-rule-delete/);
    assert.equal(sent.length, 1);
    control.capabilities = ['conditional-rule-delete-v1'];
    for (const code of [
      'version_conflict',
      'generation_conflict',
      'not_found',
      'forbidden',
      'read_only',
      'unavailable',
      'persistence_failed',
    ]) {
      mode = 'error:' + code;
      const r = await rules.delete(tokens);
      assert.equal(r.phase, 'rejected');
      assert.match(r.message, new RegExp(code));
      assert.match(r.message, /Actual backend failure/);
    }
    for (mode of ['wrong-id', 'wrong-version', 'wrong-generation', 'missing-version', 'lost']) {
      assert.equal((await rules.delete(tokens)).phase, 'unknown');
    }
    const count = sent.length;
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sent.length, count);
    assert.equal(polls, count);
    await assert.rejects(
      () => rules.delete({ ...tokens, version: 9007199254740992 }),
      /Invalid deletion/,
    );
    assert.equal(sent.length, count);
    mode = 'unsafe';
    await assert.rejects(() => call(socket, { operation: 'list' }), /losslessly/);
    mode = 'legacy-zero';
    assert.equal((await call(socket, { operation: 'list' })).rules[0].version, 0);
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// A private controller exercises the real transport. The main process must
// send one immutable selection, even if the inventory has more rules by now.
async function applicationFixture(t) {
  const dir = socketDirectory(), controller = path.join(dir, 's'), requests = [];
  const control = {
    connected: true, readOnly: false, generation: 'g',
    capabilities: ['application-rule-delete-v1', 'mutation-receipts-v1'],
    permissions: { can_manage_rules: true },
  };
  const makeRule = (i) => ({
    id: String(i).padStart(32, '0'), version: i, filter: {
      application: 'app', uid: 1000, direction: i % 2 ? 'incoming' : 'outgoing',
    },
  });
  const selected = (count) => {
    control.rules = Array.from({ length: count }, (_, i) => makeRule(i));
    return {
      generation: 'g', application: 'app', uid: 1000,
      rules: control.rules.map(({ id, version }) => ({ id, version })),
    };
  };
  const fixture = {
    selected, control, requests, refreshes: 0,
    service: new Rules({
      controller, view: () => ({ control }),
      ruleMutation: async (run) => {
        try { return await run(); } finally { fixture.refreshes++; }
      },
    }),
    respond: (q) => ({ deleted_rules: q.application_rule_delete.rules }),
  };
  const server = net.createServer((s) => {
    let line = '';
    s.setEncoding('utf8').on('data', (data) => {
      line += data;
      if (!line.includes('\n')) return;
      const q = JSON.parse(line);
      requests.push(q);
      const result = fixture.respond(q);
      if (!result) return s.destroy();
      s.end(JSON.stringify({
        version: 1, generation: 'g', read_only: false, server_time: new Date().toISOString(), ...result,
      }) + '\n');
    });
  });
  await new Promise((resolve) => server.listen(controller, resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return fixture;
}

test('application deletion sends exactly one reviewed snapshot for 1, 2 and 256 rules', async (t) => {
  const f = await applicationFixture(t);
  for (const n of [1, 2, 256]) {
    const selection = f.selected(n);
    f.control.rules.push({ ...f.control.rules[0], id: 'later' });
    const before = f.requests.length;
    const outcome = await f.service.deleteApplication(selection);
    assert.equal(outcome.phase, 'acknowledged');
    assert.equal(f.requests.length, before + 1);
    const { mutation_id, ...q } = f.requests.at(-1);
    assert.match(mutation_id, /^[0-9a-f]{32}$/);
    const { generation, ...application_rule_delete } = selection;
    assert.deepEqual(q, { version: 1, generation, operation: 'application-rule-delete', application_rule_delete });
    assert.equal(f.refreshes, f.requests.length);
  }
  assert.equal(new Set(f.requests.map((q) => q.mutation_id)).size, 3);
});

test('unsupported, oversized, mixed, excluded and stale snapshots send no deletion', async (t) => {
  const f = await applicationFixture(t);
  const refuse = async (value) => {
    const refreshes = f.refreshes;
    const result = await f.service.deleteApplication(value);
    assert.equal(result.phase, 'rejected');
    assert.equal(f.refreshes, refreshes + 1);
    assert.equal(f.requests.length, 0);
  };
  await refuse(f.selected(0));
  await refuse(f.selected(257));
  const oversized = f.selected(256);
  for (let i = 0; i < 256; i++)
    oversized.rules[i].id = f.control.rules[i].id = String(i).padStart(80, '0');
  await refuse(oversized);
  for (const change of [
    { filter: { application: 'other' } }, { filter: { uid: 1001 } },
    { filter: { process: { pid: 3 } } }, { filter: { all_uids: true } }, { filter: { all_programs: true } },
    { share_with_root: true }, { root_application: 'other' }, { preset: {} },
    { network_endpoint: true }, { version: 7 }, { id: 'gone' },
  ]) {
    const v = f.selected(2), r = f.control.rules[1];
    f.control.rules[1] = { ...r, ...change, filter: { ...r.filter, ...change.filter } };
    await refuse(v);
  }
  const v = f.selected(2);
  await refuse({ ...v, generation: 'old' });
  await refuse({ ...v, uid: 1001 });
  await refuse({ ...v, application: 'other' });
  await refuse({ ...v, extra: true });
  await refuse({ ...v, rules: [v.rules[0], v.rules[0]] });
  for (const version of [undefined, -1, 1.5, 2 ** 53])
    await refuse({ ...v, rules: [{ ...v.rules[0], version }] });
  for (const patch of [
    { permissions: { can_manage_rules: false } }, { connected: false }, { readOnly: true },
    { capabilities: ['conditional-rule-delete-v1'] },
  ]) {
    const previous = { ...f.control };
    Object.assign(f.control, patch);
    await refuse(v);
    Object.assign(f.control, previous);
  }
});

test('application deletion rejection refreshes inventory and never sends another write', async (t) => {
  const f = await applicationFixture(t), v = f.selected(2);
  for (const error_code of ['version_conflict', 'not_found', 'generation_conflict', 'persistence_failed', 'limit_exceeded']) {
    f.respond = () => ({
      generation: error_code === 'generation_conflict' ? 'new' : 'g',
      error_code, error: 'Transaction rejected',
    });
    const outcome = await f.service.deleteApplication(v);
    assert.equal(outcome.phase, 'rejected');
    assert.match(outcome.message, /No rules deleted/);
    assert.match(outcome.message, /persistence_failed|limit_exceeded/.test(error_code) ? /Transaction rejected/ : /confirm again/);
  }
  assert.equal(f.refreshes, 5);
  assert.deepEqual(f.requests.map((q) => q.operation), Array(5).fill('application-rule-delete'));
});

test('lost application delete replies use only matching completed receipts, without replay', async (t) => {
  const f = await applicationFixture(t), v = f.selected(2);
  const success = { deleted_rules: v.rules };
  for (const [phase, receipt, envelope] of [
    ['acknowledged', {}],
    ['rejected', { result: { error_code: 'version_conflict' } }],
    ['unknown', { id: 'wrong' }], ['unknown', { operation: 'rule-delete' }],
    ['unknown', { state: 'pending' }], ['unknown', {}, { generation: 'other' }],
    ['unknown', {}, { error_code: 'not_found' }],
    ['unknown', { result: { deleted_rules: [v.rules[0]] } }],
    ['unknown', { result: { deleted_rules: [v.rules[0], v.rules[0]] } }],
    ['unknown', { result: { deleted_rules: [v.rules[0], { ...v.rules[1], version: 7 }] } }],
  ]) {
    const count = f.requests.length;
    f.respond = (q) => q.operation === 'mutation-status' && {
      mutation_receipt: {
        id: q.mutation_id, operation: 'application-rule-delete', state: 'completed', result: success, ...receipt,
      }, ...envelope,
    };
    const outcome = await f.service.deleteApplication(v);
    assert.equal(outcome.phase, phase);
    if (phase === 'unknown') assert.match(outcome.message, /unknown.*No automatic retry/);
    const [write, read] = f.requests.slice(count);
    assert.equal(f.requests.length, count + 2);
    assert.equal(write.operation, 'application-rule-delete');
    assert.deepEqual(read, {
      version: 1, operation: 'mutation-status', generation: 'g', mutation_id: write.mutation_id,
    });
  }
  f.control.capabilities = ['application-rule-delete-v1'];
  for (const reply of [undefined, { ...success, generation: 'other' }, { deleted_rules: [v.rules[0]] }]) {
    f.respond = () => reply;
    const count = f.requests.length;
    assert.equal((await f.service.deleteApplication(v)).phase, 'unknown');
    assert.equal(f.requests.length, count + 1);
    assert.equal('mutation_id' in f.requests.at(-1), false);
  }
});
