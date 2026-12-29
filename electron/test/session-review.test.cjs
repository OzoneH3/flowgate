const { test } = require('node:test');
const assert = require('node:assert/strict');
const { SessionReview, narrowSession } = require('../dist/test/session-review.cjs');

const offer = (action, pid = 123) => ({
  permission: { pid, action, id: action, description: action + ' this process' },
  expires_at: new Date(action === 'allow' ? 500 : 900).toISOString(),
});
test('a late process preview cannot enable a replacement request or another match', async () => {
  const state = new SessionReview();
  assert.deepEqual(narrowSession(), { address:'current', port:'current' });
  let release;
  const wait = new Promise(r => { release = r; });
  const slow = state.prepare('a', async action => { await wait; return offer(action); });
  assert(!state.reviewed('a', 1));
  await state.prepare('b', async action => offer(action, 456));
  release();
  await slow;
  assert.equal(state.reviewed('b', 499).block.permission.pid, 456);
  assert(!state.reviewed('a', 1));
  assert(!state.reviewed('b', 500));
  state.reset();
  assert(!state.reviewed('b', 1));
});
test('both action previews must agree on process and scope and succeed together', async () => {
  const state = new SessionReview();
  await state.prepare('a', async action => offer(action, action === 'allow' ? 1 : 2));
  assert(!state.reviewed('a', 1));
  assert.match(state.message, /changed/);
  await state.prepare('a', async action => {
    if (action === 'block') throw Error('Process ended');
    return offer(action);
  });
  assert(!state.reviewed('a', 1));
  assert.equal(state.message, 'Process ended');
});
