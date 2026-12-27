const { test } = require('node:test'),
  assert = require('node:assert/strict');
const { acceptsPublication } = require('../dist/test/publication.cjs');
const { advanceClock } = require('../dist/test/state-clock.cjs');
test('late invoke cannot erase a rule from newer push or revert restarted daemon', () => {
  const old = { publication: 2, control: { generation: 'old', rules: [] } },
    saved = { publication: 3, control: { generation: 'old', rules: [{ id: 'saved' }] } },
    restarted = { publication: 4, control: { generation: 'new', rules: [] } };
  assert(!acceptsPublication(saved, old));
  assert(acceptsPublication(saved, restarted));
  assert(!acceptsPublication(restarted, saved));
  assert(acceptsPublication(undefined, old));
  assert(acceptsPublication(saved, { ...saved }));
});
test('clock sequence cannot let an old snapshot restore expired decision', () => {
  const s = {
    publication: 4,
    control: {
      generation: 'g',
      serverNow: 100,
      events: [{ id: 'e', deadline: new Date(200).toISOString(), remainingMs: 100 }],
    },
  };
  const advanced = advanceClock(s, { generation: 'g', serverNow: 210, publication: 5 });
  assert.equal(advanced.publication, 5);
  assert.equal(advanced.control.events[0].remainingMs, 0);
  assert(!acceptsPublication(advanced, s));
  assert.equal(
    advanceClock(advanced, { generation: 'g', serverNow: 220, publication: 4 }),
    advanced,
  );
});
test('late popup refresh cannot replace newer selection or rule context', () => {
  const { ActivityPolicy } = require('../dist/test/activity-policy.cjs');
  const p = Object.create(ActivityPolicy.prototype),
    current = { publication: 8, control: { generation: 'g', rules: [{ id: 'new' }] } };
  p.state = current;
  p.row = { id: 'current' };
  p.update({ id: 'stale' }, { publication: 7, control: { generation: 'g', rules: [] } });
  assert.equal(p.state, current);
  assert.equal(p.row.id, 'current');
});

test('dashboard omits only a previously pushed immutable Activity census', () => {
  const { ActivityFrames, restoreActivity } = require('../dist/test/publication.cjs');
  const wire = new ActivityFrames(), sent = [];
  const push = state => wire.push(state, frame => sent.push(structuredClone(frame)));
  const activity = Object.freeze({sequence: 1, rows: Object.freeze([{id:'s'}])});
  const observation = Object.freeze({generation:'observer', connected:true, activity});
  const initial = {observation, control:{generation:'controller', events:[]}, publication:1};
  const snapshot = wire.snapshot(initial);
  assert.equal(snapshot.activityToken, undefined);
  push(initial);
  const base = sent[0];
  assert.deepEqual(base.observation.activity, activity);
  const changed = { ...initial, publication:2, control:{
    generation:'controller', connected:false, events:[{id:'expired'}], protection:undefined,
    permissions:{can_decide:false}, reconciling:true, rule_states:{r:{state:'inactive'}},
  }};
  push(changed);
  const delta = sent[1];
  assert.equal(delta.observation.activity, undefined);
  assert.equal(delta.reuseActivity, true);
  assert.deepEqual(restoreActivity(base, delta), wire.snapshot(changed));
  assert.equal(restoreActivity(undefined, delta), undefined);
  assert.equal(restoreActivity(snapshot, delta), undefined);
  assert.equal(restoreActivity(base, {...delta, observation:{generation:'other'}}), undefined);
  assert.equal(restoreActivity(base, {...delta, control:{generation:'new'}}), undefined);
  assert.equal(restoreActivity(base, {...delta, activityToken:99}), undefined);
  // A concurrent invoke cannot seed a new base even with the same sequence.
  const newer = {...changed, observation:{...observation, activity:{sequence:1,rows:[{id:'t'}]}}};
  assert.equal(wire.snapshot(newer).activityToken, undefined);
  push(newer);
  assert.deepEqual(sent[2].observation.activity, newer.observation.activity);
  assert.notEqual(sent[2].activityToken, base.activityToken);
  assert.equal(restoreActivity(sent[2], delta), undefined);
  assert.equal(wire.snapshot(newer).activityToken, sent[2].activityToken);
  push({...newer, control:{generation:'new'}});
  assert.ok(sent[3].observation.activity);
  wire.reset();
  push({...newer, control:{generation:'new'}});
  assert.ok(sent[4].observation.activity);
  push({...newer, observation:{connected:false, generation:'observer'}});
  assert.equal(sent[5].reuseActivity, undefined);
  push(newer);
  assert.ok(sent[6].observation.activity);
});
