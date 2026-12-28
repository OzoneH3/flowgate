const {test}=require('node:test'),assert=require('node:assert/strict');
const {parseQueueHealth,queueHealthNow,queueHealthWarning}=require('../dist/test/queue-health.cjs');
const now=new Date().toISOString();
const admin={state:'pressure',sampled_at:now,counter_units:{deadline_rejections:'packets',netlink_overflow_notifications:'notifications'},sessions:[{generation:'a'.repeat(32),queue:101,direction:'both',started_at:now,counters:{deadline_rejections:'18446744073709551615',netlink_overflow_notifications:'2'},saturated:true,gauges:{active_workers:2,retained_packets:1}}]};
test('queue warning is connected-only and clears independently of cumulative totals',()=>{
 const h=parseQueueHealth(admin);assert.equal(h.sessions[0].counters.deadline_rejections,'18446744073709551615');
 const w=queueHealthWarning(true,h);assert.match(w.title,/2 notifications/);assert.match(w.title,/not confirmed kernel drops/);assert.match(w.title,/Accounting coverage gaps are separate/);
 assert.equal(queueHealthWarning(false,h),undefined);assert.equal(queueHealthWarning(true,{...h,state:'ready'}),undefined);assert.equal(queueHealthWarning(true,{...h,state:'inactive'}),undefined);assert.equal(parseQueueHealth(undefined),undefined);
});
test('ordinary queue health has no invented machine detail',()=>{
 const h=parseQueueHealth({state:'pressure',sampled_at:now});assert.equal(h.sessions,undefined);assert.equal(queueHealthWarning(true,h).text,'Recent queue issue');
});
test('queue diagnostics distinguish recent causes, session totals and live recovery', () => {
 const key = 'attribution_capacity_rejections';
 const raw = {...admin, counter_units: {...admin.counter_units, [key]: 'packets'}, sessions: [{
   ...admin.sessions[0], counters: {[key]: '2332'}, recent_counters: {[key]: '4'}, last_admission_mask: 1,
   gauges: {attribution_packets: 0, retained_packets: 0, active_workers: 0},
 }]};
 const snapshot = parseQueueHealth(raw);
 const warning = queueHealthWarning(true, snapshot);
 assert.match(warning.title, /At sample: No packets in owner lookup or held for a decision/);
 assert.match(warning.title, /About the last 30 seconds\nOwner lookup capacity reached before a rule decision: 4 packets\nLatest owner lookup rejection: per-endpoint limit/);
 assert.match(warning.title, /Recorded totals since this queue started/);
 assert.match(warning.title, new RegExp(BigInt(2332).toLocaleString()));
 assert.match(queueHealthNow(true, {...snapshot, state: 'ready'}), /No queue rejections or I\/O issues in the last 30 seconds/);
 assert.match(queueHealthNow(false, snapshot), /disconnected/);
 assert.match(queueHealthWarning(true, parseQueueHealth(admin)).title, /recent count by cause is unavailable/);
 raw.sessions[0].recent_counters[key] = '2333';
 assert.equal(parseQueueHealth(raw).state, 'unavailable');
});
test('daemon first-proof totals coexist with numeric queue gauges', () => {
 const raw = {...admin, state: 'ready', sessions: [{...admin.sessions[0], gauges: {
   active_workers: 0, first_proof_history_rows: 9, first_proof_admissions: '18446744073709551615',
   first_proof_denied_tails_reclaimed: '0', first_proof_history_evictions: '0',
   first_proof_history_full_observations: '0',
 }}]};
 const ready = parseQueueHealth(raw);
 assert.equal(ready.state, 'ready');
 assert.equal(ready.sessions[0].gauges.first_proof_admissions, '18446744073709551615');
 assert.equal(queueHealthWarning(true, ready), undefined);
 raw.sessions[0].gauges.first_proof_admissions = '18446744073709551616';
 assert.match(queueHealthWarning(true, parseQueueHealth(raw)).title, /GUI could not read/);
 assert.match(queueHealthWarning(true, parseQueueHealth({state:'unavailable',sampled_at:now})).title, /daemon reports/);
});
test('bad diagnostics never reject connection or imply readiness',()=>{
 for(const bad of [null,{}, {state:'future',sampled_at:now},{...admin,sessions:Array(9).fill(admin.sessions[0])},{...admin,sessions:[{...admin.sessions[0],counters:{deadline_rejections:3}}]},{...admin,sessions:[{...admin.sessions[0],counters:{deadline_rejections:'18446744073709551616'}}]},{...admin,sessions:[{...admin.sessions[0],gauges:{active_workers:-1}}]}]) assert.equal(parseQueueHealth(bad).state,'unavailable');
});

test('malformed JSON objects cannot invoke string coercion or inherit counter units',()=>{
 for (const raw of [{...admin,state:{toString:1}},{...admin,counter_units:{deadline_rejections:{toString:1}}},{...admin,sessions:[{...admin.sessions[0],direction:{toString:1}}]},{...admin,sessions:[{...admin.sessions[0],counters:{toString:'1'}}]}]) assert.equal(parseQueueHealth(raw).state,'unavailable');
});

function live(recent, extra = {}) {
  const keys = Object.keys(recent);
  const counters = {...admin.sessions[0].counters, ...recent};
  const units = {...admin.counter_units, ...Object.fromEntries(keys.map(k => [k, admin.counter_units[k] ?? 'packets']))};
  return parseQueueHealth({...admin, counter_units: units, sessions: [{
    ...admin.sessions[0], counters, recent_counters: recent, last_issue_at: now,
    gauges: {attribution_packets: 0, retained_packets: 0}, saturated: false, ...extra,
  }]});
}
test('two hold expiries with empty gauges stay visible and do not imply overflow', () => {
  const h = live({retained_deadline_rejections: '2'});
  const w = queueHealthWarning(true, h);
  assert.equal(w.text, 'Held packets expired');
  assert.match(w.tooltip, /Held-packet deadline elapsed: 2 packets/);
  assert.match(w.tooltip, /Last issue: /);
  assert.match(w.tooltip, /Sample taken: /);
  assert.match(w.tooltip, /No packets in owner lookup/);
  assert.match(w.tooltip, /retry/);
  assert.doesNotMatch(w.tooltip, /overflow|saturation|loss/i);
  assert.match(w.title, /Netlink overflow notifications: 2 notifications/);
  assert.match(w.title, /when you opened/);
  assert.equal(queueHealthWarning(true, live({retained_deadline_rejections:'1'})).text, 'Held packet expired');
  assert.equal(queueHealthWarning(true, {...h, state:'ready'}), undefined);
});
test('recent causes stay distinct without promoting history, a gauge or an ended session', () => {
  for (const [k,expected] of [
    ['retention_capacity_rejections','Packet hold refused'],
    ['attribution_capacity_rejections','Recent queue limit'],
    ['deadline_rejections','Queue deadline elapsed'],
    ['netlink_overflow_notifications','Recent netlink overflow'],
    ['receive_failures','Recent queue issue'],
    ['unknown_counter','Recent queue issue'],
  ]) assert.equal(queueHealthWarning(true, live({[k]:'1'})).text, expected);
  const a = live({retained_deadline_rejections:'2'});
  const b = live({netlink_overflow_notifications:'2'});
  const ended = {...b.sessions[0], stopped_at:now};
  const old = queueHealthWarning(true,{...a,sessions:[ended,...a.sessions]});
  assert.equal(old.text,'Held packets expired');
  assert.doesNotMatch(old.tooltip,/overflow/);
  const mixed = queueHealthWarning(true,live({retained_deadline_rejections:'2',netlink_overflow_notifications:'1'}));
  assert.equal(mixed.text,'Recent queue issues');
  assert.match(mixed.tooltip,/Netlink overflow notifications: 1 notification/);
  assert.match(mixed.tooltip,/Held-packet deadline elapsed: 2 packets/);
  for (const s of [parseQueueHealth(admin),live({}),{...a,sessions:[ended]},{...a,sessions:[...a.sessions,...b.sessions]}]) {
    const w=queueHealthWarning(true,s);
    assert.equal(w.text,'Recent queue issue');
    assert.doesNotMatch(w.tooltip,/packets expired|overflow notifications/i);
  }
  assert.equal(queueHealthWarning(true,live({deadline_rejections:'18446744073709551615'})).tooltip.includes(18446744073709551615n.toLocaleString()),true);
});
test('summary-only, absent, malformed and disconnected diagnostics do not invent cause details', () => {
  const h=parseQueueHealth({state:'pressure',sampled_at:now});
  const w=queueHealthWarning(true,h);
  assert.equal(w.text,'Recent queue issue');
  assert.match(w.tooltip,/30 seconds/);
  assert.doesNotMatch(w.tooltip,/held|expired|Queue 101|Last issue/);
  assert.equal(queueHealthWarning(false,h),undefined);
  assert.equal(queueHealthWarning(true,undefined),undefined);
  const bad=queueHealthWarning(true,parseQueueHealth({state:'pressure',sampled_at:now,sessions:42}));
  assert.equal(bad.text,'Queue health unavailable');
  assert.match(bad.tooltip,/unavailable/i);
});
test('Both listeners report shared work once and retain the binding of each recent cause', () => {
  const kernel = { sampled_at: now, packets: 9, queue_drops: 23, user_drops: 4, sequence: 132 };
  const tcp = live({ retained_deadline_rejections: '2' });
  const primary = live({ receive_failures: '1' });
  const raw = { ...primary, counter_units: {...primary.counter_units,...tcp.counter_units}, sessions: [
    {...tcp.sessions[0], queue: 102, gauges: { attribution_packets:0, retained_packets:0, kernel }},
    {...primary.sessions[0], gauges: { attribution_packets:3, retained_packets:8, mixed_lanes:true,
      receive_pause_total_ns:'18446744073709551615', ...Object.fromEntries(Array.from({length:15},(_,i)=>['g'+i,i])) }},
  ]};
  const h = parseQueueHealth(raw);
  const warning = queueHealthWarning(true,h);
  assert.equal(warning.text,'TCP · Held packets expired');
  assert.match(warning.tooltip,/Shared: 3 in owner lookup, 8 held/);
  assert.match(warning.tooltip,/Queue 101 · UDP and shared work/);
  assert.match(warning.tooltip,/Queue receive failures/);
  assert.match(warning.title,/23 queue drops, 4 userspace delivery drops/);
  assert.doesNotMatch(warning.title,/No packets in owner/);
  assert.equal(queueHealthWarning(true,{...h,state:'ready'}),undefined);
  raw.sessions[0].stopped_at=now;
  const single=queueHealthWarning(true,parseQueueHealth(raw));
  assert.doesNotMatch(single.tooltip,/expired|TCP|Shared/);
  kernel.queue_drops=-1;
  assert.equal(parseQueueHealth(raw).state,'unavailable');
});

// Active gauge shapes from a paired administrator list in a disposable Phase 12 guest.
// The envelope, session identifiers and timestamps are test values.
test('Go primary and secondary gauge records parse without turning readiness into a warning',()=>{
  const primary={
  'lane_holds': 3685,
  'lane_udp_overtakes': 1142,
  'lane_fifo_turns': 801,
  'reserved_mixed': true,
  'lane_reserved_turns': 1105,
  'mixed_lanes': true,
  'kernel': {
    'sampled_at': now,
    'packets': 0,
    'queue_drops': 0,
    'user_drops': 0,
    'sequence': 6888
  },
  'attribution_peak': 36,
  'handoff_recoveries': '0',
  'handoff_refusals': '0',
  'receive_pauses': '0',
  'receive_pause_total_ns': '0',
  'receive_pause_max_ns': '0',
  'admission_waits': '2170',
  'admitted_after_wait': '2170',
  'endpoint_refusals': '0',
  'global_refusals': '0',
  'first_proof_admissions': '6',
  'first_proof_denied_tails_reclaimed': '0',
  'first_proof_history_rows': 5,
  'first_proof_history_evictions': '0',
  'first_proof_history_full_observations': '0',
  'attribution_packets': 0,
  'attribution_bytes': 0,
  'census_packets': 0,
  'census_bytes': 0,
  'active_workers': 0,
  'retained_packets': 0,
  'retained_bytes': 0
}, secondary={
  'kernel': {
    'sampled_at': now,
    'packets': 0,
    'queue_drops': 0,
    'user_drops': 0,
    'sequence': 3202
  },
  'attribution_packets': 0,
  'attribution_bytes': 0,
  'census_packets': 0,
  'census_bytes': 0,
  'active_workers': 0,
  'retained_packets': 0,
  'retained_bytes': 0
};
  const parsed=parseQueueHealth({...admin,state:'ready',sessions:[
    {...admin.sessions[0],gauges:primary},
    {...admin.sessions[0],queue:102,generation:'b'.repeat(32),gauges:secondary},
  ]});
  assert.equal(parsed.state,'ready');
  assert.equal(parsed.sessions[0].gauges.admission_waits,primary.admission_waits);
  assert.equal(parsed.sessions[1].kernel.queue_drops,secondary.kernel.queue_drops);
  assert.match(queueHealthNow(true,parsed),/Shared: No packets/);
  assert.equal(queueHealthWarning(true,parsed),undefined);
});
