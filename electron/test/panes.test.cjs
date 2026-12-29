const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  PaneModel,
  visibleGeometry,
  paneKind,
  ruleAction,
  chartPatch,
} = require('../dist/test/pane-model.cjs');
const {
  chartRange,
  adjacentSample,
  observationSpacing,
  shiftedEnd,
} = require('../dist/test/chart-view.cjs');
const state = {
  observation: { generation: 'g', connected: true, activity: { rows: [], processes: {} } },
  control: {},
};
test('pane enum, fixed rule-entry fields and chart patch reject broad IPC', () => {
  for (const v of ['../file', 'prompt', '/etc/passwd', {}, null]) assert.throws(() => paneKind(v));
  assert.equal(paneKind('info'), 'info');
  assert.throws(() => ruleAction({ kind: 'save', selection: 'x', generation: 'g' }));
  assert.throws(() =>
    ruleAction({
      kind: 'quick',
      selection: 'x',
      generation: 'g',
      tier: 'process',
      direction: 'both',
    }),
  );
  assert.throws(() =>
    ruleAction({ kind: 'new', selection: 'x', generation: 'g', path: '/etc/passwd' }),
  );
  assert.equal(
    ruleAction({
      kind: 'quick',
      selection: 'x',
      generation: 'g',
      tier: 'process',
      direction: 'incoming',
    }).tier,
    'process',
  );
  for (const p of [
    { seconds: 601 },
    { end: NaN },
    { download: 'true' },
    { sampleAt: -1 },
    { path: 'x' },
  ])
    assert.throws(() => chartPatch(p));
  assert.deepEqual(chartPatch({ paused: false, end: undefined, seconds: 5 }), {
    paused: false,
    end: undefined,
    seconds: 5,
  });
});
test('one shared selection, unit/source and geometry; panes cannot set selection', () => {
  const p = new PaneModel();
  p.observe(state);
  p.update({ selection: 'overview', generation: 'g', unit: 'Mbit', source: 'udp' }, true, state);
  assert.throws(() => p.update({ selection: 'overview', generation: 'g' }, false, state));
  assert.throws(() => p.update({ selection: 'overview', generation: 'old' }, true, state));
  assert.throws(() => p.update({ source: 'all' }, true, state));
  p.mode('info', 'detached');
  p.update({ chart: { paused: true, end: 100 } }, false, state);
  assert.equal(p.value.unit, 'Mbit');
  assert.equal(p.value.source, 'udp');
  assert.equal(p.value.panes.info, 'detached');
  p.observe({ ...state, observation: { ...state.observation, generation: 'new' } });
  assert.equal(p.value.chart.paused, false);
  assert.equal(p.value.selection, 'overview');
  const area = { x: 0, y: 0, width: 860, height: 600 };
  const r = visibleGeometry({ x: 4000, y: -900, width: 9000, height: 8000 }, [area], {
    x: 0,
    y: 0,
    width: 500,
    height: 300,
  });
  assert.deepEqual(r, area);
  const tiny = visibleGeometry(
    { x: -999, y: 999, width: -1, height: -2 },
    [{ x: -200, y: 20, width: 200, height: 100 }],
    area,
  );
  assert.deepEqual(tiny, { x: -200, y: 20, width: 200, height: 100 });
});
const points = [
  { at: 1000, source: 'tcp', down: 1, up: 2, breakBefore: true },
  { at: 2300, source: 'tcp', down: 3, up: 4, breakBefore: false },
  { at: 15000, source: 'tcp', breakBefore: true },
  { at: 18000, source: 'udp', down: 9 },
];
const v = { now: 20000, started: 0, points };
const settings = { seconds: 5, paused: false, download: true, upload: true };
test('chart clamps pan to retained source history and never invents samples', () => {
  const r = chartRange(v, { ...settings, end: 900000 }, 'tcp');
  assert.equal(r.end, 20000);
  assert.equal(shiftedEnd(v, settings, 'tcp', -1e8), 6000);
  assert.equal(chartRange(v, settings, 'udp').points.length, 1);
  assert.equal(chartRange(v, { ...settings, end: 10000 }, 'tcp').points.length, 0);
});
test('sample navigation uses actual timestamps, preserving unavailable baseline spacing', () => {
  assert.equal(adjacentSample(points, 1000, 1), 2300);
  assert.equal(adjacentSample(points, 2300, 1), 15000);
  assert.equal(adjacentSample(points, 2300, -1), 1000);
  assert.equal(observationSpacing(points, points[1]), 1.3);
  assert.equal(observationSpacing(points, points[2]), undefined);
});
test('connection dots distinguish connected peers from listening/bound rows', () => {
  const { hasObservedConnection } = require('../dist/test/model.cjs');
  const row = (protocol, state, remote) => ({ rows: [{ socket: { protocol, state, remote } }] });
  assert.equal(hasObservedConnection(row('tcp', 10, '0.0.0.0:0')), false);
  assert.equal(hasObservedConnection(row('udp', 7, '[::]:0')), false);
  assert.equal(hasObservedConnection(row('tcp', 1, '192.0.2.1:443')), true);
  assert.equal(hasObservedConnection(row('udp', 1, '192.0.2.1:53')), true);
});
test('clock-only pane observations reuse indexed hierarchy and presentation revision', () => {
  const { PaneModel } = require('../dist/test/pane-model.cjs');
  const p = new PaneModel();
  const state = {
    observation: {
      connected: true,
      generation: 'g',
      activity: { sequence: 1, collected: '2026-10-18T10:00:00Z', rows: [], processes: {} },
    },
    control: {},
  };
  p.observe(state);
  const revision = p.value.revision,
    row = p.value.row;
  for (let i = 0; i < 20; i++) p.observe({ ...state, control: { serverNow: i } });
  assert.equal(p.value.revision, revision);
  assert.equal(p.value.row, row);
  p.update({ unit: 'autoBit' }, true, state);
  assert(p.value.revision > revision);
});

test('partial omission does not rebind the same socket ID to a replacement application',()=>{
  const p=new PaneModel();
  let sequence=0;
  function observe(key, context=0) {
    const proc={id:'p',pid:88,start_ticks:'10',uid:42,executable:'/fixture/'+key,
      application:{name:key,key,revision:'r',executable:'/fixture/'+key}};
    const row={id:'socket-1',owners:['p'],socket:{protocol:'tcp',state:1,local:'[::1]:1',remote:'[::1]:2'},traffic:{}};
    const s={control:{},observation:{generation:'g',connected:true,context,activity:{
      sequence:++sequence,complete:!!key,rows:key?[row]:[],processes:key?{p:proc}:{}}}};
    p.observe(s);
    return s;
  }
  const first=observe('alpha');
  p.update({generation:'g',selection:'socket-1'},true,first);
  observe('');
  assert.equal(p.value.row,undefined);
  assert.equal(p.value.selection,'socket-1');
  observe('alpha');
  assert.equal(p.value.row.id,'socket-1');
  observe('beta');
  assert.equal(p.value.selection,'overview');
  const current=observe('beta');
  p.update({generation:'g',selection:'socket-1'},true,current);
  observe('beta',1);
  assert.equal(p.value.selection,'overview');
});

test('detached Info has a label only during the grace period, then follows exact live parents', () => {
  const p = new PaneModel();
  const proc = { id: 'p', pid: 9, start_ticks: '7', uid: 42, executable: '/fixture/app',
    application: { kind: 'native', key: 'app', revision: 'a', name: 'app', executable: '/fixture/app' } };
  function snapshot(sequence, ids, processes = { p: proc }) {
    const rows = ids.map(id => ({ id, owners: ['p'], socket: { protocol: 'tcp', state: 1, local: '[::1]:1', remote: '[::1]:2' }, traffic: {} }));
    return { control: {}, observation: { connected: true, generation: 'g', activity: { sequence, rows, processes, complete: false } } };
  }
  const first = snapshot(1, ['s']);
  p.update({ generation: 'g', selection: 's' }, true, first);
  const missing = snapshot(2, ['other']);
  p.observe(missing, 1000);
  p.observe(missing, 10999);
  assert.equal(p.value.retainedLabel, '[::1]:2');
  assert.equal(p.value.selection, 's');
  assert.equal(p.value.row, undefined);
  p.observe(missing, 11000);
  assert.equal(p.value.retainedLabel, undefined);
  assert.equal(p.value.row.kind, 'process');
  const idle = snapshot(3, []);
  p.observe(idle, 12000);
  p.observe(idle, 22000);
  assert.equal(p.value.row.kind, 'application');
  const gone = snapshot(4, [], {});
  p.observe(gone, 23000);
  assert.equal(p.value.row, undefined);
  p.observe(gone, 33000);
  assert.equal(p.value.selection, 'overview');
  p.update({ generation: 'g', selection: 's' }, true, first);
  p.observe(missing, 34000);
  p.observe({ ...missing, observation: { ...missing.observation, selectionContext: 1 } }, 35000);
  assert.equal(p.value.retainedLabel, undefined);
  assert.equal(p.value.selection, 'overview');
});
