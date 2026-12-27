// Icon colour: blue shield only while protection is confirmed active; red when
// monitoring only, stopped, failed, starting or unknown (nothing is being blocked).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { firewallPresentation, protectionActive } = require('../dist/test/protection-model.cjs');

test('blue only when protection is active and connected', () => {
  const { PROTECTION_CAPABILITY } = require('../dist/test/protection-model.cjs');
  const cap = PROTECTION_CAPABILITY;
  const s = (control) => ({ observation: { connected: true }, control: { capabilities: [cap], connected: true, ...control } });
  assert.equal(protectionActive(s({ protection: { state: 'active', profile: 'both' } })), true);
  assert.equal(protectionActive(s({ protection: { state: 'stopped', desired_mode: 'monitoring', cleanup: 'confirmed' } })), false, 'monitoring → red');
  assert.equal(protectionActive(s({ protection: { state: 'failed' } })), false);
  assert.equal(protectionActive(s({ protection: { state: 'starting' } })), false);
  assert.equal(protectionActive(s({ connected: false, protection: { state: 'active' } })), false, 'disconnected → unknown → red');
  assert.equal(protectionActive(s({})), false);
  // Legacy backend without the protection capability: enforcement state.
  assert.equal(protectionActive({ observation: {}, control: { capabilities: [], connected: true, enforcement: { state: 'active' } } }), true);
  assert.equal(protectionActive({ observation: {}, control: { capabilities: [], connected: true, enforcement: { state: 'stopped' } } }), false);
});

test('firewall badge uses current enforcement and explains missing status', () => {
  const control = {
    connected: true,
    enforcement: { state: 'active', profile: 'both' },
    evaluation: { state: 'stopped' },
  };
  assert.equal(firewallPresentation(control).status, 'Both');
  assert.equal(firewallPresentation({ ...control, connected: false }).status, 'Offline');
  assert.match(firewallPresentation({ connected: true }).detail, /no enforcement status was reported/);
});

test('one controller projection for badge, detached pane and tray across recovery', () => {
  const { PROTECTION_CAPABILITY, stateProtection } = require('../dist/test/protection-model.cjs');
  const control = { connected: true, capabilities: [PROTECTION_CAPABILITY] };
  const state = { control, observation: { connected: true, protection: {state: 'active', profile: 'both'} } };
  const check = (status, match, active = false) => {
    const view = firewallPresentation(control);
    assert.equal(view.status, status);
    assert.match(view.label, match);
    assert.equal(stateProtection(state), view.label);
    assert.equal(protectionActive(state), active);
  };
  const p = control.protection = { desired_mode: 'both', profile: 'both', state: 'starting', cleanup: 'pending' };
  check('Starting', /starting/);
  p.state = 'active';
  check('Both', /outgoing.*active/, true);
  p.profile = 'incoming';
  check('Incoming', /Incoming protection/, true);
  control.connected = false;
  check('Offline', /disconnected.*unknown/);
  control.connected = true;
  p.state = 'failed';
  p.reason = 'Test failure';
  check('Failed', /failed/);
  assert.match(firewallPresentation(control).detail, /Test failure/);
  Object.assign(p, { state: 'degraded', cleanup: 'unconfirmed' });
  check('Degraded', /degraded.*cleanup incomplete/);
  p.state = 'stopped';
  check('Cleanup incomplete', /Cleanup incomplete/);
  p.cleanup = 'confirmed';
  check('Stopped', /stopped.*requested/);
  p.desired_mode = 'monitoring';
  check('Monitoring', /Monitoring only/);
  Object.assign(p, { state: 'active', cleanup: 'pending', desired_mode: 'incoming' });
  check('Incoming', /Incoming protection/, true);
  control.enforcement = { state: 'active', profile: 'both' };
  check('Unconfirmed', /unconfirmed/);
  delete control.protection;
  check('Unconfirmed', /unconfirmed/);
  control.capabilities = [];
  check('Both', /outgoing.*active/, true);
  control.enforcement.state = 'unsupported-state';
  check('Unconfirmed', /unconfirmed/);
});

test('a bounded evaluation overrides stopped continuous mode only until its deadline', () => {
  const c = {
    connected: true, capabilities: ['continuous-firewall-v1', 'daemon-evaluation-v1'],
    protection: { state: 'stopped', desired_mode: 'monitoring', cleanup: 'pending', reason_code: 'evaluation_active' },
    enforcement: { state: 'active', profile: 'incoming' },
    evaluation: { state: 'active', profile: 'incoming', stops_at: new Date(5000).toISOString() },
    serverNow: 3000,
  };
  assert.equal(firewallPresentation(c).countdown, '0:02');
  assert.equal(protectionActive({ control: c }), true);
  c.serverNow = 5000;
  assert.equal(protectionActive({ control: c }), false);
  assert.equal(firewallPresentation(c).countdown, 'confirming expiry');
  delete c.evaluation;
  assert.equal(firewallPresentation(c).status, 'Unconfirmed');
  c.capabilities = [];
  c.enforcement.stops_at = new Date(5000).toISOString();
  assert.equal(protectionActive({ control: c }), false);
});
