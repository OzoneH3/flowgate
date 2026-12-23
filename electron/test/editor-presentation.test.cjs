const { test } = require('node:test');
const assert = require('node:assert/strict');
const { reviewedScope, previewSeconds, ruleErrorText } = require('../dist/test/editor-presentation.cjs');
const { policyLabel } = require('../dist/test/policy.cjs');
test('reviewed structured scope preserves direction, protocol and any endpoints', () => {
  const rule = {
    action: 'allow',
    disabled: false,
    filter: {
      direction: 'incoming',
      protocol: 'tcp',
      remote_address: '*',
      local_port: 0,
      remote_port: 0,
    },
  };
  for (const protocol of ['*', 'tcp', 'udp']) {
    const block = { ...rule, action: 'block', filter: { ...rule.filter, protocol } };
    assert.equal(reviewedScope(block).includes('disconnect'), protocol !== 'udp');
    assert.doesNotMatch(reviewedScope({ ...block, disabled: true }), /disconnect/);
  }
  assert.match(reviewedScope({ ...rule, action: 'ask' }), /Ask incoming TCP/);
  assert.equal(
    reviewedScope(rule),
    'Application · all instances · Any network · Allow incoming TCP connections · any remote address · any local port · any remote port.',
  );
  assert.equal(
    reviewedScope({
      ...rule,
      action: 'block',
      disabled: true,
      filter: {
        ...rule.filter,
        direction: 'outgoing',
        protocol: 'udp',
        remote_address: '2001:db8::/32',
        remote_port: 443,
      },
    }),
    'Application · all instances · Any network · Block outgoing UDP connections · remote 2001:db8::/32 · any local port · remote port 443 · saved disabled.',
  );
});
test('preview validity clamps expiry and never renews it', () => {
  assert.equal(previewSeconds(30000, 1), 30);
  assert.equal(previewSeconds(30000, 29999), 1);
  assert.equal(previewSeconds(30000, 30000), 0);
  assert.equal(previewSeconds(30000, 31000), 0);
  assert.equal(previewSeconds(NaN, 0), 0);
});
test('concise configured labels do not infer default or enforcement', () => {
  for (const [configured, label] of [
    ['absent', 'No explicit rule'],
    ['inactive_only', 'Inactive rules'],
    ['scoped', 'Scoped · 2'],
    ['mixed', 'Mixed · 2'],
    ['uniform', 'Block'],
  ])
    assert.equal(policyLabel({ configured, action: 'block', rules: [{}, {}] }), label);
});

test('rule previews explain legacy capacity and storage errors without IPC wrapping', () => {
  const wrapped = (text) => new Error("Error invoking remote method 'rule:preview': Error: " + text);
  assert.match(ruleErrorText(wrapped('rule capacity reached')), /^This daemon has reached its saved rule limit/);
  assert.match(ruleErrorText(wrapped('saved rules exceed the 4 MiB storage budget')), /^This change would exceed the 4 MiB/);
  assert.equal(ruleErrorText(wrapped('Endpoint preview capacity reached')), 'Endpoint preview capacity reached');
  assert.equal(ruleErrorText(wrapped('policy_conflict: scope changed')), 'policy_conflict: scope changed');
});
