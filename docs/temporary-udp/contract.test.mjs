import test from 'node:test';
import assert from 'node:assert/strict';
import { defaults, display, previewRemaining, loadStates, stamp, disclosure } from './contract.mjs';

const f = loadStates();

test('the initial and closed decisions cannot activate a permission', () => {
  assert.equal(defaults.decision, 'block');
  assert.match(disclosure, /every account/);
  assert.match(disclosure, /hidden Block or Ask/);
  for (const label of ['waiting', 'pending', 'retry_only', 'declined', 'closed', 'refused']) {
    assert.equal(display(f[label], 0).decision, 'block');
    assert.equal(f[label].permissions.length, 0);
  }
  assert.equal(f.closed.inspection.review_id, f.retry_only.review.review_id);
  assert.equal(f.closed.inspection.state, 'declined');
});

test('only current selected attachment and server stamp are copied', () => {
  const a=f.idle.attachments[0];
  const fields=stamp(f.idle, a);
  assert.deepEqual(Object.keys(fields),['session', 'revision', 'at_ns', 'interface', 'attachment']);
  for (const value of Object.values(fields)) assert.equal(typeof value,'string');
  assert.throws(()=>stamp(f.read_only,a));
  assert.throws(()=>stamp(f.idle,{...a,attachment:'999999999999'}));
  assert.throws(()=>stamp(f.idle,{...a,interface:'other'}));
});

test('review notification, packet retention, receipt and End are separate', () => {
  const ev=f.notification.notification;
  assert.equal(ev.code,'review_created');
  assert.equal(ev.review_id,f.pending.review.review_id);
  assert.equal(f.preview.preview.scope.target,'exact');
  assert.equal(f.preview.preview.scope.reply,'same-socket');
  assert.equal(f.pending.review.retained,1);
  assert.ok(display(f.preview,0).firstMs > 0);
  assert.equal(f.preview.preview.requires.includes('future_acknowledged'),false);
  assert.equal(f.retry_preview.preview.requires.includes('future_acknowledged'),true);
  assert.equal(f.advance.preview.kind,'advance');
  assert.equal(f.advance.permissions.length,0);
  assert.deepEqual(f.receipt.receipt.permission,f.active.permissions[0]);
  assert.equal(f.ended.permissions.length,0);
  assert.equal(f.expired.permissions.length,0);
  assert.equal(display(f.preview,3000).refresh,true);
});

test('one Ethernet device, automatic questions and separate reading time', () => {
  const d = loadStates(true);
  assert.equal(d.idle.attachments.length, 1);
  assert.equal(d.enabled.auto_review.interface, d.idle.attachments[0].interface);
  assert.equal(d.enabled.review, undefined);
  assert.equal(d.enabled.permissions.length, 0);
  assert.equal(d.notification.notification.code, 'review_created');
  assert.equal(d.pending.review.automatic, true);
  assert.equal(d.pending.review.decision, 'block');
  const reviewed = {generation: 'same', requestedAt: 0, state: d.preview};
  const live = {generation: 'same', requestedAt: 3170, state: d.refreshed};
  assert.equal(previewRemaining(reviewed, reviewed, 3170), 0);
  assert.ok(previewRemaining(reviewed, live, 3180) > 0);
  assert.equal(d.preview.preview.expires_ns, d.pending.review.first_cutoff_ns);
  assert.equal(d.disabled_active.auto_review, undefined);
  assert.equal(d.disabled_active.permissions.length, 1);
  assert.equal(d.ended.permissions.length, 0);
  assert.ok(d.retry_preview.preview.requires.includes('future_acknowledged'));
  assert.equal(d.refused.receipt.code, 'permission_refused');
});
