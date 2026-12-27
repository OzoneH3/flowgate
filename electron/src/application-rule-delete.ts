import { randomUUID } from 'node:crypto';
import { Backend, call } from './backend';
import {
  APPLICATION_RULE_DELETE, MAX_APPLICATION_RULES, canManageRules, deletableApplicationRule,
  type ApplicationRuleDelete, type Attempt,
} from './protocol';

function validSelection(value: unknown): value is ApplicationRuleDelete {
  const v = value as ApplicationRuleDelete;
  if (!v || Object.keys(v).sort().join() !== 'application,generation,rules,uid' ||
      typeof v.application !== 'string' || !v.application ||
      typeof v.generation !== 'string' || !v.generation ||
      !Number.isSafeInteger(v.uid) || v.uid < 0 || v.uid > 0xffffffff ||
      !Array.isArray(v.rules) || !v.rules.length || v.rules.length > MAX_APPLICATION_RULES) return false;
  const ids = new Set<string>();
  for (const ref of v.rules) {
    if (!ref || Object.keys(ref).sort().join() !== 'id,version' ||
        typeof ref.id !== 'string' || !ref.id || ids.has(ref.id) ||
        !Number.isSafeInteger(ref.version) || ref.version < 0) return false;
    ids.add(ref.id);
  }
  return true;
}

function rejected(reason: string): Attempt {
  return { phase: 'rejected', message: `No rules deleted. ${reason}` };
}

// Both the immediate reply and a completed receipt must cover the entire
// submitted snapshot. Absence from a refreshed list proves nothing.
function deletionResult(result: unknown, rules: ApplicationRuleDelete['rules']): Attempt | undefined {
  const r = result as { error?: string; error_code?: string; deleted_rules?: unknown };
  if (!r) return;
  if (r.error_code || r.error) {
    if (r.deleted_rules !== undefined ||
        (r.error_code && typeof r.error_code !== 'string') || (r.error && typeof r.error !== 'string')) return;
    const stale: Record<string, string> = {
      version_conflict: 'A rule changed.',
      generation_conflict: 'The controller changed.',
      not_found: 'A rule is missing.',
      invalid_target: 'A rule is outside this selection.',
    };
    const reason = stale[r.error_code || ''];
    return rejected(reason ? reason + ' Review and confirm again.' : String(r.error || r.error_code));
  }
  if (!Array.isArray(r.deleted_rules) || r.deleted_rules.length !== rules.length) return;
  const expected = new Map(rules.map(({ id, version }) => [id, version]));
  for (const ref of r.deleted_rules) {
    if (!ref || !expected.has(ref.id) || expected.get(ref.id) !== ref.version) return;
    expected.delete(ref.id);
  }
  return {
    phase: 'acknowledged',
    message: `Deleted ${rules.length} saved application ${rules.length === 1 ? 'rule' : 'rules'}.`,
  };
}

export async function deleteApplicationRules(backend: Backend, value: unknown): Promise<Attempt> {
  if (!validSelection(value)) return rejected('Invalid application rule selection.');
  const c = backend.view().control;
  const socket = backend.controller;
  if (!canManageRules(c) || !socket) return rejected('Controller unavailable or read-only.');
  if (!c.capabilities?.includes(APPLICATION_RULE_DELETE))
    return rejected('This controller cannot delete app rules together.');
  const { generation, application, uid, rules } = value;
  // Validate against current main-process evidence. Never expand, shrink
  // or replace the reviewed set, even if a refresh added matching rules.
  const inventory = new Map(c.rules?.map((rule) => [rule.id, rule]));
  if (generation !== c.generation || !rules.every(({ id, version }) => {
    const rule = inventory.get(id);
    return rule && rule.version === version && deletableApplicationRule(rule) &&
      rule.filter.application === application && rule.filter.uid === uid;
  })) return rejected('Rules or controller changed. Review and confirm again.');

  const mutation_id = c.capabilities.includes('mutation-receipts-v1')
    ? randomUUID().replaceAll('-', '') : undefined;
  const operation = 'application-rule-delete';
  const request = {
    operation, generation, mutation_id, application_rule_delete: { application, uid, rules },
  };
  // The v1 scanner accepts one line of at most 16 KiB, including its newline.
  if (Buffer.byteLength(JSON.stringify({ version: 1, ...request })) >= 16384)
    return rejected('Selection too large for one request. Delete rules individually.');
  const reply = await call(socket, request).catch(() => undefined);
  if (reply && (reply.generation === generation || reply.error_code === 'generation_conflict')) {
    const result = deletionResult(reply, rules);
    if (result) return result;
  }
  if (mutation_id) {
    // Read once, never resend the write. A pending, missing or mismatched
    // receipt cannot confirm either success or failure.
    const lookup = await call(socket, { operation: 'mutation-status', generation, mutation_id })
      .catch(() => undefined);
    const receipt = lookup?.mutation_receipt as {
      id: string; operation: string; state: string; result: unknown;
    } | undefined;
    if (lookup?.generation === generation && !lookup.error && !lookup.error_code &&
        receipt?.id === mutation_id && receipt.operation === operation && receipt.state === 'completed') {
      const result = deletionResult(receipt.result, rules);
      if (result) return result;
    }
  }
  return { phase: 'unknown', message: 'Delete outcome unknown. Review current rules. No automatic retry.' };
}
