import { canManageEndpoints } from './endpoint-policy';
import { deleteApplicationRules } from './application-rule-delete';
import { AUTOMATIC_ZONE_CAPABILITY, ZONE_CAPABILITY } from './network-zones';
import { ZoneRules } from './zone-rules';
import { PROCESS_CAPABILITY, sameProcessTarget } from './process-rules';
import { ObservedRules } from './observed-rules';
import { canManageRules, isWineConsentSchema } from './protocol';
import { randomUUID } from 'node:crypto';
import { Backend, call } from './backend';
import {
  validateEdit,
  STORED_ASK_CAPABILITY,
  type Rule,
  type RuleDraft,
  type RuleEdit,
  type Attempt,
} from './protocol';
// Draft identity, generation and version remain in main, never trusted from renderer.
export class Rules {
  private drafts = new Map<string, RuleDraft & { event?: string; id?: string; basis?: string; zoneRevision?: string }>();
  private receipts = new Map<
    string,
    { draft: string; request: object; rule: Rule; generation: string; id?: string }
  >();
  private busy = false;
  private observed: ObservedRules;
  private zones: ZoneRules;
  constructor(private backend: Backend) {
    this.observed = new ObservedRules(backend);
    this.zones = new ZoneRules(backend);
  }
  reconcile(value: unknown) {
    return this.zones.ownsReceipt(value)
      ? this.zones.reconcile(value)
      : this.observed.reconcile(value);
  }
  private authority() {
    const c = this.backend.view().control;
    if (!canManageRules(c) || !this.backend.controller)
      throw Error('Controller unavailable or read-only');
    return c;
  }
  async draft(source: unknown): Promise<RuleDraft> {
    if (!source || typeof source !== 'object' || Array.isArray(source))
      throw Error('Invalid source');
    if (Object.keys(source).join(',') === 'zone')
      return this.zones.draft((source as { zone: unknown }).zone);
    if (Object.keys(source).join(',') === 'observed')
      return this.observed.draft((source as { observed: unknown }).observed);
    if (Object.keys(source).join(',') === 'basis') return this.basisDraft((source as { basis: unknown }).basis);
    const s = source as { id?: string; event?: string };
    if (
      Object.keys(s).length !== 1 ||
      ![s.id, s.event].some((v) => typeof v === 'string' && v.length > 0 && v.length <= 256)
    )
      throw Error('Invalid source');
    await this.backend.pollControl();
    const c = this.authority();
    let rule: Rule;
    if (s.id) {
      const r = c.rules?.find((r) => r.id === s.id);
      if (!r) throw Error('Rule no longer exists');
      if (isWineConsentSchema(r.schema)) throw Error('Use Delete to revoke this saved Wine permission.');
      if (r.network_endpoint) throw Error('Endpoint rules are immutable. Delete and recreate through Endpoint permission.');
      if (r.schema === 5 || r.preset)
        throw Error(
          'Preset-owned rule: manage through the administrative Essential API; this editor cannot preserve its scope.',
        );
      rule = structuredClone(r);
      delete rule.native_shaping_identity;
      delete rule.wine_shaping_candidate;
    } else {
      const e = c.events.find((e) => e.id === s.event);
      if (!e?.remembered_filter || e.state !== 'awaiting-decision' || e.remainingMs <= 0)
        throw Error('Pending attributable request required');
      rule = {
        version: 0,
        id: '',
        created: '0001-01-01T00:00:00Z',
        schema: 2,
        executable: e.attribution.application?.executable || '',
        filter: structuredClone(e.remembered_filter),
        action: 'allow',
        disabled: false,
        priority: 0,
        expires: new Date(this.backend.now() + 3600000).toISOString(),
      };
    }
    // Convert legacy exact endpoints without widening their scope.
    if (rule.filter.remote && !rule.filter.remote_address) {
      const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(rule.filter.remote);
      if (!match) throw Error('Legacy endpoint cannot be edited safely');
      rule.filter.remote_address = match[1] || match[2];
      rule.filter.remote_port = Number(match[3]);
      rule.filter.remote = '';
    }
    const token = randomUUID(),
      draft = {
        token,
        generation: c.generation,
        rule,
        source: s.id ? 'Saved rule' : 'Pending request',
        ...s,
      };
    if (this.drafts.size >= 64) {
      const old = this.drafts.keys().next().value!;
      this.drafts.delete(old);
      for (const [key, p] of this.receipts) if (p.draft === old) this.receipts.delete(key);
    }
    this.drafts.set(token, draft);
    return draft;
  }
  // rule-from-basis-v1: a new, separate rule for the exact identity (application,
  // revision, UID) of an existing stored rule — e.g. a program that is not running.
  private async basisDraft(raw: unknown): Promise<RuleDraft> {
    const b = (raw && typeof raw === 'object' ? raw : {}) as { rule?: unknown; direction?: unknown; networkZone?: unknown };
    if (
      !['direction,rule', 'direction,networkZone,rule'].includes(Object.keys(b).sort().join(',')) ||
      (b.networkZone !== undefined && b.networkZone !== 'local' && b.networkZone !== 'internet') ||
      typeof b.rule !== 'string' || !b.rule || b.rule.length > 256 ||
      (b.direction !== 'incoming' && b.direction !== 'outgoing')
    )
      throw Error('Invalid source');
    await this.backend.pollControl();
    const c = this.authority();
    if (!c.capabilities?.includes(RULE_FROM_BASIS_CAPABILITY)) throw Error('Backend update required to add rules for a program that is not running');
    if (b.networkZone && (!c.capabilities?.includes(ZONE_CAPABILITY) || !c.networkZones))
      throw Error('Network-zone rule control unavailable');
    const basis = c.rules?.find((r) => r.id === b.rule);
    if (!basis) throw Error('Rule no longer exists');
    const f = basis.filter;
    if (isWineConsentSchema(basis.schema) || basis.network_endpoint || basis.preset || basis.schema === 5 || f.process || f.all_programs || f.all_uids || !f.application || !f.revision)
      throw Error('This rule cannot be the basis of a new application rule');
    const rule: Rule = {
      version: 0,
      id: '',
      created: '0001-01-01T00:00:00Z',
      schema: 2,
      executable: basis.executable,
      filter: { application: f.application, revision: f.revision, uid: f.uid, direction: b.direction, protocol: '*', remote_address: '*' } as Rule['filter'],
      action: 'allow',
      disabled: false,
      priority: basis.priority,
      expires: '0001-01-01T00:00:00Z',
    };
    if (b.networkZone) {
      rule.filter.network_zone = b.networkZone;
      rule.schema = c.networkZones?.model === 'automatic-peer-v1' ? 6 : 4;
      if (rule.schema === 6) rule.filter.zone_model = 'automatic-peer-v1';
    }
    const token = randomUUID(),
      draft = { token, generation: c.generation, rule, source: 'Saved rule identity', basis: basis.id, zoneRevision: c.networkZones?.revision };
    if (this.drafts.size >= 64) {
      const old = this.drafts.keys().next().value!;
      this.drafts.delete(old);
      for (const [key, p] of this.receipts) if (p.draft === old) this.receipts.delete(key);
    }
    this.drafts.set(token, draft);
    return draft;
  }
  async preview(value: unknown) {
    if (this.zones.ownsDraft((value as { token?: unknown })?.token))
      return this.zones.preview(value);
    if (this.observed.ownsDraft((value as { token?: unknown })?.token))
      return this.observed.preview(value);
    const e: RuleEdit = validateEdit(value),
      d = this.drafts.get(e.token),
      c = this.authority();
    if (!d || d.generation !== c.generation)
      throw Error('Generation changed; reopen editor with current rule');
    // Without stored-ask-v1 an Ask rule is read-only: never written as allow/block, never created.
    if (
      (e.action === 'ask' || d.rule.action === 'ask') &&
      !c.capabilities?.includes(STORED_ASK_CAPABILITY)
    )
      throw Error('Ask rule is read-only: backend update required (stored-ask-v1)');
    for (const [k, v] of this.receipts) if (v.draft === e.token) this.receipts.delete(k);
    const rule = structuredClone(d.rule);
    if (e.share_with_root !== undefined) {
      if (!c.capabilities?.includes('explicit-root-sharing-v1')) throw Error('Backend update required for explicit root sharing');
      if (e.share_with_root) rule.share_with_root = true;
      else delete rule.share_with_root;
    }
    Object.assign(rule, {
      schema: [4, 6].includes(d.rule.schema) ? d.rule.schema : d.rule.filter.process ? 3 : 2,
      action: e.action,
      disabled: e.disabled,
      priority: e.priority,
    });
    Object.assign(rule.filter, {
      protocol: e.protocol,
      remote_address: e.remote_address,
      local_port: e.local_port,
      remote_port: e.remote_port,
      remote: '',
    });
    if (d.basis) {
      const zone = e.network_zone ?? rule.filter.network_zone ?? '';
      if (zone && (!c.capabilities?.includes(ZONE_CAPABILITY) || !c.networkZones || c.networkZones.revision !== d.zoneRevision))
        throw Error('Network classification changed or unavailable; reopen editor');
      if (zone && c.networkZones?.model === 'automatic-peer-v1' && !c.capabilities?.includes(AUTOMATIC_ZONE_CAPABILITY))
        throw Error('Automatic classification capability missing');
      if (zone) {
        rule.filter.network_zone = zone;
        rule.schema = c.networkZones?.model === 'automatic-peer-v1' ? 6 : 4;
        if (rule.schema === 6) rule.filter.zone_model = 'automatic-peer-v1';
        else delete rule.filter.zone_model;
      } else {
        delete rule.filter.network_zone;
        delete rule.filter.zone_model;
        rule.schema = 2;
      }
    } else if (e.network_zone !== undefined && e.network_zone !== (rule.filter.network_zone || ''))
      throw Error('Network zone is immutable; create a new rule to change it');
    if (e.expiry !== 'preserve')
      rule.expires =
        e.expiry === 'hour'
          ? new Date(this.backend.now() + 3600000).toISOString()
          : '0001-01-01T00:00:00Z';
    if (rule.filter.process && !c.capabilities?.includes(PROCESS_CAPABILITY))
      throw Error('Process-rule backend capability unavailable; no mutation');
    const request = {
      generation: d.generation,
      ...([4, 6].includes(rule.schema) ? { zone_revision: c.networkZones?.revision } : {}),
      id: d.id || '',
      event_id: d.event || '',
      ...(d.basis ? { basis_rule_id: d.basis } : {}),
      expected_version: d.id ? d.rule.version : undefined,
      rule,
    };
    const r = await call(this.backend.controller!, { operation: 'rule-preview', ...request });
    if (r.error || !r.saved_rule || !r.scope_preview || r.generation !== d.generation)
      throw Error(r.error || 'Preview not acknowledged');
    if (r.saved_rule.schema !== rule.schema || r.saved_rule.filter.zone_model !== rule.filter.zone_model || r.saved_rule.filter.network_zone !== rule.filter.network_zone)
      throw Error('Preview changed immutable network classification; use explicit migration instead');
    if (!sameProcessTarget(r.saved_rule.filter.process, rule.filter.process))
      throw Error('Preview changed immutable process target');
    const receipt = randomUUID();
    this.receipts.set(receipt, {
      draft: e.token,
      request,
      rule: r.saved_rule,
      generation: d.generation,
      ...([4, 6].includes(rule.schema) ? { zone_revision: c.networkZones?.revision } : {}),
      id: d.id,
    });
    return { receipt, preview: r.scope_preview, verifiedRule: r.saved_rule };
  }
  async save(receipt: unknown): Promise<Attempt> {
    return this.backend.ruleMutation
      ? this.backend.ruleMutation(() => this.saveInner(receipt))
      : this.saveInner(receipt);
  }
  private async saveInner(receipt: unknown): Promise<Attempt> {
    if (this.zones.ownsReceipt(receipt)) return this.zones.save(receipt);
    if (this.observed.ownsReceipt(receipt)) return this.observed.save(receipt);
    if (typeof receipt !== 'string' || receipt.length > 128) throw Error('Invalid preview receipt');
    const p = this.receipts.get(receipt);
    this.receipts.delete(receipt);
    if (!p || this.busy) throw Error('Fresh preview required');
    const c = this.authority();
    if (c.generation !== p.generation) throw Error('Generation changed; reopen editor');
    if (
      p.rule.filter.process &&
      (!c.capabilities?.includes(PROCESS_CAPABILITY) ||
        c.rule_states?.[p.rule.id]?.state !== 'active')
    )
      throw Error('Process target is inactive or unavailable; no save sent');
    if (p.rule.filter.network_zone && c.networkZones?.revision !== (p.request as {zone_revision?: string}).zone_revision)
      throw Error('Network classification changed; preview again before saving');
    this.busy = true;
    try {
      const r = await call(this.backend.controller!, { operation: 'rule-save', ...p.request });
      if (r.error)
        return {
          phase: 'rejected',
          message:
            r.error +
            '; preview again. For a version conflict, reload the current version before previewing.',
        };
      if (
        !r.saved_rule ||
        r.generation !== p.generation ||
        // Existing rule: same id. New rule: the daemon assigns the id at save, so the
        // saved content must equal the reviewed content instead.
        (p.id ? r.saved_rule.id !== p.rule.id : !sameNewRule(r.saved_rule, p.rule)) ||
        r.saved_rule.schema !== p.rule.schema ||
        r.saved_rule.filter.zone_model !== p.rule.filter.zone_model ||
        r.saved_rule.filter.network_zone !== p.rule.filter.network_zone ||
        !sameProcessTarget(r.saved_rule.filter.process, p.rule.filter.process)
      )
        throw Error('Missing save acknowledgement');
      this.drafts.delete(p.draft);
      return { phase: 'acknowledged', rule: r.saved_rule, message: 'Rule saved by backend' };
    } catch (e) {
      return {
        phase: 'unknown',
        message:
          'Save outcome unresolved. Do not resubmit. Inspect saved rules after reconnect: ' +
          String(e),
      };
    } finally {
      this.busy = false;
      await this.backend.pollControl();
    }
  }
  async deleteApplication(value: unknown): Promise<Attempt> {
    if (this.busy) return { phase: 'rejected', message: 'A rule operation is in progress.' };
    this.busy = true;
    try {
      // Refresh both rules and Activity policy after every outcome, including a stale selection.
      return await this.backend.ruleMutation(() => deleteApplicationRules(this.backend, value));
    } finally {
      this.busy = false;
    }
  }
  async delete(value: unknown): Promise<Attempt> {
    return this.backend.ruleMutation
      ? this.backend.ruleMutation(() => this.deleteInner(value))
      : this.deleteInner(value);
  }
  private async deleteInner(value: unknown): Promise<Attempt> {
    const v = value as { id: string; generation: string; version: number };
    if (
      !v ||
      Object.keys(v).sort().join(',') !== 'generation,id,version' ||
      typeof v.id !== 'string' ||
      !v.id ||
      v.id.length > 256 ||
      typeof v.generation !== 'string' ||
      !v.generation ||
      v.generation.length > 256 ||
      !Number.isSafeInteger(v.version) ||
      v.version < 0
    )
      throw Error('Invalid deletion');
    const c = this.authority();
    if (c.rules?.find(r => r.id === v.id)?.network_endpoint && !canManageEndpoints(c)) throw Error('Endpoint deletion requires administrator authority');
    if (!c.capabilities?.includes('conditional-rule-delete-v1'))
      throw Error(
        'Safe Delete unavailable: backend must advertise conditional-rule-delete-v1. No legacy fallback.',
      );
    if (this.busy) throw Error('Rule operation already in progress');
    this.busy = true;
    try {
      const r = await call(this.backend.controller!, {
        operation: 'rule-delete',
        generation: v.generation,
        id: v.id,
        expected_version: v.version,
      });
      if (r.error || r.error_code) {
        const guidance: Record<string, string> = {
          version_conflict:
            'Rule changed; no deletion. Refreshing rules; review the new snapshot and confirm again.',
          generation_conflict:
            'Backend generation changed; no deletion. Refreshing session and rules; review and confirm again.',
          not_found: 'Rule is already absent; this client did not delete it.',
        };
        return {
          phase: 'rejected',
          message: [r.error_code, r.error, guidance[r.error_code]].filter(Boolean).join(' · '),
        };
      }
      if (
        r.generation !== v.generation ||
        r.deleted_rule?.id !== v.id ||
        r.deleted_rule.version !== v.version
      )
        throw Error('Deletion acknowledgement does not match submitted generation, ID and version');
      return {
        phase: 'acknowledged',
        message: 'Rule deleted by backend (matching conditional acknowledgement)',
      };
    } catch (e) {
      return {
        phase: 'unknown',
        message:
          'Delete outcome unresolved; refreshing authoritative rules. Absence does not prove this client deleted it. No automatic retry. ' +
          String(e),
      };
    } finally {
      this.busy = false;
      await this.backend.pollControl();
    }
  }
}

export const RULE_FROM_BASIS_CAPABILITY = 'rule-from-basis-v1';
/** A newly created rule as saved equals the reviewed one (ids/creation time differ). */
export function sameNewRule(saved: Rule, reviewed: Rule) {
  const norm = (r: Rule) =>
    JSON.stringify([r.action, r.disabled, r.priority, r.executable, r.schema, {
      ...r.filter, remote: r.filter.remote || '', remote_address: r.filter.remote_address || '*',
      local_port: r.filter.local_port || 0, remote_port: r.filter.remote_port || 0,
    }]);
  return norm(saved) === norm(reviewed);
}
