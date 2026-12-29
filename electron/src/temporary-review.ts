import type {
  ScopedTemporaryChoice, ScopedTemporaryOffer, ScopedTemporaryPermission,
  ScopedTemporaryPreview, TemporaryMatch,
} from './scoped-temporary';
import { durationLabel } from './process-lease';

export type TemporaryDraft = Omit<TemporaryMatch, 'identity'> & {identity: TemporaryMatch['identity'] | ''};
export function narrowTemporary(offer?: ScopedTemporaryOffer): TemporaryDraft {
  return {
    identity: offer?.identities.includes('process') ? 'process' : '',
    address: 'current', port: 'current', protocol: 'current', network: 'current',
  };
}
export function temporarySeconds(value: string) {
  return /^temp-(15|30|60|300|600|1800|3600)$/.test(value) ? Number(value.slice(5)) : 0;
}
export function temporaryDuration(seconds: number, full = false) {
  if (seconds === 3600) return '1 hour';
  if (!full) return durationLabel(seconds);
  return seconds < 60 ? seconds + ' seconds' : seconds === 60 ? '1 minute' : seconds / 60 + ' minutes';
}
export function offeredMatch(draft: TemporaryDraft, offer?: ScopedTemporaryOffer): TemporaryMatch | undefined {
  const { identity, protocol, address, port, network } = draft;
  if (identity && offer?.identities.includes(identity) && offer.protocols.includes(protocol) &&
      offer.addresses.includes(address) && offer.ports.includes(port) && offer.networks.includes(network))
    return { identity, protocol, address, port, network };
}

type Action = ScopedTemporaryChoice['action'];
type Pair = Record<Action, ScopedTemporaryPreview>;

// The projected number of matches can change between reads. It neither
// identifies this permission nor freezes membership as a grouped Once does.
function sameScope(a: ScopedTemporaryPermission, b: ScopedTemporaryPermission) {
  const scope = (p: ScopedTemporaryPermission) => [
    p.event_id, p.application, p.revision, p.executable, p.kind, p.prefix, p.uid,
    p.pid, p.start, p.wine_execution, p.identity_scope, p.direction, p.protocol,
    p.local_address, p.remote_address, p.service_port, p.interface_index,
    p.network_zone, p.network_revision, p.rule, p.duration_seconds, p.lifetime,
    p.policy_expires_at,
  ];
  return JSON.stringify(scope(a)) === JSON.stringify(scope(b));
}

export class TemporaryReview {
  private sequence = 0;
  private key = '';
  private pair?: Pair;
  busy = false;
  message = '';
  reset() {
    this.sequence++;
    this.key = this.message = '';
    this.pair = undefined;
    this.busy = false;
  }
  async prepare(key: string, preview: (action: Action) => Promise<ScopedTemporaryPreview>) {
    this.reset();
    const sequence = this.sequence;
    this.key = key;
    this.busy = true;
    try {
      const [allow, block] = await Promise.all([preview('allow'), preview('block')]);
      if (sequence !== this.sequence) return;
      if (allow.permission.action !== 'allow' || block.permission.action !== 'block' ||
          allow.token === block.token || !sameScope(allow.permission, block.permission))
        throw Error('Scope changed. Refresh review.');
      this.pair = { allow, block };
    } catch (error) {
      if (sequence === this.sequence)
        this.message = String((error as Error).message || error).replace(/^Error invoking remote method '[^']*': /, '');
    } finally {
      if (sequence === this.sequence) this.busy = false;
    }
  }
  expires() {
    if (!this.pair) return Infinity;
    const { allow, block } = this.pair;
    const cap = allow.permission.policy_expires_at;
    return Math.min(Date.parse(allow.expires_at), Date.parse(block.expires_at), cap ? Date.parse(cap) : Infinity);
  }
  reviewed(key: string, now: number) {
    return this.key === key && now < this.expires() ? this.pair : undefined;
  }
}

export function temporarySummary(p: ScopedTemporaryPermission) {
  const subject = p.identity_scope === 'application' ? 'All instances + launches' : 'This process';
  const address = p.remote_address === '*' ? 'Any address' : 'This address';
  const port = p.service_port ? 'Port ' + p.service_port : 'Any port';
  const protocol = p.protocol === 'both' ? 'TCP + UDP' : p.protocol.toUpperCase();
  const scope = p.remote_address === '*' && !p.service_port ? 'Any address & port' : address + ' · ' + port;
  return [subject, protocol, scope].join(' · ');
}
