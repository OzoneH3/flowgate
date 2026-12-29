import type { ProcessSessionPreview, ProcessSessionChoice, SessionMatch } from './process-session';

export const narrowSession = (): SessionMatch => ({ address: 'current', port: 'current' });
type Action = ProcessSessionChoice['action'];
type Pair = Record<Action, ProcessSessionPreview>;

// The two buttons are a single review. A failed or late half never enables
// its sibling. No reply is carried between request instances or drafts.
export class SessionReview {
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
  async prepare(key: string, preview: (action: Action) => Promise<ProcessSessionPreview>) {
    this.reset();
    const sequence = this.sequence;
    this.key = key;
    this.busy = true;
    try {
      const [allow, block] = await Promise.all([preview('allow'), preview('block')]);
      if (sequence !== this.sequence) return;
      const scope = (p: ProcessSessionPreview) => {
        const { id, action, description, ...rest } = p.permission;
        return JSON.stringify(rest);
      };
      if (scope(allow) !== scope(block) || allow.permission.action !== 'allow' || block.permission.action !== 'block')
        throw Error('Process scope changed. Refresh review.');
      this.pair = { allow, block };
    } catch (error) {
      if (sequence === this.sequence)
        this.message = String((error as Error).message || error).replace(/^Error invoking remote method '[^']*': /, '');
    } finally {
      if (sequence === this.sequence) this.busy = false;
    }
  }
  expires() {
    return this.pair ? Math.min(...Object.values(this.pair).map(p => Date.parse(p.expires_at))) : Infinity;
  }
  reviewed(key: string, now: number) {
    return this.key === key && now < this.expires() ? this.pair : undefined;
  }
}
