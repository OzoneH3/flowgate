import type { ClientState } from './protocol';
// Electron-main transport sequence, not daemon policy authority or a rule revision.
// It orders async invoke replies against pushed frames within this app lifetime.
export function acceptsPublication(previous: ClientState | undefined, next: ClientState) {
  return (
    previous?.publication === undefined ||
    next.publication === undefined ||
    next.publication >= previous.publication
  );
}

// Main dashboard only. The observer replaces its entire observation on each
// read (including failures). Sequence alone does not identify a socket census.
export type ActivityFrame = ClientState & { activityToken?: number; reuseActivity?: true };
export class ActivityFrames {
  private sent?: WeakRef<ClientState['observation']>;
  private generation = '';
  private token = 0;

  reset() {
    this.sent = undefined;
  }

  // Invokes and show/restore always carry a complete snapshot. A late reply
  // must never advance the base for subsequent pushes.
  snapshot(state: ClientState): ActivityFrame {
    return this.sent?.deref() === state.observation && this.generation === state.control.generation
      ? { ...state, activityToken: this.token }
      : state;
  }

  push(state: ClientState, send: (frame: ActivityFrame) => void) {
    const { observation, control } = state;
    if (!observation.activity) {
      this.reset();
      send(state);
      return;
    }
    const frame = this.snapshot(state);
    if (frame.activityToken !== undefined) {
      send({ ...frame, reuseActivity: true, observation: { ...observation, activity: undefined } });
      return;
    }
    send({ ...state, activityToken: ++this.token });
    this.sent = new WeakRef(observation);
    this.generation = control.generation;
  }
}

// Only the immutable Activity inventory may be reused. All permissions,
// protection, pending requests, clocks and observer metadata come from next.
export function restoreActivity(previous: ActivityFrame | undefined, next: ActivityFrame): ActivityFrame | undefined {
  if (!next.reuseActivity) return next;
  if (!previous?.observation.activity || next.activityToken === undefined ||
      next.activityToken !== previous.activityToken ||
      next.observation.generation !== previous.observation.generation ||
      next.control.generation !== previous.control.generation) return;
  const { reuseActivity: _reuse, ...full } = next;
  return { ...full, observation: { ...next.observation, activity: previous.observation.activity } };
}
