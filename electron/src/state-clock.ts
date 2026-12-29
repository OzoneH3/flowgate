import type { ClientState } from './protocol';
// Clock messages carry no authority or inventory. Reject late ticks from another daemon.
export interface StateClock {
  generation: string;
  serverNow: number;
  clockAnchor?: ClientState['control']['clockAnchor'];
  publication?: number;
  queue?: Pick<NonNullable<ClientState['prompt']>, 'pendingRequests' | 'pendingGroups' | 'nextGroups' | 'similar'>;
}
export function advanceClock(
  state: ClientState | undefined,
  clock: StateClock,
): ClientState | undefined {
  if (
    !state ||
    (clock.publication !== undefined &&
      state.publication !== undefined &&
      clock.publication < state.publication) ||
    state.control.generation !== clock.generation ||
    !Number.isFinite(clock.serverNow) ||
    clock.serverNow < (state.control.serverNow ?? -Infinity)
  )
    return state;
  const now = clock.serverNow;
  return {
    ...state,
    ...(state.prompt && (clock.queue || state.prompt.blockGroup) ? {
      prompt: {
        ...state.prompt, ...clock.queue,
        ...(state.prompt.blockGroup ? {
          blockGroup: {
            ...state.prompt.blockGroup,
            remainingMs: Math.max(0, state.prompt.blockGroup.remainingMs - (now - (state.control.serverNow ?? now))),
          },
        } : {}),
      },
    } : {}),
    publication: clock.publication ?? state.publication,
    control: {
      ...state.control,
      serverNow: now,
      clockAnchor: clock.clockAnchor,
      policy:
        state.control.policy?.snapshot.valid_until &&
        Date.parse(state.control.policy.snapshot.valid_until) <= now
          ? undefined
          : state.control.policy,
      events: state.control.events.map((e) => ({
        ...e,
        remainingMs: Math.max(0, Date.parse(e.deadline) - now),
      })),
    },
  };
}
