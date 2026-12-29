import { groupKey, requestGroups, promptCandidates, MIN_PROMPT_TIME_MS } from './automatic-prompts';
import { reviewedBlockGroup } from './block-group';
import { iconKey } from './icons';
import { counterpart, LOCAL_PAIR_CAPABILITY } from './local-pair';
import { DECISION_IMPACT_CAPABILITY, REMEMBER_FIELDS_CAPABILITY, REMEMBER_ZONE_CAPABILITY } from './decision-remember';
import { FOR_A_WHILE_CAPABILITY, FOR_A_WHILE_DURATIONS_CAPABILITY } from './process-lease';
import { REQUEST_FOR_A_WHILE_CAPABILITY } from './prompt-decision';
import { REQUEST_RULE_CAPABILITY } from './request-rule';
import { gameIconApplication, verifiedLaunch } from './provenance';
import type { RequestRef } from './notifications';
import type { Application, ClientState } from './protocol';

const requestCapabilities = new Set([
  LOCAL_PAIR_CAPABILITY,
  DECISION_IMPACT_CAPABILITY,
  REMEMBER_FIELDS_CAPABILITY,
  REMEMBER_ZONE_CAPABILITY,
  FOR_A_WHILE_CAPABILITY,
  FOR_A_WHILE_DURATIONS_CAPABILITY,
  REQUEST_FOR_A_WHILE_CAPABILITY,
  REQUEST_RULE_CAPABILITY,
]);

export function promptQueue(state: ClientState, ref: RequestRef) {
  const c = state.control;
  const bound = Boolean(ref.id && ref.generation && c.generation === ref.generation);
  const own = bound && c.events.find((e) => e.id === ref.id);
  const ownGroup = own ? groupKey(own) : ref.group;
  const groups = bound && c.connected ? requestGroups(c.events) : [];
  return {
    pendingRequests: groups.reduce((count, group) => count + group.count, 0),
    pendingGroups: groups.length,
    nextGroups: promptCandidates(state, groups, MIN_PROMPT_TIME_MS, ref).length,
    similar: groups.find((g) => g.key === ownGroup)?.count ?? 0,
  };
}

// This frame is constructed in the main process. A permission document receives
// only its bound request, the local peer, signed Block once IDs and queue totals.
export function promptState(state: ClientState, ref: RequestRef): ClientState {
  const c = state.control;
  const bound = Boolean(ref.id && ref.generation && c.generation === ref.generation);
  const own = bound ? c.events.find((e) => e.id === ref.id) : undefined;
  const blockGroup = own ? reviewedBlockGroup(c, own) : undefined;
  const peer = own && counterpart(own, c.events);
  const launch = verifiedLaunch(own?.attribution.provenance);
  const game =
    launch &&
    Object.values(state.observation.activity?.processes || {}).find(
      (p) =>
        p.provenance?.group === launch.group &&
        p.provenance?.role === 'game' &&
        verifiedLaunch(p.provenance),
    )?.application;
  return {
    publication: state.publication,
    prompt: {
      ...promptQueue(state, ref),
      ...(blockGroup ? { blockGroup } : {}),
      zoneRevision: own ? c.networkZones?.revision : undefined,
      gameApplication: game?.key ? game : undefined,
    },
    observation: { connected: false, generation: '', message: '' },
    control: {
      connected: bound && c.connected,
      generation: c.generation,
      readOnly: !bound || c.readOnly,
      scoped_temporary_capability: bound ? c.scoped_temporary_capability : undefined,
      scopedTemporaryDurations: bound ? c.scopedTemporaryDurations : undefined,
      wine_process_session_capability: bound ? c.wine_process_session_capability : undefined,
      process_session_capability: bound ? c.process_session_capability : undefined,
      mode: '',
      message: '',
      permissions:
        bound && c.permissions
          ? {
              role: c.permissions.role,
              policy_scope: c.permissions.policy_scope,
              observation_scope: c.permissions.observation_scope,
              can_decide: c.permissions.can_decide,
              can_manage_rules: c.permissions.can_manage_rules,
            }
          : undefined,
      capabilities: bound
        ? c.capabilities?.filter((capability) => requestCapabilities.has(capability))
        : undefined,
      serverNow: c.serverNow,
      forAWhileDurations: bound ? c.forAWhileDurations : undefined,
      reconciling: bound && c.reconciling,
      events: own ? (peer ? [own, peer] : [own]) : [],
      rules: own?.ask_rule ? c.rules?.filter((r) => r.id === own.ask_rule!.id) : undefined,
      processLeases: bound
        ? c.processLeases?.filter(
            (l) =>
              l.event_id === ref.id ||
              (own?.attribution.owners.length === 1 &&
                own.attribution.owners[0].pid === l.pid &&
                !!l.start &&
                String(own.attribution.owners[0].start_ticks) === l.start &&
                own.attribution.owners[0].uid === l.uid),
          )
        : undefined,
      permissionResults: bound
        ? c.permissionResults?.filter(
            (r) => r.eventId === ref.id && r.generation === ref.generation,
          )
        : undefined,
    },
  };
}

export function promptMetadataKeys(state: ClientState, keys: unknown) {
  const allowed = new Set<string>();
  const add = (a?: Application) => {
    if (a?.key) allowed.add(iconKey(a));
  };
  add(state.prompt?.gameApplication);
  for (const e of state.control.events) {
    const p = e.attribution.provenance;
    add(e.attribution.application);
    add(gameIconApplication(p));
    add(p?.invocation?.application);
    add(p?.parent?.application);
    add(p?.parent?.invocation?.application);
  }
  if (!Array.isArray(keys) || keys.length > 128 || keys.some((k) => !allowed.has(k)))
    throw Error('Metadata belongs to another request');
  return keys;
}

export function promptAccountVisible(state: ClientState, uid: unknown) {
  return (
    Number.isInteger(uid) &&
    (state.control.events.some(
      (e) => e.attribution.owners.some((o) => o.uid === uid) || e.local_peer?.owner?.uid === uid,
    ) ||
      !!state.control.processLeases?.some((l) => l.uid === uid))
  );
}

export function promptDocumentMatches(url: string, ref: RequestRef) {
  try {
    const frame = new URL(url);
    return (
      frame.protocol === 'flowgate:' &&
      frame.host === 'app' &&
      frame.pathname === '/prompt.html' &&
      frame.searchParams.get('request') === ref.id &&
      frame.searchParams.get('generation') === ref.generation
    );
  } catch {
    return false;
  }
}
