import { inventory, longAddress } from './fixture.mjs';
const date = (t) => new Date(t).toISOString();
const protocol = 'tcp',
  direction = 'outgoing';
const uid = 1000;
const zone = {
  state: 'known',
  zone: 'internet',
  revision: 'zones',
  source: 'fixture',
  reason: 'Synthetic network',
};
const filter = {
  application: 'lab-0',
  revision: 'r1',
  uid,
  direction,
  protocol,
  remote_address: longAddress,
  local_port: 0,
  remote_port: 443,
};
const since = '2026-01-03T11:30:00Z';
export function visualReply(result, request, state) {
  const now = result.server_time;
  delete result.error;
  if (state.queue)
    result.queue_health = {
      state: 'pressure',
      sampled_at: now,
      counter_units: { attribution_capacity_rejections: 'packets' },
      sessions: [101, 102].map((queue) => ({
        queue,
        generation: String(queue).padStart(32, '0'),
        direction: 'both',
        started_at: since,
        saturated: false,
        counters: { attribution_capacity_rejections: '20' },
        recent_counters: { attribution_capacity_rejections: '2' },
        last_issue_at: now,
        last_admission_mask: 1,
        gauges: {
          kernel: { sampled_at: now, packets: 0, queue_drops: 0, user_drops: 0, sequence: 10001 },
          ...(queue === 101 ? { attribution_packets: 1, retained_packets: 0 } : {}),
        },
      })),
    };
  result.capabilities.push(
    'decision-log-v1',
    'observed-usage-v1',
    'decision-zone-remember-v1',
    'network-zone-policy-v1',
  );
  result.network_zones = {
    model: 'configured-prefix-v1',
    revision: 'zones',
    local_prefixes: [],
    internet_prefixes: [],
    reason: 'Synthetic',
  };
  if (request.operation === 'decision-timeout-status')
    return { ...result, decision_timeout: { seconds: 60, revision: '1' } };
  if (request.operation === 'rule-preview')
    return {
      ...result,
      saved_rule: request.rule,
      scope_preview: 'Outgoing TCP on this endpoint for the selected application.',
    };
  const procs = inventory(25, 0, 'rank', now, 1).processes;
  const samples = Object.values(procs).filter((p) => p.id !== 'p2');
  if (request.operation === 'decision-log')
    return {
      ...result,
      decision_log: {
        scope: 'machine',
        log_id: 'synthetic-log',
        newest: String(samples.length),
        has_more: false,
        next_before: '',
        health: { state: 'ok', recording: true },
        records: samples.map(({ application }, i) => ({
          id: 'decision-' + i,
          sequence: String(samples.length - i),
          kind: 'final',
          generation: result.generation,
          request_id: 'fixture-' + i,
          time: now,
          mode: 'daemon-monitor',
          principal_uid: uid,
          application,
          delivery: 'not_observed',
          flow: {
            direction,
            protocol,
            family: 'ipv6',
            local: '[2001:db8::1]:52123',
            remote: '[' + longAddress + ']:443',
          },
          decision: {
            action: 'block',
            source: 'user',
            scope: 'once',
            reason: 'Synthetic isolated desktop decision',
          },
          verdict: { state: 'drop_submitted' },
        })),
      },
    };
  if (request.operation === 'observed-usage')
    return {
      ...result,
      observed_usage: {
        version: 1,
        epoch: 'fixture',
        sequence: String(state.sequence),
        started_at: since,
        sampled_at: now,
        scope: 'machine',
        partial: true,
        attribution: 'sampled-owner',
        capacity_limited: false,
        saturated: false,
        sources: ['tcp-transport-payload', 'udp-api-reported'].map((source) => ({
          source,
          state: 'active',
          reason: 'Synthetic counters',
        })),
        entries: samples.map(({ application }, i) => ({
          id: 'usage-' + i,
          uid,
          application,
          source: i % 2 ? 'tcp-transport-payload' : 'udp-api-reported',
          uploaded: '133000',
          downloaded: '9007199254740993',
          first_observed_at: since,
          last_observed_at: now,
          partial: true,
        })),
      },
    };
  if (!['list', 'decision-preview'].includes(request.operation))
    return { ...result, error: 'Unsupported in synthetic visual fixture' };
  result.rules = samples.map(({ application }, i) => ({
    id: 'fixture-' + i,
    version: 1,
    schema: 2,
    created: since,
    expires: '0001-01-01T00:00:00Z',
    executable: application.executable,
    filter: { ...filter, application: application.key, remote_port: 443 + i },
    priority: 100,
    action: i % 2 ? 'allow' : 'block',
    disabled: i === 2,
  }));
  result.events = Array.from({ length: state.pending || 0 }, (_, i) => {
    const p = i < 8 || i % 3 ? procs.p0 : procs.p14;
    const app = p.application;
    const port = i < 8 ? 443 : 444 + (i % 4);
    return {
      ...(i < 8 ? { block_group: '9'.repeat(128), block_group_count: 8 } : {}),
      id: (i + 1).toString(16).padStart(32, '0'),
      state: 'awaiting-decision',
      first_seen: date(state.started + i),
      deadline: date(state.started + (state.expire ? 0 : 180000)),
      flow: {
        direction,
        protocol,
        network_scope: zone,
        local: '[2001:db8::1]:' + (30000 + i),
        remote: '[' + longAddress + ']:' + port,
      },
      attribution: {
        status: 'directly-associated',
        visibility_complete: true,
        application: app,
        owners: [p],
        permission_target: {
          kind: 'application',
          label: app.name,
          once: 'Only this held connection.',
          remember: 'This application',
          key_basis: 'verified executable',
        },
      },
      remembered_filter: { ...filter, application: app.key, remote_port: port },
      scope_previews: { once: 'Only this held connection.', persistent: 'This application.' },
    };
  });
  if (request.operation === 'decision-preview') {
    const q = request,
      e = result.events.find((e) => e.id === q.id);
    if (!e) return { ...result, error: 'Request no longer pending' };
    const rule = {
      id: 'review',
      version: 1,
      schema: 2,
      executable: e.attribution.application.executable,
      action: q.action,
      created: now,
      expires: '0001-01-01T00:00:00Z',
      filter: {
        ...e.remembered_filter,
        protocol: q.remember?.protocol ? protocol : '*',
        remote_address: q.remember?.address ? longAddress : '*',
        remote_port: q.remember?.port ? e.remembered_filter.remote_port : 0,
      },
    };
    return {
      ...result,
      events: [],
      rules: [],
      decision_preview: {
        ...q,
        event_id: e.id,
        token: 'review-' + q.action + '-' + q.id,
        expires_at: date(Date.now() + 30000),
        connection_network: zone,
        scope_preview: e.scope_previews[q.scope],
        summary: q.action + ' this application.',
        rule,
      },
    };
  }
  if (!result.read_only) result.block_group_capability = 'grouped-block-once-v1';
  return result;
}
