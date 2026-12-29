// Model a control-socket peer for real Electron UI tests. This models selected
// replies only, and deliberately contains no authorization logic.
import assert from 'node:assert/strict';
import net from 'node:net';

const once = 'Only this held connection.';
const zone = {
  state: 'known',
  zone: 'internet',
  revision: 'zones',
  source: 'fixture',
  reason: 'Synthetic',
};
const capabilities = [
  'decision-remember-fields-v1',
  'decision-impact-v1',
  'decision-zone-remember-v1',
  'decision-for-a-while-v1',
  'decision-for-a-while-durations-v1',
  'request-application-rule-v1',
  'request-for-a-while-v1',
  'network-zone-policy-v1',
  'decision-timeout-settings-v1',
  'conditional-rule-delete-v1',
  'application-rule-delete-v1',
  'stored-ask-v1',
];
const hex = (n) => n.toString(16).padStart(32, '0');
export const capability = 'grouped-block-once-v1';
export const generation = '533b5186142e4acc9400000000000001';
export function request(n, options = {}) {
  const {
    direction = 'outgoing',
    protocol = 'udp',
    ipv6 = false,
    port = 443,
    sourcePort = 33000 + n,
    destination = 12,
    uid = 1000,
    pid = 4242,
    start = '1024',
    revision = 'rev-1',
    scope = 'internet',
    ownership = 'native',
    prefix = '/sandbox/prefix-A',
    rule = 'ask-main',
    lifetime = 90000,
    group = 'similar',
    name = 'Orbital Relay',
  } = options;
  const incoming = direction === 'incoming';
  const self = ipv6 ? '2001:db8:1::1' : '192.0.2.1',
    peer = ipv6 ? '2001:db8:2::' + destination : '198.51.100.' + destination;
  const addr = (ip, p) => (ipv6 ? '[' + ip + ']' : ip) + ':' + p;
  const app = {
    key: ownership === 'wine' ? 'wine:' + prefix : 'relay-key',
    revision,
    name,
    executable: '/fixture/relay',
    kind: ownership === 'wine' ? 'wine' : 'native',
  };
  if (ownership === 'wine') app.prefix = prefix;
  const owner = { pid, uid, start_ticks: start, application: app, executable: app.executable };
  const attribution = {
    application: app,
    owners: [owner],
    visibility_complete: true,
    status: 'directly-associated',
    permission_target: {
      kind: 'application',
      label: name,
      once,
      remember: 'This application',
      key_basis: 'verified executable',
    },
  };
  const event = {
    id: hex(n),
    state: 'awaiting-decision',
    deadline: new Date(Date.now() + lifetime).toISOString(),
    first_seen: new Date(Date.now() - 10000 + n).toISOString(),
    request_group: group,
    ask_rule: { id: rule, version: 1 },
    flow: {
      direction,
      protocol,
      family: ipv6 ? 'ipv6' : 'ipv4',
      netns: 'synthetic',
      local: addr(self, incoming ? port : sourcePort),
      remote: addr(peer, incoming ? sourcePort : port),
      network_scope: { ...zone, zone: scope },
    },
    attribution,
    decision_effects: {
      once_scope: 'This flow only',
      once_window_seconds: 30,
      allow_once: 'recheck',
      block_once: 'discard',
      allow_remember: 'recheck',
      block_remember: 'discard',
    },
    remembered_filter: {
      application: app.key,
      revision,
      direction,
      uid,
      protocol,
      remote_address: peer,
      ...(incoming ? { local_port: port } : { remote_port: port }),
    },
    scope_previews: {
      once,
      application: 'This application for one hour.',
      persistent: 'This application.',
      'for-a-while': 'This process instance.',
    },
  };
  if (ownership === 'unidentified' || ownership === 'shared') {
    event.attribution = {
      visibility_complete: ownership === 'shared',
      status: ownership,
      owners: ownership === 'shared' ? [owner, { ...owner, pid: pid + 1 }] : [],
      reason: 'No single verified owner',
    };
    delete event.remembered_filter;
    event.scope_previews = { once };
  }
  return event;
}

export class Controller {
  constructor(grouped, emit) {
    this.grouped = grouped;
    this.emit = emit;
    this.sequence = 0;
    this.serial = 0;
    this.writes = [];
    this.previewed = new Map();
    this.previews = 0;
    this.rules = [];
    this.reads = 0;
    this.resetSessions();
    this.replace([]);
  }
  make(n = 1, options = {}) {
    return Array.from({ length: n }, () => request(++this.sequence, options));
  }
  // The driver explicitly defines the equivalent set. Never infer it from
  // request_group, endpoint display text or another client-side proxy.
  replace(events, eligible = []) {
    this.events = events;
    this.offer =
      this.grouped && eligible.length >= 2
        ? {
            ids: eligible.map((e) => e.id),
            token: eligible[0].id.repeat(2) + hex(++this.serial).repeat(2),
          }
        : undefined;
    this.emit({ kind: 'replace', pending: events.map((e) => e.id), offer: this.offer?.ids || [] });
  }
  list() {
    this.reads++;
    let events = this.events;
    if (this.offer)
      events = events.map((e) =>
        this.offer.ids.includes(e.id)
          ? { ...e, block_group: this.offer.token, block_group_count: this.offer.ids.length }
          : e,
      );
    return {
      ...(this.sessionEnabled
        ? { process_session_capability: 'process-session-v1', process_sessions: this.sessions }
        : {}),
      capabilities,
      ...(this.grouped ? { block_group_capability: capability } : {}),
      for_a_while_durations: [15, 60, 3600],
      network_zones: {
        model: 'configured-prefix-v1',
        revision: 'zones',
        local_prefixes: [],
        internet_prefixes: [],
        reason: 'Synthetic',
      },
      permissions: {
        role: 'administrator',
        policy_scope: 'machine',
        observation_scope: 'machine',
        can_manage_rules: true,
        can_manage_machine_rules: true,
        can_decide: true,
      },
      events,
      rules: this.rules,
    };
  }
  preview(q, event) {
    const token = 'review-' + ++this.previews;
    if (!event?.remembered_filter) return { error: 'No verified owner' };
    this.emit({
      kind: 'rule-preview',
      id: q.id,
      fields: q.remember,
      scope: q.scope,
      zone: q.network_zone,
    });
    const filter = {
      ...event.remembered_filter,
      network_zone: q.network_zone,
      protocol: q.remember?.protocol ? event.flow.protocol : '*',
      remote_address: q.remember?.address ? event.remembered_filter.remote_address : '*',
      ...(!q.remember?.port ? { local_port: 0, remote_port: 0 } : {}),
    };
    const rule = {
      id: 'review-' + token,
      version: 1,
      schema: q.network_zone && q.network_zone !== 'any' ? 4 : 2,
      executable: event.attribution.application.executable,
      action: q.action,
      created: new Date().toISOString(),
      expires:
        q.scope === 'persistent'
          ? '0001-01-01T00:00:00Z'
          : new Date(Date.now() + 1000 * (q.duration_seconds || 3600)).toISOString(),
      filter,
    };
    this.previewed.set(token, { id: q.id, rule });
    return {
      decision_preview: {
        ...q,
        event_id: event.id,
        token,
        expires_at: new Date(
          Math.min(Date.parse(event.deadline), Date.now() + 30000),
        ).toISOString(),
        connection_network: event.flow.network_scope,
        scope_preview: event.scope_previews[q.scope],
        summary: q.action + ' this application.',
        rule,
        ...(q.review_impact ? { matching_pending: 1 } : {}),
      },
    };
  }
  resetSessions(enabled = false) {
    this.sessionEnabled = enabled;
    this.sessions = [];
    this.sessionPreviews = new Map();
    this.sessionTTL = 30000;
    this.sessionMode = 'ok';
    this.capture = undefined;
  }
  // Match a reviewed B0 backend test exchange. Clock, generation and order
  // are projected into this run. The controller had captured one action, so
  // supply the opposite preview for the UI's two-button review only.
  capturedSession(q, log) {
    const { preview, confirmed, listed, revoked, request } = this.capture;
    assert.equal(q.generation, generation);
    const clock = Date.now();
    if (q.operation === 'process-session-preview') {
      log('preview', [q.id]);
      assert.deepEqual({ ...q, action: request[16].action }, { ...request[16], generation });
      const p = structuredClone(preview);
      if (q.action !== request[16].action) {
        p.token = hex(++this.serial).repeat(2);
        p.permission.action = q.action;
        p.permission.description = 'Synthetic opposite action for paired review';
      }
      p.expires_at = new Date(clock + 30000).toISOString();
      this.sessionPreviews.set(p.token, { q, permission: p.permission, deadline: clock + 30000 });
      return { process_session_preview: p };
    }
    log('write', [q.id]);
    if (q.operation === 'process-session-confirm') {
      assert.deepEqual(q, { ...request[19], generation });
      assert(this.sessionPreviews.has(q.preview_token));
      assert.deepEqual(
        this.events.map((e) => e.id).sort(),
        confirmed.settled.map((e) => e.id).sort(),
      );
      assert.equal(listed.process_leases?.length, 0);
      assert.deepEqual(listed.process_sessions, [confirmed.process_session]);
      this.sessions = listed.process_sessions;
      this.replace([]);
      return { process_session: confirmed.process_session, settled: confirmed.settled };
    }
    assert.equal(q.operation, 'process-session-revoke');
    assert.deepEqual(q, { ...request[24], generation });
    assert.equal(this.sessions[0].id, revoked.revoked_session_id);
    this.sessions = [];
    return { revoked_session_id: revoked.revoked_session_id };
  }
  sessionReply(q, e) {
    assert(this.sessionEnabled, 'process session used without capability');
    assert.equal(q.generation, generation);
    const log = (kind, ids) => {
      const entry = {
        kind,
        operation: q.operation,
        action: q.action,
        ids,
        match: q.session_match,
        at: performance.now(),
      };
      if (kind === 'write') this.writes.push(entry);
      this.emit(entry);
    };
    if (this.capture) return this.capturedSession(q, log);
    if (q.operation === 'process-session-revoke') {
      assert.deepEqual(Object.keys(q).sort(), ['generation', 'id', 'operation', 'version']);
      assert(
        this.sessions.some((s) => s.id === q.id),
        'unknown session',
      );
      log('write', [q.id]);
      this.sessions = this.sessions.filter((s) => s.id !== q.id);
      return { revoked_session_id: q.id };
    }
    const preview = q.operation === 'process-session-preview';
    assert(preview || q.operation === 'process-session-confirm');
    assert.deepEqual(Object.keys(q).sort(), [
      'action',
      'generation',
      'id',
      'operation',
      ...(!preview ? ['preview_token'] : []),
      'session_match',
      'version',
    ]);
    assert.equal(e.process_session, 'process');
    assert.deepEqual(Object.keys(q.session_match).sort(), ['address', 'port']);
    for (const v of Object.values(q.session_match)) assert(['current', 'any'].includes(v));
    assert(['allow', 'block'].includes(q.action));
    const host = (a) => a.slice(0, a.lastIndexOf(':')).replace(/^\[|\]$/g, '');
    const f = e.flow,
      app = e.attribution.application,
      owner = e.attribution.owners[0];
    const target = f.direction === 'outgoing' ? f.remote : f.local;
    if (preview) {
      log('preview', [q.id]);
      if (this.sessionMode === 'refused' && q.action === 'allow')
        return { error: 'Cannot verify owner', error_code: 'unavailable' };
      const token = hex(++this.serial).repeat(2);
      const permission = {
        id: hex(10000 + this.serial),
        event_id: e.id,
        action: q.action,
        application: app.key,
        application_name: app.name,
        executable: app.executable,
        revision: app.revision,
        kind: app.kind,
        ...(app.prefix ? { prefix: app.prefix } : {}),
        pid: owner.pid,
        uid: owner.uid,
        start: owner.start_ticks,
        direction: f.direction,
        protocol: f.protocol,
        local_address: host(f.local),
        remote_address:
          q.session_match.address === 'any' || this.sessionMode === 'overbroad'
            ? '*'
            : host(f.remote),
        service_port:
          q.session_match.port === 'any' ? 0 : Number(target.slice(target.lastIndexOf(':') + 1)),
        network_zone: f.network_scope.zone,
        network_revision: f.network_scope.revision,
        interface_index: 2,
        rule: e.ask_rule?.id || 'default-ask',
        lifetime: 'process',
        description: 'Until this process exits',
      };
      const deadline = Math.min(Date.parse(e.deadline), Date.now() + this.sessionTTL);
      this.sessionPreviews.set(token, { q, permission, deadline });
      return {
        process_session_preview: {
          permission,
          token,
          matching: 1,
          expires_at: new Date(deadline).toISOString(),
        },
      };
    }
    log('write', [q.id]);
    const held = this.sessionPreviews.get(q.preview_token);
    assert(held && held.deadline > Date.now(), 'wrong or expired preview token');
    assert.deepEqual(
      { ...held.q, operation: q.operation, preview_token: q.preview_token },
      q,
      'confirmation differs from explicit preview',
    );
    if (this.sessionMode === 'stale')
      return { error: 'Changed since review', error_code: 'stale_decision' };
    this.sessions.push(held.permission);
    this.replace(this.events.filter((x) => x !== e));
    return {
      process_session: held.permission,
      settled: [
        {
          id: e.id,
          state: q.action === 'allow' ? 'allowed' : 'blocked',
          rule: 'session:' + held.permission.id,
        },
      ],
    };
  }
  answer(q) {
    const r = {
      version: 1,
      generation,
      mode: 'isolated-lab',
      server_time: new Date().toISOString(),
      read_only: false,
    };
    const event = this.events.find((e) => e.id === q.id);
    if (q.operation.startsWith('process-session-')) return { ...r, ...this.sessionReply(q, event) };
    if (q.operation === 'decision-timeout-status')
      return { ...r, decision_timeout: { seconds: 30, revision: '1' } };
    if (q.operation === 'decision-preview') return { ...r, ...this.preview(q, event) };
    if (q.operation === 'list') return { ...r, ...this.list() };
    if (!['block-group-once', 'decide'].includes(q.operation)) {
      this.emit({ kind: 'other-rpc', op: q.operation });
      return { ...r, error: 'Unsupported in fixture', error_code: 'invalid_request' };
    }
    const group = q.operation === 'block-group-once';
    const ids = group ? q.event_ids : [q.id];
    const entry = {
      kind: 'write',
      operation: q.operation,
      action: q.action,
      scope: q.scope,
      ids,
      duration: q.duration_seconds,
      remember: q.remember,
      at: performance.now(),
    };
    this.writes.push(entry);
    this.emit(entry);
    assert.equal(q.generation, generation);
    if (group) {
      assert.deepEqual(Object.keys(q).sort(), [
        'block_group',
        'event_ids',
        'generation',
        'operation',
        'version',
      ]);
      assert(this.offer && q.block_group === this.offer.token, 'unknown offer');
      assert.deepEqual([...ids].sort(), [...this.offer.ids].sort(), 'wrong offer ids');
    } else {
      assert(event, 'decision targeted a request absent from the controller');
    }
    if (this.refuse) {
      return { ...r, error: 'Changed since review', error_code: 'stale_decision' };
    }
    const partial = group && this.partial;
    const applied = partial ? ids.slice(0, -1) : ids;
    this.replace(this.events.filter((e) => !applied.includes(e.id)));
    if (group) {
      return {
        ...r,
        block_group_result: {
          blocked: applied.length,
          skipped: ids.length - applied.length,
          members: ids.map((id) => ({ id, status: applied.includes(id) ? 'blocked' : 'retry' })),
        },
      };
    }
    const decision = { ...event, state: q.action === 'allow' ? 'allowed' : 'blocked' };
    if (q.scope === 'persistent') {
      const preview = this.previewed.get(q.preview_token);
      assert(
        preview && preview.id === q.id && preview.rule.action === q.action,
        'expected preview-bound rule',
      );
      this.rules.push(preview.rule);
      return { ...r, decision, saved_rule: preview.rule };
    }
    return { ...r, decision };
  }
}

export async function server(path, respond, onError) {
  const sockets = new Set();
  const srv = net.createServer((s) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
    s.on('error', () => {});
    let raw = '';
    s.setEncoding('utf8');
    s.on('data', async (chunk) => {
      raw += chunk;
      if (!raw.includes('\n')) return;
      s.removeAllListeners('data');
      try {
        const reply = await respond(JSON.parse(raw));
        if (!reply) s.destroy();
        else s.end(JSON.stringify(reply) + '\n');
      } catch (e) {
        onError(e);
        s.destroy();
      }
    });
  });
  await new Promise((ok, fail) => srv.once('error', fail).listen(path, ok));
  return () => {
    for (const socket of sockets) socket.destroy();
    srv.close();
  };
}
