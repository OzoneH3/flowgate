// Synthetic wire fixtures. Neither the names nor their metadata are evidence of daemon attribution.
export const identifiers = {
  game: 'app:lab-0|r1|uid:1000',
  proc: 'process:lab-0|r1|uid:1000:p0',
  focus: 'socket-0-0',
  server: 'socket-16-0',
};
const names = [
  'Citadel Client.exe',
  'Citadel Launcher.exe',
  'Citadel Client.exe',
  'Voice',
  'Browser',
  'Browser',
  'Browser',
  'Service authentication',
  'Notes',
  'Media',
  'Index',
  'Cloud',
  'Telemetry',
  'Citadel Helper.exe',
  'Long descriptive name ' + 'with a wide path '.repeat(5),
  'Uploader',
];
const ns = [0, 1, 0, 3, 4, 4, 4, 7, 8, 9, 10, 11, 12, 13, 14, 15];
export const longAddress = '2001:db8:fedc:abcd:9876:aaaa:bbbb:cccc';

export function inventory(count, tick, kind, collected, sequence) {
  const processes = {},
    rows = [];
  for (const [i, name] of names.entries()) {
    const wine = [0, 1, 2, 13].includes(i),
      key = 'lab-' + ns[i];
    const executable = wine
      ? '/synthetic/compat/301/pfx/drive_c/Program Files/' + 'Applications and utilities/'.repeat(5) + name
      : '/synthetic/apps/' + name;
    const rotating = i === 6,
      id = 'p' + i + (rotating ? '-' + tick : '');
    processes[id] = {
      id,
      uid: 1000,
      pid: 7000 + i,
      executable,
      start_ticks: String(1000 + i + (rotating ? tick * 100 : 0)),
      application: {
        kind: wine ? 'wine' : 'native',
        key,
        name,
        revision: 'r1',
        executable,
        ...(wine ? { prefix: '/synthetic/compat/301/pfx', runtime: '/synthetic/proton/bin/wine64' } : {}),
      },
    };
  }
  for (let n = 0; n < count; n++) {
    const i = n < 16 ? n : n === 16 ? 0 : n % 17 === 0 ? 0 : n % 16;
    const shared = n === 18,
      unknown = n === 19;
    const rotating = n > 19 && (n % 5 !== 0 || i === 6);
    const epoch = rotating || i === 6 ? tick : 0;
    const id = 'socket-' + n + '-' + epoch;
    const localPort = 10000 + n + (epoch % 40) * 1000;
    const rebound = kind === 'rebound' && n === 0;
    if ((kind === 'omit-game' && [0, 2].includes(i)) || (n === 0 && ['omit-socket', 'retire'].includes(kind)))
      continue;
    const udp = n === 16 || i === 3 || (n >= 16 && n % 3 === 0);
    const remotePort = n === 16 ? 18180 : udp ? (i === 3 ? 18181 : 22100 + (n % 12)) : 443;
    const v6 = n === 0 || n % 4 === 0;
    const remote = v6
      ? '[' + (n === 0 ? longAddress : '2001:db8:1::' + (((n + epoch) % 90) + 1)) + ']:' + remotePort
      : '198.51.100.' + (((n + epoch) % 140) + 1) + ':' + remotePort;
    const local = v6 ? '[2001:db8:2::1]:' + localPort : '192.0.2.3:' + localPort;
    const rank = i === 0 || i === 2 ? [2, 80, 5, 60, 1, 4, 100, 1][tick % 8] : 8 + (i % 8) * 5;
    const rate = (n % 2 ? 4800 : 1800) * rank;
    const inode = 100000 + n + 1000 * epoch;
    rows.push({
      id,
      owners: unknown ? [] : shared ? ['p5', 'p4'] : [rebound ? 'p1' : 'p' + i + (i === 6 ? '-' + tick : '')],
      ownership: unknown ? 'No visible holder' : shared ? 'Shared' : 'Unique visible holder',
      ownership_category: unknown ? 'inode-zero' : 'visible-holder',
      state: 'Established',
      direction: n !== 16 && n % 7 === 2 ? 'incoming' : 'outgoing',
      evidence: 'Synthetic desktop observation',
      socket: {
        protocol: udp ? 'udp' : 'tcp',
        state: 1,
        uid: 1000,
        local,
        remote,
        cookie: inode.toString(16).padStart(16, '0'),
        inode,
      },
      traffic: {
        state: 'measured',
        available: true,
        definition: udp ? 'udp-api-reported' : 'tcp-transport-payload',
        source: 'Fixture',
        uploaded: 20000 + tick * 80000 + n,
        downloaded: 30000 + tick * 90000 + n,
        download_bps: rate,
        upload_bps: Math.round(2500000 / rank),
      },
    });
  }
  if (kind === 'omit-game') {
    delete processes.p0;
    delete processes.p2;
  }
  const partial = kind.startsWith('omit');
  return {
    sequence,
    complete: !partial,
    processes,
    rows,
    collected,
    ...(partial ? { issues: ['Activity truncated at 3 MiB snapshot budget'] } : {}),
  };
}

export function fixture(request, ro, state) {
  const now = new Date().toISOString();
  const result = {
    version: 1,
    peer_uid: 1000,
    generation: 'synthetic-desktop',
    server_time: now,
    mode: ro ? 'host-monitor' : 'daemon-monitor',
    backend_mode: 'daemon-monitor',
    read_only: ro,
    capabilities: [
      'explicit-administrator-v1',
      'continuous-firewall-v1',
      'conditional-rule-delete-v1',
      'decision-remember-fields-v1',
      'request-application-rule-v1',
      'decision-timeout-settings-v1',
      ...(ro ? [] : ['list-omit-activity-v1']),
    ],
    permissions: {
      role: 'administrator',
      observation_scope: 'machine',
      policy_scope: 'machine',
      can_manage_rules: !ro,
      can_manage_machine_rules: !ro,
      can_decide: !ro,
      can_control_protection: !ro,
      can_view_measurements: true,
    },
    enforcement: { state: 'active', profile: 'both', detail: 'Synthetic' },
    protection: {
      id: 'a'.repeat(32),
      request_id: '',
      gui_required: false,
      state: 'active',
      desired_mode: 'both',
      profile: 'both',
      cleanup: 'pending',
      readiness: { state: 'ready', checks: [] },
      reason_code: 'active',
      reason: 'Both directions are being protected.',
    },
    events: [],
    rules: [],
  };
  if (request.operation !== 'list') return { ...result, error: 'Fixture has no such operation' };
  if (ro) result.activity = inventory(state.count, state.tick, state.kind, now, ++state.sequence);
  return result;
}
