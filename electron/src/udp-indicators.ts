import type { ExtendedState } from './protocol';
import type { State } from './temporary-udp';

type Indicator = { label: string; compact: string; detail: string };

export function measurementIndicator(
  e?: ExtendedState,
  legacy?: { state: string; reason: string },
): Indicator {
  const state = e?.mode === 'legacy' ? legacy?.state : e?.state;
  const partial = state === 'partial' || e?.partial;
  const status =
    state === 'active' || state === 'partial'
      ? 'On'
      : state === 'disabled'
        ? 'Off'
        : state === 'unknown'
          ? 'Offline'
          : !state || state === 'unsupported'
            ? 'Unavailable'
            : state.charAt(0).toUpperCase() + state.slice(1);
  const label = 'UDP measurement: ' + status + (partial ? ' (partial)' : '');
  function explanation() {
    if (!e) return 'Collector status could not be read.';
    if (state === 'unknown') return 'The measurement service is disconnected.';
    if (!e.canView) return 'This connection cannot view the measurements.';
    if (state === 'disabled') return 'The optional collector is off.';
    if (partial) return 'Some UDP traffic could not be counted.';
    if (status === 'On') return '';
    if (e.mode === 'legacy') return legacy?.reason || 'No collector snapshot is available.';
    switch (e.collectorReason) {
      case 'helper_missing':
        return 'The optional measurement helper is missing.';
      case 'helper_pin_failed':
        return 'The measurement helper could not be verified.';
      case 'permission_required':
        return 'The collector needs additional permissions.';
      case 'collector_conflict':
        return 'A different collector is already running.';
      case 'bpf_load_failed':
        return 'The kernel could not start the collector.';
      default:
        return 'See Monitoring for collector details.';
    }
  }
  return {
    label,
    compact: 'UDP bytes: ' + (status === 'Unavailable' ? 'N/A' : status) + (partial ? '*' : ''),
    detail: [
      label,
      'Counts bytes per UDP socket across all peers. Measurement does not control firewall decisions.',
      explanation(),
    ]
      .filter(Boolean)
      .join('\n'),
  };
}

export function permissionIndicator(
  s: State | undefined,
  options: {
    problem?: string;
    unavailable?: string;
    auto: boolean;
    fresh: boolean;
    pending: boolean;
    waiting: boolean;
    active: number;
  },
): Indicator {
  const { problem, fresh, pending, waiting, active } = options;
  const current = !!s && !problem && fresh;
  const authorized = current && s.authorized;
  const auto = authorized && !!s.auto_review;
  const live = authorized && active > 0;
  const state =
    problem ||
    (!current
      ? 'Checking availability.'
      : !s.authorized
        ? 'Requires a writable administrator connection.'
        : !s.available
          ? options.unavailable || 'New permissions unavailable.'
          : !s.attachments?.length
            ? 'No supported network attachment.'
            : 'Available for eligible unidentified outgoing UDP.');
  const question = authorized && (pending ? 'Review' : waiting ? 'Watching' : '');
  const parts = [question, live && `${active} active`, auto && 'Auto'].filter(Boolean);
  return {
    label: ['Temporary UDP', ...parts].join(' · '),
    compact: [
      'Temp UDP',
      question && (pending ? 'Review' : 'Watch'),
      live && `${active} active`,
      auto && 'Auto',
    ]
      .filter(Boolean)
      .join(' · '),
    detail: [
      'Temporary UDP permissions. ' + state,
      'Machine-wide access for a limited time. No application rule is saved.',
      authorized
        ? `Active permissions: ${active}. Automatic reviews: ${auto ? 'on' : options.auto ? 'off' : 'unsupported'}.`
        : '',
      auto ? 'Automatic reviews ask a question without granting access.' : '',
      question
        ? `${question} · ${pending ? 'A decision is pending.' : 'Waiting for traffic.'}`
        : '',
    ]
      .filter(Boolean)
      .join('\n'),
  };
}

// These three readouts are published independently. Share only the rendered
// explanations so a measurement failure can never set a permission state.
let measurement: Indicator | undefined;
let permissions: Indicator | undefined;
let protection = 'Firewall status unconfirmed.';

export function updateUDPIndicators(next: {
  measurement?: Indicator;
  permissions?: Indicator;
  protection?: string;
}) {
  measurement = next.measurement ?? measurement;
  permissions = next.permissions ?? permissions;
  protection = next.protection ?? protection;
  function paint(id: string, value: Indicator | undefined, other: Indicator | undefined) {
    const el = document.getElementById(id);
    if (!value || !el) return;
    // Reserve room for Search when Review, the active count and Auto coexist.
    const label = window.innerWidth <= 1120 ? value.compact : value.label;
    if (el.textContent !== label) el.textContent = label;
    const tip = [value.detail, protection, other?.detail.split('\n')[0]].filter(Boolean).join('\n');
    if (el.getAttribute('aria-description') !== tip) {
      // The desktop tooltip temporarily clears title during pointer hover.
      el.setAttribute('aria-description', tip);
      el.setAttribute('aria-label', value.label);
      el.title = tip;
    }
  }
  paint('extendedBadge', measurement, permissions);
  paint('udpEntry', permissions, measurement);
}
