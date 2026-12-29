import { setLiveText } from './live-text';
import { connectionAnalysisPanel, setupConnectionAnalysis } from './connection-analysis-view';
import { setupInspectorTabs } from './inspector-tabs';
import { setupUDP } from './udp-view';
import { updateUDPIndicators } from './udp-indicators';
let udpPanel: ReturnType<typeof setupUDP> | undefined;
import { setupTooltips } from './tooltip';
import { updateConnectionStatus } from './status-slot';
import { fastPathIndicator, appFastPathDetails } from './fast-path';
import { accountLabel } from './accounts';
import {uploadButton, priorityButton, refreshUpload, openUploadLimits} from "./upload-shaping-view";
import { setupObservedUsage, showObservedUsage, updateObservedUsage } from './observed-usage-view';
import { matchesApplicationZone } from './application-zones';
import { ApplicationCallers } from './application-callers';
import { replaceKeyedRow, selectKeyedRow } from './keyed-rows';
import { reviewedBlockGroup, type BlockGroupChoice } from './block-group';
import { blockSplit, sameChoice } from './block-split';
import { PROCESS_SESSION_CAPABILITY, WINE_PROCESS_SESSION_CAPABILITY, processSessionScope, processSessionOffer, type ProcessSessionChoice } from './process-session';
import { activityRuntimeFields, identityWarning, linuxHolder, runtimeFields, windowsName } from './ownership';
import { renderTemporary } from './temporary-list';
import { renderSessions } from './session-list';
import { scopedTemporaryOffer, SCOPED_TEMPORARY_CAPABILITY, type ScopedTemporaryChoice } from './scoped-temporary';
import { TemporaryReview, narrowTemporary, offeredMatch, temporarySeconds, temporaryDuration, temporarySummary } from './temporary-review';
import { narrowSession, SessionReview } from './session-review';
import { ActivityDisplay, ActivitySelection } from './activity-display';
import { rowStructure } from './row-structure';
import { acceptsPublication, restoreActivity, type ActivityFrame } from './publication';
import { firewallPresentation } from './protection-model';
import { advanceClock } from './state-clock';
import {
  REMEMBER_ZONE_CAPABILITY,
  REMEMBER_DURATIONS,
  DECISION_IMPACT_CAPABILITY,
  REVIEW_BUSY,
  REMEMBER_REVIEW_CHANGED,
  DEFAULT_REMEMBER,
  rememberDecision,
  rememberFieldsSupported,
  reviewFailureOf,
  rememberKey,
  rememberOptions,
  rememberScope,
  type DecisionPreview,
  type RememberFields,
} from './decision-remember';
import { tcpBlockWarning } from './editor-presentation';
import { checkReviewPair, describeRemember, paintRemember } from './remember-preview';
import { askSource, awaiting, DEFAULT_PROMPT_SCALE, groupKey, isPromptScale, requestGroups } from './automatic-prompts';
import { udpOnce, udpRemember, permissionTarget, scopeZoneText, type UDPDecisionInfo } from './connection-presentation';
import {
  IDENTITY_UNVERIFIABLE_TEXT,
  identityUnverifiable,
  processInstanceEnded,
  requestRuleAvailable,
  retainedRuleAvailable,
  requestRuleChoice,
  requestRuleKey,
} from './request-rule';
import {
  activeLeases,
  forAWhileSupported,
  leaseDetails,
  leaseHolds,
  leaseLine,
  leasesForRequest,
  FOR_A_WHILE_TOOLTIP,
  defaultForAWhile,
  DEFAULT_FOR_A_WHILE_SECONDS,
  expiryPreview,
  forAWhileDurations,
  forAWhileNote,
  durationLabel,
  type ProcessLease,
} from './process-lease';
import {
  EndedRuleFlow,
  ENDED_NEEDS_REMEMBER,
  ENDED_PROCESS,
  ENDED_RULE_RESULT,
  ENDED_NEEDS_CHOICE,
  endedStatusLine,
  endedLeaseAvailable,
  liveLeaseReason,
  endedLeaseReason,
  endedLeaseResult,
  endedRequest,
  endedSummary,
  promptPlan,
  requestLock,
  wineRetryOffer,
  shortError,
} from './prompt-decision';
import { buildRequestCard, observeRequestName } from './prompt-card';
import { localPairView, pairSignature } from './local-pair';
import { splitPreview } from './prompt-summary';
import { ZONE_CAPABILITY, zoneLabel, type NetworkZone } from './network-zones';
import type { Presentation, PaneFrame } from './pane-model';
import { DISPLAY_UNITS, displayAmount, isDisplayUnit, type DisplayUnit } from './display-units';
import { initiationPresentation } from './initiation';
import { ActivityPolicy, STATUS_SLOTS, blockerGlyph } from './activity-policy';
import { createIconGuide } from './icon-guide';
import { actionWord, ruleChip, ownRuleChip, type RuleChip } from './rule-chip';
import {
  POLICY_CAPABILITY,
  authoritativePolicy,
  authoritativeZonePolicy,
  authoritativeProcessPolicy,
} from './policy';
import { ruleStatus, ruleState, ruleDescription, ownConfigured, zoneConfigured, runningRuleInventory } from './rule-status';
import { canDecide, canManageRules, isWineAllowScope, isSavedWineScope, type WineAllowScope } from './protocol';
import type { Application } from './protocol';
import { verifiedLaunch } from './provenance';
import { TrafficGraph } from './graph';
import { setupWorkflows, updateWorkflows, updateCreateRule, openRule, resumeRuleEditor, setRuleListReturn } from './workflows';
import { setupDecisionLog, showDecisionLog, updateDecisionLog } from './decision-log-view';
import { runtimeBadge, runtimeDegradation } from './runtime-checks';
import { queueHealthNow, queueHealthWarning } from './queue-health';
import { headerVersion, type GuiBuild } from './build-info';
import type { Attempt, ClientState, ViewEvent, Scope } from './protocol';
import { acknowledgedRetryGrant, pairSubmissionOutcome } from './permission-results';
import { recordDecisionResult, showsLocalResult, type CardResult } from './card-result';
import { attributionReasonLabel } from './attribution-reason';
import {
  hasObservedConnection,
  isKernelLifecycle,
  KERNEL_LIFECYCLE_EXPLANATION,
  activityRowCounts,
  overview,
  networkOverviews,
  NETWORK_UNAVAILABLE,
  flatten,
  allRows,
  activityTree,
  truncatedActivity,
  sum,
  endpoint,
  trafficDetails,
  ownershipExplanation,
  inactiveRuleMatches,
  type Row,
  type Metric,
  holderLabel,
} from './model';
const root = document.querySelector<HTMLDivElement>('#app')!;
setupTooltips();
const promptParams = new URL(location.href).searchParams;
const promptGeneration = promptParams.get('generation');
const promptID = promptParams.get('request');
const requestedPromptScale = Number(promptParams.get('scale'));
const promptZoom = (isPromptScale(requestedPromptScale) ? requestedPromptScale : DEFAULT_PROMPT_SCALE) / 100;
if (promptID && promptZoom !== 1) {
  document.documentElement.dataset.scaledPrompt = '';
  document.documentElement.style.setProperty('--prompt-scale', String(promptZoom));
}
let focusNextHeading = promptParams.get('focus') === 'heading';
const applicationCallers = new ApplicationCallers();
let state: ClientState;
let frameTime: { source: 'state' | 'clock'; observedAtMs: number };
let updateConnectionAnalysis: ReturnType<typeof setupConnectionAnalysis> | undefined;
let selected = 'overview';
const selection = new ActivitySelection();
let selectedLabel: string | undefined;
let recoveryScroll: number | undefined;
let lastSeen: { label: string; depth: number }[] | undefined;
let presentation: Presentation | undefined;
let selectionPending = '';
function syncSelection() {
  if (
    !state?.observation.activity ||
    selectionPending === selected ||
    (presentation?.selection === selected &&
      presentation.generation === state.observation.generation)
  )
    return;
  selectionPending = selected;
  const pending = selected;
  void window.flowgate
    .paneUpdate({ selection: selected, generation: state.observation.generation })
    .catch(() => {})
    .finally(() => {
      if (selectionPending === pending) selectionPending = '';
    });
}
// Declared before the init code below: esbuild hoists top-level lets, so order matters.
let displayUnit: DisplayUnit = 'autoByte';
let rateMode: 'rate' | 'total' = 'rate';
let measurementSource: 'tcp' | 'udp' = 'tcp';
let graph: TrafficGraph | undefined;
let updateInspector: ReturnType<typeof setupInspectorTabs>;
let activityPolicy: ActivityPolicy | undefined;
let selectedRequest = promptID ?? '';
let chosenScope: Scope = 'once';
let decisionZone: 'any' | 'local' | 'internet' = 'any';
let decisionReviews: Partial<Record<'allow' | 'block', DecisionPreview>> = {};
let reviewSequence = 0,
  reviewChecking = false,
  reviewMessage = '',
  reviewFor = '';
// Duration and matching are always local to a single reviewed request.
let durationChoice = 'once';
let rememberOn = false,
  rememberFields: RememberFields = { ...DEFAULT_REMEMBER },
  rememberDuration = 0,
  reviewTimer: ReturnType<typeof setTimeout> | undefined;
let popupRuleEdited = false;
let forAWhileOn = false;
const sessionReview = new SessionReview();
const temporaryReview = new TemporaryReview();
let temporaryMatch = narrowTemporary();
let temporaryTimer: ReturnType<typeof setTimeout> | undefined;
let sessionMatch = narrowSession();
let groupChangedAt = -Infinity;
let displayedFor = '';
let popupTemporaryOnce = true;
// decision-for-a-while-durations-v1 (FlowGate extension): the selected lease
// duration; defaults to the user's last choice when the backend allows it.
let forAWhileSeconds = DEFAULT_FOR_A_WHILE_SECONDS,
  savedForAWhile: number | undefined;
void window.flowgate
  .preferences()
  .then((p) => {
    savedForAWhile = p.forAWhileSeconds;
    if (state && !forAWhileOn) forAWhileSeconds = defaultForAWhile(savedForAWhile, forAWhileDurations(state.control));
  })
  .catch(() => {});
// request-for-a-while-v1: ended requests whose lease was created / is in flight.
const endedLeaseBusy = new Set<string>(),
  endedLeaseDone = new Set<string>();function rememberMode() {
  return rememberFieldsSupported(state?.control.capabilities);
}
function forAWhileMode() {
  return forAWhileSupported(state?.control.capabilities);
}
// Short inline text for one request card; technical detail lives in Details.
let cardNote: { id: string; text: string; detail?: string; reviewToken?: string } | undefined;
const cardResults = new Map<string, CardResult>();
function note(e: ViewEvent, text: string, detail = '') {
  cardNote = { id: e.id, text, detail };
  updateDecisions();
}
// request-application-rule-v1: Allow/Block with Remember on an ended request saves a
// rule for future connections (never decides it). Same token on every retry.
const endedFlow = new EndedRuleFlow({
  requestRulePreview: (c) => window.flowgate.requestRulePreview(c),
  requestRuleSave: (c) => window.flowgate.requestRuleSave(c),
});
let ruleChecking = false,
  ruleReviewedAt = -Infinity,
  ruleMessage = '',
  ruleMessageFor = '',
  ruleSequence = 0,
  ruleTimer: ReturnType<typeof setTimeout> | undefined;
// Ended requests whose sandboxed process left no reusable identity
// (identity_unverifiable): permanent, so never re-reviewed; full text in Details.
const ruleUnverifiable = new Map<string, string>();
function requestZoneRevision() {
  return state.prompt?.zoneRevision ?? state.control.networkZones?.revision;
}
function ruleChoice(e: ViewEvent, action: 'allow' | 'block') {
  return requestRuleChoice(
    { generation: state.control.generation, id: e.id, action },
    rememberFields,
    rememberDuration,
    requestZoneRevision() || '',
  );
}
function ruleKey(e: ViewEvent | undefined) {
  if (!e) return '';
  try {
    return requestRuleKey(ruleChoice(e, 'allow'));
  } catch {
    return '';
  }
}
function endedRuleMode(e: ViewEvent | undefined) {
  return decisionZone === 'any' && !cardLock(e) && requestRuleAvailable(e, state.control.capabilities);
}
function scheduleRequestRule(delay = 250) {
  ++ruleSequence;
  endedFlow.clearReviews();
  ruleMessage = '';
  ruleMessageFor = '';
  clearTimeout(ruleTimer);
  ruleTimer = setTimeout(() => void prepareRequestRule(), delay);
}
async function prepareRequestRule() {
  clearTimeout(ruleTimer);
  const e = currentEvent();
  if (!e || !endedRuleMode(e) || !rememberOn || endedFlow.saved.has(e.id) || endedFlow.pinned.has(e.id) || ruleUnverifiable.has(e.id)) return;
  if (rememberFields.process && processInstanceEnded(e)) return;
  const seq = ++ruleSequence,
    key = ruleKey(e);
  ruleChecking = true;
  ruleMessageFor = key;
  updateDecisions();
  try {
    for (const action of ['allow', 'block'] as const) {
      if (seq !== ruleSequence || key !== ruleKey(currentEvent()) || cardLock(currentEvent())) break;
      await endedFlow.review(ruleChoice(e, action));
    }
    if (seq === ruleSequence && endedFlow.reviews.allow && endedFlow.reviews.block)
      checkReviewPair(endedFlow.reviews.allow, endedFlow.reviews.block);
    if (seq === ruleSequence) ruleMessage = '';
  } catch (error) {
    // Exact backend reason in Details; the selections (draft) stay unchanged.
    if (seq === ruleSequence) ruleMessage = errorText(error);
    if (identityUnverifiable(errorText(error))) {
      if (ruleUnverifiable.size >= 64) ruleUnverifiable.delete(ruleUnverifiable.keys().next().value!);
      ruleUnverifiable.set(e.id, errorText(error));
    }
  } finally {
    if (seq === ruleSequence) ruleChecking = false;
    updateDecisions();
  }
}
function resetRemember() {
  clearTimeout(temporaryTimer);
  temporaryReview.reset();
  temporaryMatch = narrowTemporary();
  durationChoice = 'once';
  sessionReview.reset();
  sessionMatch = narrowSession();
  rememberOn = false;
  forAWhileOn = false;
  forAWhileSeconds = defaultForAWhile(savedForAWhile, state ? forAWhileDurations(state.control) : [15]);
  rememberFields = { ...DEFAULT_REMEMBER };
  rememberDuration = 0;
}
function syncRememberScope() {
  if (rememberMode()) chosenScope = rememberOn ? rememberScope(rememberDuration) : 'once';
}
function needsDecisionReview() {
  return rememberMode()
    ? rememberOn
    : chosenScope !== 'once' && !!state.control.capabilities?.includes(REMEMBER_ZONE_CAPABILITY);
}
function reviewKey(includeRevision = true) {
  return JSON.stringify([
    state.control.generation,
    selectedRequest,
    includeRevision ? currentEvent()?.reviewRevision : undefined,
    chosenScope,
    decisionZone,
    requestZoneRevision(),
    rememberMode() && rememberOn
      ? rememberKey({ fields: rememberFields, duration: rememberDuration })
      : '',
  ]);
}
// Backend text verbatim (e.g. policy_conflict "… still wins"), without IPC wrapping.
function errorText(error: unknown) {
  return String((error as Error)?.message ?? error)
    .replace(/^Error invoking remote method '[^']*': /, '')
    .replace(/^Error: /, '');
}
function decisionFor(action: 'allow' | 'block', e: ViewEvent, preview?: DecisionPreview) {
  const base = { generation: state.control.generation, id: e.id, action };
  const zoneRevision = preview?.zone_revision ?? (requestZoneRevision() || '');
  if (rememberMode() && rememberOn)
    return {
      ...rememberDecision(
        base,
        { fields: rememberFields, duration: rememberDuration },
        zoneRevision,
        decisionZone,
      ),
      ...(preview ? { preview_token: preview.token } : {}),
    };
  if (forAWhileOn && forAWhileMode())
    return {
      ...base,
      scope: 'for-a-while' as const,
      // 15 s is the backend default and stays implicit (older backends).
      ...(forAWhileSeconds !== 15 && forAWhileDurations(state.control).includes(forAWhileSeconds)
        ? { duration_seconds: forAWhileSeconds }
        : {}),
    };
  return {
    ...base,
    scope: chosenScope,
    ...(needsDecisionReview()
      ? {
          network_zone: decisionZone,
          zone_revision: zoneRevision,
          ...(preview ? { preview_token: preview.token } : {}),
        }
      : {}),
  };
}
// Any change invalidates the shown preview immediately; the fresh review follows
// shortly so rapid checkbox changes do not exhaust the backend's preview capacity.
function invalidateReview(delay = 250) {
  cardNote = undefined;
  reviewRequested = false;
  ++reviewSequence;
  reviewChecking = false;
  decisionReviews = {};
  reviewFor = '';
  reviewMessage = '';
  clearTimeout(reviewTimer);
  if (endedRuleMode(currentEvent())) scheduleRequestRule(delay);
  autoReviewAt = performance.now();
  updateDecisions();
  reviewTimer = setTimeout(() => void prepareDecisions(), delay);
}
let autoReviewAt = -Infinity;
// Superseded previews can still occupy daemon slots. Allow one immediate
// replacement and coalesce later changes. With polling, wait past a full
// list interval. With pending wakeups we can check sooner.
// Limit automatic replacements to three pairs per window in 30 seconds.
const replacements: number[] = [];
function scheduleReplacement(now: number) {
  while (replacements.length && now - replacements[0] >= 30_000) replacements.shift();
  if (!replacements.length) {
    replacements.push(now);
    void prepareDecisions();
    return true;
  }
  // Keep the key even while no preview is valid. Each related publication
  // cancels this timer and starts a new quiet period. A manual review wins.
  const key = reviewKey();
  reviewFor = key;
  reviewRequested = true;
  const quietMs = state.control.capabilities?.includes('pending-wakeup-v1') ? 250 : 950;
  const delay = replacements.length < 3 ? quietMs : Math.max(quietMs, replacements[0] + 30_000 - now);
  reviewTimer = setTimeout(() => {
    if (key !== reviewKey() || !reviewOnClick(currentEvent())) return;
    replacements.push(performance.now());
    void prepareDecisions();
  }, delay);
  return false;
}
let reviewRequested = false;
function reviewOnClick(e: ViewEvent | undefined) {
  return reviewRequested && !reviewChecking && actionable(e) && needsDecisionReview();
}
/**
 * Why Allow/Block are unavailable with Remember on a live request ('' when the
 * reviewed rule is ready). Never leaves disabled buttons unexplained.
 */
function rememberBlockReason(e: ViewEvent | undefined, now: number): string {
  if (!e || !needsDecisionReview() || reviewFailureOf(e)) return '';
  if (!state.control.connected) return 'Disconnected · decisions unavailable.';
  if (!canDecide(state.control)) return 'This connection to FlowGate may not decide requests (read-only).';
  if (e.state !== 'awaiting-decision' || e.remainingMs <= 0) return 'This request has ended.';
  if (e.attempt || localSubmitted.has(state.control.generation + ':' + e.id)) return 'Already submitted.';
  if (!e.scope_previews[chosenScope])
    return chosenScope === 'persistent'
      ? promptID ? 'A permanent rule is not available for this request.' : 'A permanent rule is not offered for this request; choose an expiry duration.'
      : 'This expiry duration is not offered for this request.';
  if (reviewRequested) return reviewMessage || 'Rule · select Allow or Block to review the current scope before confirming.';
  if (reviewMessage) return 'Rule not available: ' + shortError(reviewMessage);
  if (reviewChecking || reviewFor !== reviewKey() || !decisionReviews.allow) return 'Checking rule…';
  if (!validReviews(now)) return 'Rule review expired · checking again…';
  return '';
}
function validReviews(now: number) {
  return reviewFor === reviewKey() && (['allow', 'block'] as const).every(action => {
    const preview = decisionReviews[action];
    return preview && Date.parse(preview.expires_at) > now;
  });
}
// A queue publication invalidates tokens immediately. Keep the last painted
// scope for a fast replacement of the same draft. A slow check must visibly
// report that the old review cannot be confirmed.
let refreshingSince: number | undefined;
let refreshNotice: ReturnType<typeof setTimeout> | undefined;
const refreshGrace = 120;
let requestedDraft = '';
async function prepareDecisions(confirmLabel?: string) {
  requestedDraft = reviewRequested ? reviewKey(false) : '';
  reviewRequested = false;
  clearTimeout(reviewTimer);
  syncRememberScope();
  const e = currentEvent();
  const seq = ++reviewSequence,
    key = reviewKey();
  reviewFor = key;
  decisionReviews = {};
  reviewMessage = '';
  reviewChecking = false;
  if (!e || !needsDecisionReview() || !actionable(e) || e.attribution.reported_wine) {
    updateDecisions();
    return;
  }
  reviewChecking = true;
  updateDecisions();
  try {
    const entries = await Promise.all(
      (['allow', 'block'] as const).map(
        async (action) =>
          [action, await window.flowgate.decisionPreview(decisionFor(action, e))] as const,
      ),
    );
    if (seq === reviewSequence && key === reviewKey() && actionable(currentEvent())) {
      checkReviewPair(entries[0][1], entries[1][1]);
      decisionReviews = Object.fromEntries(entries);
      reviewFor = key;
      if (confirmLabel)
        cardNote = { id: e.id, text: 'Scope updated · click ' + confirmLabel + ' to confirm',
          reviewToken: entries[0][1].token };
    }
  } catch (error) {
    if (seq === reviewSequence && key === reviewKey()) {
      reviewMessage = errorText(error).replace(REMEMBER_REVIEW_CHANGED, '');
      reviewRequested = reviewMessage === REVIEW_BUSY;
      reviewFor = key;
    }
  } finally {
    if (seq === reviewSequence) {
      reviewChecking = false;
      updateDecisions();
    }
  }
}
let tab = 'activity';
let sequence = '';
let eventSignature = '';
let detailSignature = '';
let roots: Row[] = [];
let currentRows = new Map<string, Row>();
let currentFilter = '';
const display = new ActivityDisplay();
let expiryTimer: ReturnType<typeof setTimeout> | undefined;
let displayOrder = new Map<string, number>();
let sortContext = '';
let scrolledAt = -Infinity;
let visible: ReturnType<typeof flatten> = [];
let sort = 'name',
  descending = false;
const expanded = new Set<string>(['overview']);
const localSubmitted = new Set<string>();
let ruleSignature = '';
let lastGeneration = '';
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
function element<K extends keyof HTMLElementTagNameMap>(tag: K, text = '', className = '') {
  const e = document.createElement(tag);
  e.textContent = text;
  e.className = className;
  return e;
}
function rowIcon(kind: Row['kind'] | NetworkZone | 'service' | 'terminal') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('class', 'row-icon');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(svg.namespaceURI, 'path');
  path.setAttribute(
    'd',
    kind === 'internet'
      ? 'M14.5 8a6.5 6.5 0 1 1-13 0 6.5 6.5 0 0 1 13 0ZM1.5 8h13M8 1.5c4 3.5 4 9.5 0 13-4-3.5-4-9.5 0-13Z'
      : kind === 'local'
        ? 'M5.5 1.5h5v4h-5zM1 10.5h5v4H1zM10 10.5h5v4h-5zM8 5.5V8M3.5 10.5V8h9v2.5'
      : kind === 'service'
        ? 'M6.5 1h3l.5 2 1.5 1 2-.5 1.5 2.5-1.5 1v2l1.5 1-1.5 2.5-2-.5-1.5 1-.5 2h-3l-.5-2-1.5-1-2 .5L.5 10l1.5-1V7L.5 6 2 3.5l2 .5 1.5-1z M10.5 8a2.5 2.5 0 1 0-5 0 2.5 2.5 0 1 0 5 0'
        : kind === 'terminal'
          ? 'M1 2h14v12H1zM1 5h14M4 7l3 2-3 2M9 11h3'
          : kind === 'overview'
      ? 'M1 2h14v9H1zM8 11v3M4 14h8'
      : kind === 'inactive-group'
        ? 'M2 3h12v3H2zM3 6v8h10V6M6 9h4'
        : kind === 'application' || kind === 'program' || kind === 'launch'
      ? 'M2 2h12v9H2zM5 14h6M8 11v3M2 5h12'
      : kind === 'process'
        ? 'M5 3h6v10H5zM2 5h3m6 0h3M2 8h3m6 0h3M2 11h3m6 0h3'
        : kind === 'socket'
          ? 'M2 5h4v6H2zM10 5h4v6h-4zM6 8h4'
          : 'M3 3h10v10H3zM6 6a2 2 0 1 1 3 2l-1 1M8 11v1',
  );
  if (kind === 'internet' || kind === 'local') svg.classList.add('network-icon-' + kind);
  svg.append(path);
  return svg;
}

const appNames = new Map<string, string>();
const iconFallbacks = new Map<string, 'service' | 'terminal'>();
const iconCache = new Map<string, string | null>();
const iconPending = new Set<string>();
const iconRetryAfter = new Map<string, number>();
function rememberIcon(key: string, url: string | null) {
  if (iconCache.size >= 2048 && !iconCache.has(key)) {
    const oldest = iconCache.keys().next().value!;
    iconCache.delete(oldest);
    iconRetryAfter.delete(oldest);
  }
  iconCache.set(key, url);
  if (url) iconRetryAfter.delete(key);
  else iconRetryAfter.set(key, Date.now() + 30_000);
}
let iconScheduled = false;
function installedIcon(app: Application | undefined, kind: Row['kind']) {
  const span = element('span', '', 'application-icon');
  const key = app?.key ? JSON.stringify([app.key, app.revision, app.executable]) : undefined;
  span.append(rowIcon((key && iconFallbacks.get(key)) || kind));
  if (!key) return span;
  span.dataset.iconKey = key;
  const paint = (node: HTMLElement, url: string) => {
    const img = element('img');
    img.src = url;
    img.alt = '';
    img.width = img.height = 16;
    img.onerror = () => {
      if (node.dataset.iconKey) rememberIcon(node.dataset.iconKey, null);
      node.replaceChildren(rowIcon(iconFallbacks.get(node.dataset.iconKey || '') || 'application'));
    };
    node.replaceChildren(img);
  };
  if ((iconRetryAfter.get(key) ?? Infinity) <= Date.now()) {
    iconCache.delete(key);
    iconRetryAfter.delete(key);
  }
  const url = iconCache.get(key);
  if (url) paint(span, url);
  else if (!iconCache.has(key)) {
    if (iconPending.size < 2048) iconPending.add(key);
    if (!iconScheduled) {
      iconScheduled = true;
      queueMicrotask(async () => {
        const keys = [...iconPending].slice(0, 128);
        keys.forEach((k) => iconPending.delete(k));
        try {
          const result = await window.flowgate.applicationMetadata(keys);
          for (const [key, metadata] of Object.entries(result)) {
            const url = metadata.icon;
            if (metadata.fallback) {
              if (iconFallbacks.size >= 2048) iconFallbacks.delete(iconFallbacks.keys().next().value!);
              iconFallbacks.set(key, metadata.fallback);
              for (const node of document.querySelectorAll<HTMLElement>('[data-icon-key]'))
                if (node.dataset.iconKey === key && !url) {
                  node.replaceChildren(rowIcon(metadata.fallback));
                  node.title = metadata.fallback === 'service' ? 'Installed system service' : 'Command-line program';
                }
            }
            if (metadata.name) {
              if (appNames.size >= 2048) appNames.delete(appNames.keys().next().value!);
              appNames.set(key, metadata.name);
              for (const label of document.querySelectorAll<HTMLElement>('[data-display-key]'))
                if (label.dataset.displayKey === key) label.textContent = metadata.name;
            }
            rememberIcon(key, url);
            if (url)
              for (const node of document.querySelectorAll<HTMLElement>('[data-icon-key]'))
                if (node.dataset.iconKey === key) paint(node, url);
          }
        } catch {
          for (const key of keys) rememberIcon(key, null);
        } finally {
          iconScheduled = false;
        }
      });
    }
  }
  return span;
}
function rowApplication(r: Row) {
  if (r.displayApplication || (r.socket && r.socket.owners.length > 1)) return undefined;
  return (
    r.runtimeApplication?.application || r.process?.application ||
    r.displayApplication ||
    (r.socket?.owners.length === 1
      ? state.observation.activity?.processes[r.socket.owners[0]]?.application
      : r.socket?.display_application)
  );
}

// Seven-slot Rule Status strip. Slots 4/5 are the In/Out Blocker state for the
// row's own target (a process without its own rule shows Not set, like NetLimiter). The
// other slots are explicitly unavailable rule families, never controls.
function showFloatingRuleStatus() {
  let floating = $('floatingRuleStatus');
  if (!floating) {
    floating = element('section', '', 'floating-rule-status');
    floating.id = 'floatingRuleStatus';
    floating.setAttribute('aria-label', 'Activity rule status');
    const title = element('header', 'Traffic Rules · actions reviewed in Activity');
    const close = element('button', '✕');
    close.setAttribute('aria-label', 'Close floating rule status');
    title.append(close);
    floating.append(title);
    document.body.append(floating);
    const anchor = document.createComment('Info rule host');
    $('infoRules').before(anchor);
    close.onclick = () => {
      anchor.after($('infoRules'));
      floating.remove();
      anchor.remove();
    };
  }
  floating.append($('infoRules'));
}
function statusFamilyGlyph(key: string) {
  const span = element('span', '', 'slot-icon family-' + key);
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS(svg.namespaceURI, 'path');
  path.setAttribute(
    'd',
    key === 'in-blocker'
      ? 'M10 2h3v12h-3M2 8h8M7 5l3 3-3 3'
      : key === 'out-blocker'
        ? 'M6 2H3v12h3M6 8h8M11 5l3 3-3 3'
        : key === 'dl-limit'
          ? 'M8 3v10M4 9l4 4 4-4'
          : 'M8 13V3M4 7l4-4 4 4',
  );
  path.setAttribute('fill', 'none');
  path.setAttribute('stroke', 'currentColor');
  path.setAttribute('stroke-width', key === 'in-blocker' || key === 'out-blocker' ? '1.5' : '1.3');
  path.setAttribute('stroke-linecap', 'round');
  path.setAttribute('stroke-linejoin', 'round');
  svg.append(path);
  span.append(svg);
  return span;
}
function statusStrip(r: Row) {
  const cell = element('td', '', 'rule-status');
  const strip = element('span', '', 'status-strip');
  strip.setAttribute('role', 'group');
  strip.setAttribute('aria-label', r.label + ' rule status');
  const status = ruleStatus(r, state);
  const authoritative = state.control.capabilities?.includes(POLICY_CAPABILITY);
  const result = authoritative ? authoritativePolicy(r, state) : undefined;
  const processPolicy = authoritativeProcessPolicy(r, state);
  const runningInventory=runningRuleInventory(r,state,!!result?.application||!!processPolicy);
  for (const slot of STATUS_SLOTS) {
    if (slot.key === "ul-limit" || slot.key === "dl-limit") { strip.append(uploadButton(r,state,slot.key === "dl-limit" ? "download" : "upload")); continue; }
    if (slot.key === "priority") { strip.append(priorityButton(r,state)); continue; }
    if (!slot.direction) {
      const empty = element('span', '', 'status-slot');
      empty.setAttribute('aria-hidden', 'true');
      strip.append(empty);
      continue;
    }
    const direction = slot.direction;
    const button = element('button', '', 'policy-cell status-slot');
    button.dataset.direction = direction;
    button.disabled =
      r.kind === 'inactive-group' ||
      r.kind === 'overview' ||
      r.kind === 'program' ||
      r.kind === 'launch' ||
      r.kind === 'wine-opening' ||
      r.kind === 'shared-program' ||
      r.kind === 'checked-holder' ||
      r.kind === 'socket' ||
      (r.kind === 'network' && !state.control.capabilities?.includes(ZONE_CAPABILITY));
    let chip: RuleChip = { glyph: '', text: 'Not set', tone: 'none', detail: '' };
    // A process row without its own rule shows its application's rule as inherited:
    // a different colour, not editable here (no hover, no click).
    let inherited = false;
    let title = '';
    if (r.kind === 'network' && state.control.capabilities?.includes(ZONE_CAPABILITY)) {
      const zone = authoritativeZonePolicy(r, state);
      chip = ruleChip(zone?.[direction], false, true);
      title = `${r.label} · all programs · ${direction}\n${zone?.[direction].reason || 'Policy unavailable'}`;
    } else if (r.kind === 'overview' || r.kind === 'network') {
      chip = { glyph: '', text: '', tone: 'none', detail: '' };
      title = r.kind === 'network' ? NETWORK_UNAVAILABLE : 'Machine: no rules at this level.';
    } else if (r.checkedHolder) {
      chip = { glyph: '', text: '', tone: 'none', detail: '' };
      title = 'One holder was rechecked. Other holders may exist.';
    } else if (r.sharedExecutable) {
      chip = { glyph: '', text: '', tone: 'none', detail: '' };
      title = 'Shared socket. Each account keeps its own rules.';
    } else if (r.wineOpening) {
      chip = { glyph: '', text: '', tone: 'none', detail: '' };
      title = 'Wine opening evidence only. Current ownership is unverified.';
    } else if (r.kind === 'socket') {
      chip = { glyph: '', text: '', tone: 'none', detail: '' };
      title = `${slot.label}: View rules on the owning process.`;
    } else if (r.kind === 'inactive-group') {
      chip = { glyph: '', text: '', tone: 'none', detail: '' };
      title = 'Expand to edit saved app rules.';
    } else if (r.kind === 'program') {
      chip = { glyph: '', text: '', tone: 'none', detail: '' };
      title = 'Expand to edit rules per user.';
    } else if (r.kind === 'launch') {
      chip = { glyph: '', text: '', tone: 'none', detail: '' };
      title = `${slot.label}: Rules apply to each process below.`;
    } else if (r.applicationZone) {
      const rules=status.available?status[direction]:[];
      const own=zoneConfigured(rules,status.now);
      chip={glyph:'',text:own.text,tone:status.available?own.tone:'unavailable',detail:''};
      title=`${slot.label}: ${chip.text} · this app and network`;
    } else if (r.inactive) {
      // Not running: the backend summarizes live processes only; list its stored rules.
      const rules = status.available ? status[direction] : [],
        own = ownConfigured(rules, status.now);
      chip = {
        glyph: '',
        text: own.text,
        tone: own.tone,
        detail: '',
        scoped: own.scoped,
      };
      title = `${slot.label}: ${chip.text} · app closed`;
    } else if (runningInventory) {
      const rules=runningInventory[direction],own=ownConfigured(rules,runningInventory.now);
      chip={glyph:'',text:own.text,tone:own.tone,detail:'',scoped:own.scoped};
      title=`${slot.label}: ${chip.text} · socket owner unverified`;
    } else if (authoritative) {
      // NetLimiter Rule Status: the node's OWN rule; scoped rules only add a "+N scoped" hint.
      const summary = processPolicy?.[direction] || result?.application?.[direction];
      const fallback =
        processPolicy && !processPolicy[direction].rules.length
          ? ownRuleChip(
              processPolicy[
                direction === 'incoming' ? 'application_incoming' : 'application_outgoing'
              ],
              false,
              true,
            )
          : undefined;
      // NetLimiter shows only the node's own rule; an inherited application rule is named in the tooltip.
      chip = ownRuleChip(summary, processPolicy?.state === 'inactive', true);
      if (r.kind === 'process' && !processPolicy?.[direction].rules.length) {
        const app = ownRuleChip(
          processPolicy?.[direction === 'incoming' ? 'application_incoming' : 'application_outgoing'] ||
            result?.application?.[direction],
          false,
          true,
        );
        if (['allow', 'block', 'ask', 'mixed', 'off'].includes(app.tone)) {
          chip = app;
          inherited = true;
        }
      }
      const appNote =
        fallback && fallback.tone !== 'none' ? `\nApplication rule applies: ${fallback.text}` : '';
      title = summary
        ? `${slot.label}: ${chip.text}${appNote}${processPolicy?.state === 'unavailable' ? '\n' + processPolicy.reason : ''}\nEnforcement: ${summary.enforcement.state}`
        : `${slot.label}: ${result?.reason || 'unavailable'}`;
      if (!summary) chip = { glyph: '', text: 'Unavailable', tone: 'unavailable', detail: '' };
    } else if (status.available) {
      const rules = status[direction],
        own = ownConfigured(rules, status.now);
      chip = {
        glyph: '',
        text: own.text,
        tone: own.tone,
        detail: '',
        scoped: own.scoped,
      };
      title = `${slot.label}: ${chip.text} · saved rules only`;
    } else title = `${slot.label}: ${status.reason}`;
    if (['allow', 'block', 'ask', 'mixed', 'off'].includes(chip.tone))
      button.append(blockerGlyph(chip));
    else button.append(element('span', '·', 'slot-dot'), statusFamilyGlyph(slot.key));
    if (chip.scoped && !inherited)
      button.append(element('span', '+' + chip.scoped, 'scoped-hint'));
    button.classList.add('tone-' + chip.tone);
    if (inherited) {
      button.classList.add('policy-inherited');
      button.disabled = true;
    }
    if (button.disabled && !inherited) {
      const empty = element('span', '', 'status-slot');
      empty.setAttribute('aria-hidden', 'true');
      strip.append(empty);
      continue;
    }
    button.title = inherited
      ? ''
      : title + (['Monitoring', 'Off', 'Stopped'].includes(firewallPresentation(state.control).status) ? '\nStored only; enforcement stopped.' : '');
    button.setAttribute('aria-label', `${r.label} · ${slot.label} · ${chip.text || 'none'}${inherited ? ' · inherited from the application rule' : ''}`);
    button.onclick = (event) => {
      event.stopPropagation();
      if (inherited) return;
      if (!button.isConnected || treeDirty || !currentRows.has(r.id)) return;
      selected = selectKeyedRow(renderedRows, selected, r.id);
      renderInfo();
      if (selected !== r.id) return;
      if (presentation?.panes.info !== 'docked') showFloatingRuleStatus();
      const current = currentRows.get(r.id);
      if (current && button.isConnected) activityPolicy?.activateForRow(current, state, direction, button);
    };
    strip.append(button);
  }
  cell.append(strip);
  return cell;
}
function field(container: HTMLElement, label: string, value: string) {
  container.append(element('dt', label), element('dd', value || 'Unknown'));
}
function message(text: string) {
  $('feedback').textContent = text;
}
const scopeLabels: Record<Scope, string> = {
  once: 'Once',
  application: 'Remember · 1 hour',
  persistent: 'Remember · persistent',
};
let pointerDown = false;
let pressedWhileBlocked = false;
// Chromium may count disabled presses in a multi-click. Only discount presses
// made on this exact disabled rule button while waiting for the same draft.
let blockedReview: { button: Element; draft: string; count: number } | undefined;
let retryClicks = 0;
const promptKeysDown = new Set<string>();
let promptLayoutReady = false;
let layoutFrame: number | undefined;
let layoutFallback: ReturnType<typeof setTimeout> | undefined;
let lastPromptLayout = '';
let layoutSequence = 0;
let layoutRetry: ReturnType<typeof setTimeout> | undefined;
let layoutRetryMs = 100;
function measurePrompt() {
  if (!promptID || layoutFrame !== undefined) return;
  const measure = () => {
    if (layoutFrame === undefined) return;
    cancelAnimationFrame(layoutFrame);
    layoutFrame = undefined;
    clearTimeout(layoutFallback);
    const shell = document.querySelector<HTMLElement>('.prompt-shell');
    if (!shell) return;
    // Keep the existing layout handshake and placeholder sentinel, but
    // report the viewport independently of the card's natural content.
    const height = currentEvent() ? shell.getBoundingClientRect().height : null;
    const keysDown = [...promptKeysDown].sort();
    const reviewingRule = (rememberOn && popupRuleEdited && decisionZone === 'any' && !rememberFields.process) ||
      !!document.querySelector('#retainedReview[open]');
    const signature = height + ':' + pointerDown + ':' + keysDown.join(',') + ':' + reviewingRule;
    if (signature === lastPromptLayout) return;
    lastPromptLayout = signature;
    const sequence = ++layoutSequence;
    clearTimeout(layoutRetry);
    // A refused or lost first acknowledgement must not leave the same layout
    // suppressed until a pointer/key event happens to change its signature.
    // Remeasure the live card, never replay input or unlock it on a timeout.
    const retry = (delay = layoutRetryMs) => {
      if (height === null || promptLayoutReady || sequence !== layoutSequence) return;
      clearTimeout(layoutRetry);
      layoutRetry = setTimeout(() => {
        if (promptLayoutReady || sequence !== layoutSequence) return;
        lastPromptLayout = '';
        measurePrompt();
      }, delay);
      if (delay === layoutRetryMs) layoutRetryMs = Math.min(1000, layoutRetryMs * 2);
    };
    // The reply itself may be lost during a native restore. Identical reports
    // are serialized and deduplicated by the main process.
    retry(1500);
    void window.flowgate.promptLayout({ height, pointerDown, keysDown, remember: reviewingRule }).then((ready) => {
      if (sequence !== layoutSequence) return;
      if (!ready) return retry();
      if (height !== null && !promptLayoutReady) {
        clearTimeout(layoutRetry);
        promptLayoutReady = true;
        if (state) updateDecisions();
      }
    }, () => retry());
  };
  layoutFrame = requestAnimationFrame(measure);
  // A retargeted Wayland window may have a visible document without frames.
  // Measure its layout without skipping the native acknowledgement or pacing.
  layoutFallback = setTimeout(measure, 16);
}
if (promptID) {
  // KWin may deliver the release to a different window. Retargeting must
  // still wait for pointer release and the normal transition guard.
  window.addEventListener('blur', () => {
    if (!promptKeysDown.size) return;
    promptKeysDown.clear();
    measurePrompt();
  });
  document.addEventListener(
    'keyup',
    (event) => {
      promptKeysDown.delete(event.key);
      measurePrompt();
    },
    true,
  );
  // Repeated keys and the second click of a double-click never activate a new card.
  document.addEventListener(
    'keydown',
    (event) => {
      if (['Enter', ' ', 'Escape'].includes(event.key)) {
        promptKeysDown.add(event.key);
        measurePrompt();
      }
      if (['Enter', ' '].includes(event.key) && event.repeat) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    },
    true,
  );
  document.addEventListener(
    'click',
    (event) => {
      const repeated = event.detail > 1 + retryClicks;
      retryClicks = 0;
      if (repeated || (event.detail > 0 && pressedWhileBlocked)) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    },
    true,
  );
  document.addEventListener(
    'pointerdown',
    (event) => {
      // Chromium can dispatch a click if the control becomes enabled between
      // down and up, including a press during KWin's transparent configure.
      pressedWhileBlocked = !promptLayoutReady ||
        (event.target instanceof Element && !!event.target.closest('button:disabled'));
      pointerDown = true;
      const button = event.target instanceof Element && event.target.closest('#allow, #block');
      const previous = blockedReview;
      blockedReview = undefined;
      retryClicks = 0;
      if (button && promptLayoutReady && event.button === 0 && needsDecisionReview()) {
        const draft = reviewKey();
        const count = previous?.button === button && previous.draft === draft ? previous.count : 0;
        const e = currentEvent();
        if (pressedWhileBlocked && e && actionable(e) && (reviewChecking || !reviewFor)) {
          blockedReview = { button, draft, count: count + 1 };
          note(e, 'Review changed · confirm again');
        } else if (!pressedWhileBlocked && count && validReviews(decisionNow())) {
          retryClicks = count;
        }
      }
      measurePrompt();
    },
    true,
  );
  for (const type of ['pointerup', 'pointercancel'])
    document.addEventListener(
      type,
      () => {
        if (type === 'pointercancel') {
          blockedReview = undefined;
          retryClicks = 0;
        }
        pointerDown = false;
        measurePrompt();
      },
      true,
    );
  $('dismiss').onclick = (event) => {
    const next = $('dismiss').dataset.nextRequest === 'true';
    void window.flowgate.dismissPrompt(next && (event.detail === 0 ? true : 'pointer'));
  };
  $('closePrompt').onclick = () => void window.flowgate.dismissPrompt();
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !document.querySelector('#retainedReview[open]')) {
      event.preventDefault();
      void window.flowgate.dismissPrompt();
    }
  });
} else {
  root.innerHTML = `<header class="toolbar"><strong class="brand">FLOWGATE</strong><span id="controlStatus" class="toolbar-status"></span><input id="search" type="search" aria-label="Search Activity" placeholder="Search"></header><nav class="tabs" aria-label="Views"><button id="activityTab" aria-selected="true">Activity</button><button id="requestsTab" aria-selected="false">Pending requests <span id="pendingCount">0</span></button><span id="tabsPaneControls" class="pane-controls"></span></nav><main id="activityView"><section id="trafficGraph"></section><section class="activity-main"><div class="filterbar"><select id="activitySource" aria-label="Activity measurement source"><option value="tcp">TCP</option><option value="udp">UDP</option></select><button id="openConnectionAnalysis" type="button" aria-expanded="false" aria-controls="connectionAnalysis">Analyze connections</button><button id="uploadLimits">Upload limits</button><button id="rateMode" aria-pressed="false" title="Switch between rate and total traffic">Rate</button><select id="columnPreset" aria-label="Column preset"><option value="status">Status</option><option value="details">Details</option></select><select id="filter" aria-label="Socket filter"><option value="all">All sockets</option><option value="active">Active TCP / connected UDP</option><option value="listening">Listening TCP / bound UDP</option></select><span class="filterbar-icons"><button id="expand" class="icon-button" title="Expand all" aria-label="Expand all">⊞</button><button id="collapse" class="icon-button" title="Collapse all" aria-label="Collapse all">⊟</button><button id="refreshNow" class="icon-button" title="Refresh now" aria-label="Refresh now">↻</button></span></div>${connectionAnalysisPanel}<div class="table-scroll"><table id="tree" role="treegrid" tabindex="0" aria-label="Application process socket activity"><thead><tr id="headers"></tr></thead><tbody id="rows"></tbody></table></div><div id="activitySummary" class="summary"></div></section><aside id="activityDetails" hidden><h2>App details<span id="infoPaneControls" class="pane-controls"></span></h2><h3 id="selectedName">FlowGate Activity</h3><div id="selectedExecutable"></div><div class="info-scroll"><h3 id="infoProperties" class="info-section-title">Overview</h3><dl id="info"></dl><div id="appTemporaryRows" class="lease-info" hidden></div><div id="appSessionRows" class="lease-info" hidden></div><section id="infoRules"></section><section class="info-tools"><h3 class="info-section-title">Tools</h3><button id="infoOpenRules">Rule list</button><button id="infoOpenLog">Decision log</button><button id="infoOpenPending">Pending requests</button></section></div></aside></main><main id="requestsView" hidden><section class="request-list"><h2>Pending requests</h2><div id="pendingRequestActions" class="filterbar"></div><p class="hint">Each row groups similar requests. Review the oldest first. A rule can cover more requests. Dismissal grants nothing. Closing FlowGate leaves an independent controller running.</p><div class="table-scroll"><table id="requests"><thead><tr><th>Application</th><th>Direction</th><th>Protocol</th><th>Remote endpoint</th><th>Requests</th><th>State</th></tr></thead><tbody id="requestRows"></tbody></table></div><section id="temporaryDecisions" class="temporary-decisions" hidden><h3 title="Temporary decisions are kept in memory">Temporary decisions for applications and processes</h3><div id="leaseRows"></div><div id="sessionRows" hidden></div><div id="scopedTemporaryRows" hidden></div><details hidden><summary>Recently ended temporary permissions</summary><div id="scopedTemporaryEnds"></div></details></section><section id="permissionResultsView" class="permission-results" hidden><h3 title="Outcomes of submitted decisions">Results</h3><ol id="permissionResultRows"></ol></section></section><aside class="request-sidebar"><h2>Connection permission</h2><div id="requestDetails"></div></aside></main><footer><span id="footerSummary"></span><button id="resultsAttention" class="link-button results-attention" hidden></button><span id="feedback" role="status" aria-live="polite"></span></footer>`;
  // The GUI's own release identity (verified against its bundle manifest).
  void window.flowgate
    .guiBuild()
    .catch(() => ({ state: 'unavailable', reason: 'GUI build identity could not be read.' }) as GuiBuild)
    .then((b) => {
      guiBuild = b;
      renderAboutBuild();

    });
  const columns = [
    ['name', 'Name'],
    ['download_bps', 'DL Rate'],
    ['upload_bps', 'UL Rate'],
    ['rule_status', 'Traffic Rules'],
    ['count', 'Sockets'],
    ['pid', 'PID'],
    ['downloaded', 'Downloaded'],
    ['uploaded', 'Uploaded'],
    ['protocol', 'Protocol'],
    ['local', 'Local endpoint'],
    ['remote', 'Remote endpoint'],
    ['state', 'State'],
    ['filler', ''],
  ];
  for (const [key, title] of columns) {
    const th = element('th');
    th.className = 'col-' + key;
    if (key === 'filler') {
      th.setAttribute('aria-hidden', 'true');
      $('headers').append(th);
      continue;
    }
    const b = element('button', title);
    b.disabled = key === 'rule_status';
    b.onclick = () => {
      const actual =
        key === 'download_bps' ? rateKeys()[0] : key === 'upload_bps' ? rateKeys()[1] : key;
      descending = sort === actual ? !descending : /bps|loaded/.test(actual);
      sort = actual;
      displayOrder.clear();
      renderTree();
    };
    th.append(b);
    $('headers').append(th);
  }
  const chooseTab = (next: string) => {
    if (next === 'rules' && tab !== 'rules') {
      const app = tab === 'activity' && allRows(roots).find((row) => row.id === selected && row.kind === 'application');
      setRuleListReturn(app ? () => {
        chooseTab('activity');
        if (!allRows(roots).some((row) => row.id === app.id)) {
          $('activityTab').focus();
          return;
        }
        if (selected !== app.id) {
          selected = app.id;
          buildTree();
        }
        const controls = document.querySelector<HTMLElement>(
          `#rows tr[data-id="${CSS.escape(app.id)}"] .status-strip`,
        );
        if (controls) {
          controls.tabIndex = -1;
          (controls.querySelector<HTMLElement>('button.policy-cell:enabled') || controls).focus();
        } else $('tree').focus();
      } : undefined);
    }
    tab = next;
    showObservedUsage(next === 'usage');
    if ($('rulesView')) {
      $('rulesView').hidden = next !== 'rules';
      $('rulesTab').setAttribute('aria-selected', String(next === 'rules'));
    }
    if ($('decisionLogView')) {
      $('decisionLogView').hidden = next !== 'log';
      $('decisionLogTab').setAttribute('aria-selected', String(next === 'log'));
      void showDecisionLog(next === 'log');
    }
    $('activityView').hidden = next !== 'activity';
    $('requestsView').hidden = next !== 'requests';
    if (next === 'activity') {
      if (treeDirty) renderTree();
      else ageConnectionStatus();
      if (state) refreshUpload(state);
      if (currentRows.has(selected)) void graph?.update(selected, sequence + ':shown');
    }
    $('activityTab').setAttribute('aria-selected', String(next === 'activity'));
    $('requestsTab').setAttribute('aria-selected', String(next === 'requests'));
  };
  udpPanel = setupUDP(chooseTab, () => state ? state.control.events.filter(awaiting).length : 0);
  setupWorkflows(chooseTab);
  $('infoOpenRules').onclick = () => chooseTab('rules');
  $('infoOpenLog').onclick = () => chooseTab('log');
  $('infoOpenPending').onclick = () => chooseTab('requests');
  setupDecisionLog(
    chooseTab,
    (app) => installedIcon(app, 'application'),
    (id) => {
      chooseTab('rules');
      void openRule({ id });
    },
  );
  setupObservedUsage(chooseTab);
  updateConnectionAnalysis = setupConnectionAnalysis();
  graph = new TrafficGraph($('trafficGraph'), {
    change: (chart) => void window.flowgate.paneUpdate({ chart }).catch(message),
    source: (source) => void window.flowgate.paneUpdate({ source }).catch(message),
  });
  updateInspector = setupInspectorTabs($('info'));
  setupPaneControls();
  activityPolicy = new ActivityPolicy($('infoRules'));
  $('uploadLimits').onclick=()=>void openUploadLimits().catch(e=>message(String(e)));
  window.flowgate.onTemporaryPermissions(() => {
    chooseTab('requests');
    const section = $('temporaryDecisions');
    if (!section.hidden) {
      section.tabIndex = -1;
      section.focus();
      section.scrollTop = 0;
    } else message('No active temporary permissions listed. Check Results for changes.');
  });
  window.flowgate.onFutureApplicationRule((source) => {
    if (source.generation !== state?.control.generation || source.target_scope !== 'application') return;
    chooseTab('activity');
    void openRule({ observed: source }, { activity: true, applicationScope: true, protocol: '*', action: 'allow', futureOnly: true });
  });
  window.flowgate.onNavigate((v) => {
    udpPanel?.ordinary();
    chooseTab('requests');
    message(v.message);
  });
  document.addEventListener('keydown', (e) => {
    if (e.ctrlKey && ['1', '2', '3', '4'].includes(e.key)) {
      e.preventDefault();
      chooseTab({ '1': 'activity', '2': 'requests', '3': 'rules', '4': 'log' }[e.key]!);
    }
    if (e.ctrlKey && e.key.toLowerCase() === 'p') {
      e.preventDefault();
      $('openSelectedPrompt')?.click();
    }
  });
  $('activityTab').onclick = () => chooseTab('activity');
  $('requestsTab').onclick = () => {chooseTab('requests');udpPanel?.openQuestion()};
  $('search').oninput = () => buildTree();
  $('activitySource').onchange = () => {
    measurementSource = ($('activitySource') as HTMLSelectElement).value as 'tcp' | 'udp';
    graph?.setSource(measurementSource);
    void window.flowgate.paneUpdate({ source: measurementSource }).catch(message);
    renderTree();
    renderInfo();
  };
  $('filter').onchange = () => {
    syncFilterGroup();
    buildTree();
  };
  // Reference-style All / Active / Listening toggle strip; the select stays as the accessible model.
  const filterGroup = element('div', '', 'filter-group');
  filterGroup.setAttribute('role', 'radiogroup');
  filterGroup.setAttribute('aria-label', 'Socket filter');
  for (const [value, label] of [
    ['all', 'All'],
    ['active', 'Active'],
    ['listening', 'Listening'],
  ]) {
    const b = element('button', label);
    b.dataset.value = value;
    b.setAttribute('role', 'radio');
    b.onclick = () => {
      $<HTMLSelectElement>('filter').value = value;
      syncFilterGroup();
      buildTree();
    };
    filterGroup.append(b);
  }
  $('filter').after(filterGroup);
  $('filter').classList.add('visually-hidden');
  function syncFilterGroup() {
    for (const b of filterGroup.querySelectorAll<HTMLElement>('button'))
      b.setAttribute(
        'aria-checked',
        String(b.dataset.value === $<HTMLSelectElement>('filter').value),
      );
  }
  syncFilterGroup();
  $('expand').onclick = () => {
    for (const r of allRows(roots)) if (r.children.length) expanded.add(r.id);
    renderTree();
  };
  $('collapse').onclick = () => {
    expanded.clear();
    selected = 'overview';
    expanded.add('overview');
    renderTree();
    renderInfo();
  };
  $('tree').parentElement!.addEventListener('scroll', () => { scrolledAt = performance.now(); });
  $('tree').onkeydown = (e) => {
    if (['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight'].includes(e.key)) e.preventDefault();
    let index = visible.findIndex((v) => v.row.id === selected);
    const row = visible[index]?.row;
    const position = displayOrder.get(selected);
    if (!row && position !== undefined && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
      // The selected label may still be visible while its socket is gone.
      // Keyboard navigation skips all such labels in visual order.
      const after = visible.findIndex(v => displayOrder.get(v.row.id)! > position);
      index = e.key === 'ArrowDown' ? after : (after < 0 ? visible.length : after) - 1;
    } else if (e.key === 'ArrowDown') index = Math.min(index + 1, visible.length - 1);
    else if (e.key === 'ArrowUp') index = Math.max(0, index - 1);
    else if (e.key === 'ArrowRight' && row?.children.length) {
      expanded.add(row.id);
      renderTree();
      return;
    } else if (e.key === 'ArrowLeft' && row) {
      if (expanded.has(row.id)) {
        expanded.delete(row.id);
        renderTree();
        return;
      }
      index = visible.findIndex((v) => v.row.id === row.parent);
    } else return;
    e.preventDefault();
    if (index >= 0) {
      const next = visible[index].row;
      selected = selectKeyedRow(renderedRows, selected, next.id);
      renderInfo();
      reopenInfo(next);
      renderedRows.get(selected)?.node.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  };
}
let hostLabel = 'This computer';
function buildTree() {
  const a = state?.observation.activity;
  roots = a
    ? activityTree(a, state.control.rules, $<HTMLInputElement>('search').value, $<HTMLSelectElement>('filter').value, undefined, state.control.capabilities?.includes(ZONE_CAPABILITY)?state.control.networkZones:undefined, state.control.events)
    : [];
  if (a) {
    const inactive = roots.filter(r => r.kind === 'inactive-group');
    const observationGroups = roots.filter(r => r.kind === 'unidentified' || r.kind === 'kernel-lifecycle');
    const children = [...networkOverviews(), ...roots.filter(r => r.kind !== 'inactive-group' && r.kind !== 'unidentified' && r.kind !== 'kernel-lifecycle')];
    for (const child of children) child.parent = 'overview';
    roots = [overview(a, children, hostLabel), ...observationGroups, ...inactive];
  }
  const filter = JSON.stringify([$<HTMLInputElement>('search').value, $<HTMLSelectElement>('filter').value]);
  const view = JSON.stringify([state.observation.context, state.observation.generation, filter]);
  const now = performance.now();
  currentRows = new Map(allRows(roots).map(row => [row.id, row]));
  selected = selection.resolve(selected, currentRows, a, now, filter !== currentFilter);
  currentFilter = filter;
  display.observe(roots, a, view, now, selected);
  const r = currentRows.get(selected);
  if (r) {
    let parent = r.parent;
    while (parent) {
      expanded.add(parent);
      parent = currentRows.get(parent)?.parent;
    }
  }
  if (expanded.size > 8192) {
    for (const id of expanded) if (id !== 'unidentified' && id !== 'kernel-lifecycle' && !currentRows.has(id)) expanded.delete(id);
  }
  renderTree(true);
  renderInfo();
  const counts = activityRowCounts(roots);
  const detailedSummary = a ? `${counts.displayed} displayed / ${a.rows.length} observed sockets · ${counts.lifecycle} closing TCP · ${counts.unresolved} unresolved/shared · ${a.complete ? 'Complete census' : 'Partial visibility'}` : state.observation.message;
  const summary = a
    ? `${counts.displayed}/${a.rows.length} sockets · ${counts.lifecycle} closing · ${counts.unresolved} unresolved · ${a.complete ? 'Complete' : truncatedActivity(a) ? 'Partial · list truncated' : 'Partial visibility'}`
    : state.observation.message;
  setLiveText($('footerSummary'), summary);
  setLiveText($('activitySummary'), summary);
  $('activitySummary').title = $('footerSummary').title = [detailedSummary, a?.collected, ...new Set(a?.issues)]
    .filter(Boolean)
    .join(' · ');
}
// Reference dock controls (▾ menu: Open Window ▸ / Close; ✕: Close) for the Info View and the
// Traffic chart. The Activity list itself cannot be closed, so its strip only offers Open Window.
// Reference control row: Rate/Total toggle and column preset (Status = the four reference columns).
const rateKeys = (): Metric[] =>
  rateMode === 'rate' ? ['download_bps', 'upload_bps'] : ['downloaded', 'uploaded'];
function applyRateMode() {
  $('rateMode').textContent = rateMode === 'rate' ? 'Rate' : 'Total';
  $('rateMode').setAttribute('aria-pressed', String(rateMode === 'total'));
  for (const [key, label] of [
    ['download_bps', 'DL'],
    ['upload_bps', 'UL'],
  ]) {
    const b = document.querySelector<HTMLElement>(`.col-${key} button`);
    if (b) b.childNodes[0].textContent = `${label} ${rateMode === 'rate' ? 'Rate' : 'Total'}`;
  }
}
function applyColumnPreset() {
  document.body.classList.toggle(
    'preset-status',
    $<HTMLSelectElement>('columnPreset').value === 'status',
  );
}
function paneList(): { key: 'info' | 'chart'; label: string }[] {
  return [
    { key: 'info', label: 'Info View' },
    { key: 'chart', label: 'Traffic chart' },
  ];
}
function paneState(): Record<'info' | 'chart', boolean> {
  return {
    info: presentation?.panes.info !== 'hidden',
    chart: presentation?.panes.chart !== 'hidden',
  };
}
function applyPanes() {
  const info = presentation?.panes.info || 'docked',
    chart = presentation?.panes.chart || 'docked';
  document.body.classList.toggle('hide-info', info !== 'docked');
  document.body.classList.toggle('hide-chart', chart !== 'docked');
  document.body.classList.toggle('info-detached', info === 'detached');
  document.body.classList.toggle('chart-detached', chart === 'detached');
  for (const item of document.querySelectorAll<HTMLButtonElement>('.pane-menu button[data-pane]')) {
    const key = item.dataset.pane as 'info' | 'chart';
    item.setAttribute('aria-checked', String(paneState()[key]));
    item.title =
      presentation?.panes[key] === 'detached'
        ? 'Detached — click to dock'
        : paneState()[key]
          ? 'Close pane'
          : 'Open pane';
  }
  const layout = $<HTMLSelectElement>('layoutPreset');
  if (layout) {
    if (info === 'detached' || chart === 'detached' || (info === 'hidden' && chart === 'docked'))
      layout.value = '';
    else layout.value = info === 'hidden' ? 'activity' : chart === 'docked' ? 'chart' : 'plain';
  }
  // Observation changes already refresh the chart in renderInfo. A pane
  // revision alone needs history only when the chart becomes visible.
  const host = $('trafficGraph');
  const reopening = host.hidden && chart === 'docked';
  host.hidden = chart !== 'docked';
  if (reopening && currentRows.has(selected)) void graph?.update(selected, sequence + ':dock:' + presentation?.revision);
}
function setPane(key: 'info' | 'chart', open: boolean) {
  void window.flowgate.paneControl(key, open ? 'dock' : 'close').catch(message);
}
function reopenInfo(row: Row) {
  if (row.kind !== 'overview' && !paneState().info) setPane('info', true);
}
function paneControls(self?: 'info' | 'chart', summaryText = '▾') {
  const wrap = element('span', '', 'pane-controls-inner');
  const menu = element('details', '', 'desktop-menu pane-menu');
  const summary = element('summary', summaryText);
  summary.title = 'Window menu';
  summary.setAttribute(
    'aria-label',
    self ? paneList().find((p) => p.key === self)!.label + ' window menu' :
      summaryText === 'Window' ? 'Window menu' : 'Activity window menu',
  );
  const panel = element('div', '', 'menu-panel');
  panel.append(element('div', 'Panes', 'menu-heading'));
  for (const pane of paneList()) {
    const item = element('button', pane.label);
    item.dataset.pane = pane.key;
    item.setAttribute('role', 'menuitemcheckbox');
    item.onclick = () => {
      setPane(pane.key, presentation?.panes[pane.key] === 'detached' || !paneState()[pane.key]);
      menu.open = false;
    };
    panel.append(item);
  }
  if (self) {
    const undock = element('button', 'Undock');
    undock.dataset.undock = self;
    undock.onclick = () => {
      void window.flowgate.paneControl(self, 'undock').catch(message);
      menu.open = false;
    };
    panel.prepend(undock, element('hr'));
    const close = element('button', 'Close');
    close.onclick = () => {
      setPane(self, false);
      menu.open = false;
    };
    panel.append(element('hr'), close);
  }
  menu.append(summary, panel);
  wrap.append(menu);
  if (self) {
    const x = element('button', '✕', 'pane-close');
    x.title =
      'Close ' + paneList().find((p) => p.key === self)!.label + '';
    x.setAttribute('aria-label', x.title);
    x.onclick = () => setPane(self, false);
    wrap.append(x);
  }
  return wrap;
}
function updateFirewallStatus() {
  const status = document.getElementById('firewallMenuStatus');
  if (!status) return;
  const firewall = firewallPresentation(state?.control);
  updateUDPIndicators({ protection: !state?.control.connected
    ? 'Firewall status unconfirmed. The controller is disconnected.'
    : firewall.countdown === 'confirming expiry' ? 'Firewall status is being rechecked.'
    : 'Firewall: ' + (firewall.status === 'Both' ? 'active in both directions' :
       firewall.status === 'Incoming' ? 'active for incoming traffic' : firewall.status) + '.' });
  setLiveText(status, 'FW: ' + (firewall.countdown || firewall.status));
  status.title = firewall.detail;
  status.setAttribute('aria-label', 'Firewall: ' + (firewall.countdown || firewall.status));
  const health = document.getElementById('runtimeHealth');
  if (health) {
    const badge = runtimeBadge(!!state?.control.connected, state?.control.runtimeChecks);
    health.hidden = !badge;
    setLiveText(health, badge?.text || '');
    health.title = badge?.title || '';
  }
  const queue = document.getElementById('queueHealth');
  if (queue) {
    const warning = queueHealthWarning(!!state?.control.connected, state?.control.queueHealth);
    queue.hidden = !warning;
    setLiveText(queue, warning?.text || '');
    queue.title = warning?.tooltip ?? '';
  }
  const queueLive = document.getElementById('queueDiagnosticsLive');
  if (queueLive) {
    const summary = queueHealthNow(!!state?.control.connected, state?.control.queueHealth);
    if (queueLive.textContent !== summary) queueLive.textContent = summary;
  }

}
function onToolbarMenuPress(trigger: HTMLElement, open: () => void) {
  trigger.addEventListener('pointerdown', (event) => {
    if (event.pointerType !== 'mouse' || event.button !== 0) return;
    event.preventDefault();
    trigger.focus({ preventScroll: true });
    open();
  });
  trigger.addEventListener('click', (event) => {
    // The mouse press already acted. Keep the native summary click for
    // keyboard and touch.
    if (event.pointerType === 'mouse' && event.button === 0) event.preventDefault();
  });
}
function setupMainMenus(windowMenu: HTMLElement, units: HTMLSelectElement) {
  const toolbar = document.querySelector('.toolbar')!;
  const make = (id: string, title: string) => {
    const menu = element('details', '', 'desktop-menu');
    menu.id = id;
    menu.append(element('summary', title), element('div', '', 'menu-panel'));
    return menu;
  };
  const file = make('fileMenu', 'File'),
    help = make('helpMenu', 'Help');
  const quit = element('button', 'Quit FlowGate UI');
  const quitNote = element('p', 'Daemon protection keeps running if active.', 'menu-note');
  quitNote.id = 'quitUiNote';
  quit.setAttribute('aria-describedby', quitNote.id);
  quit.onclick = () => void window.flowgate.quit();
  file.lastElementChild!.append(quit, quitNote);
  const control = $<HTMLDetailsElement>('controlMenu'),
    monitoring = $<HTMLDetailsElement>('monitoringMenu'),
    settings = $<HTMLDetailsElement>('settingsMenu');
  const controlTitle = control.querySelector('summary')!;
  controlTitle.id = 'firewallMenuStatus';
  const sourceLabel = element('label', 'Activity display source', 'menu-control');
  sourceLabel.append($('activitySource'));
  sourceLabel.title = 'Choose which measurements Activity shows.';
  const unitsLabel = element('label', 'Units', 'menu-control');
  unitsLabel.append(units);
  settings.querySelector('.menu-panel')!.prepend(sourceLabel, unitsLabel);
  const about = element('button', 'About FlowGate');
  const dialog = element('dialog');
  dialog.id = 'aboutFlowGate';
  dialog.setAttribute('aria-labelledby', 'aboutTitle');
  const heading = element('h2', 'About FlowGate');
  heading.id = 'aboutTitle';
  const build = element('p', '', 'about-build');
  build.id = 'aboutBuild';
  dialog.append(
    heading,
    element('p', 'View network activity, manage per-app firewall rules, and review connection decisions.'),
    build,
  );
  const close = element('button', 'Close');
  close.onclick = () => dialog.close();
  dialog.append(close);
  document.body.append(dialog);
  about.onclick = () => {
    (help as HTMLDetailsElement).open = false;
    renderAboutBuild();
    dialog.showModal();
  };
  const icons = element('button', 'Icons and symbols');
  const iconGuide = createIconGuide(rowIcon, statusFamilyGlyph);
  icons.onclick = () => {
    (help as HTMLDetailsElement).open = false;
    iconGuide.showModal();
  };
  iconGuide.onclose = () => help.querySelector<HTMLElement>('summary')?.focus();
  help.lastElementChild!.append(icons, about);
  const windowPanel = windowMenu.querySelector('.menu-panel')!;
  const layout = element('label', 'Layout preset', 'menu-control');
  const presets = element('select');
  presets.id = 'layoutPreset';
  presets.setAttribute('aria-label', 'Window layout');
  const custom = new Option('Custom layout', '');
  custom.disabled = true;
  presets.add(custom);
  presets.add(new Option('Default with Chart', 'chart'));
  presets.add(new Option('Default', 'plain'));
  presets.add(new Option('Activity only', 'activity'));
  layout.append(presets);
  windowPanel.append(element('hr'), layout, element('hr'), element('div', 'Views', 'menu-heading'));
  for (const [label, id] of [
    ['Activity', 'activityTab'],
    ['Rule list', 'rulesTab'],
    ['Pending requests', 'requestsTab'],
    ['Decision log', 'decisionLogTab'],
    ['Observed usage', 'observedUsageTab'],
  ]) {
    const b = element('button', label);
    b.onclick = () => {
      $(id).click();
      const details = windowMenu.querySelector('details');
      if (details) details.open = false;
    };
    windowPanel.append(b);
  }
  $('controlStatus').before(file, settings, windowMenu, help, control, monitoring);
  for (const menu of [file, settings, windowMenu.querySelector('details')!, help, control, monitoring]) {
    onToolbarMenuPress(menu.querySelector('summary')!, () => { menu.open = !menu.open; });
  }
  // Keep the two status menus adjacent and let advisories yield space.
  const health = element('span', '', 'runtime-health');
  health.id = 'runtimeHealth';
  health.hidden = true;
  health.setAttribute('role', 'status');
  monitoring.after(health);
  const queue = element('button', '', 'runtime-health queue-health');
  queue.id = 'queueHealth';
  queue.hidden = true;
  queue.type = 'button';
  queue.setAttribute('aria-haspopup', 'dialog');
  health.after(queue);
  const queueDialog = element('dialog');
  queueDialog.id = 'queueDiagnostics';
  const queueTitle = element('h2', 'Queue diagnostics');
  queueTitle.id = 'queueDiagnosticsTitle';
  queueDialog.setAttribute('aria-labelledby', queueTitle.id);
  const queueDetails = element('div', '', 'queue-diagnostics-details');
  queueDetails.tabIndex = 0;
  queueDetails.setAttribute('role', 'region');
  queueDetails.setAttribute('aria-label', 'Queue snapshot');
  const queueLive = element('p');
  queueLive.id = 'queueDiagnosticsLive';
  queueLive.setAttribute('role', 'status');
  const closeQueue = element('button', 'Close');
  closeQueue.onclick = () => queueDialog.close();
  queueDialog.append(queueTitle, queueLive, queueDetails, closeQueue);
  document.body.append(queueDialog);
  queueDialog.onclose = () => (queue.hidden ? $('extendedBadge') : queue).focus();
  queue.onclick = () => {
    const warning = queueHealthWarning(!!state?.control.connected, state?.control.queueHealth);
    if (!warning) return;
    queueDetails.textContent = warning.title;
    queueDialog.showModal();
    queueDetails.scrollTop = 0;
  };
  updateFirewallStatus();
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    const open = [...toolbar.querySelectorAll<HTMLDetailsElement>('.desktop-menu[open]')];
    if (!open.length) return;
    for (const menu of open) menu.open = false;
    open[0].querySelector<HTMLElement>('summary')?.focus();
  });
  for (const menu of toolbar.querySelectorAll<HTMLDetailsElement>('.desktop-menu'))
    menu.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && menu.open) {
        e.stopPropagation();
        menu.open = false;
        menu.querySelector<HTMLElement>('summary')?.focus();
      }
    });
}
function displayMetric(s: ReturnType<typeof sum>, rate = false) {
  return s.mixed
    ? 'Mixed sources'
    : displayAmount(s.value, rate, displayUnit) + (s.value !== undefined && s.partial ? ' *' : '');
}
function setupPaneControls() {
  $('infoPaneControls').append(paneControls('info'));
  $('tabsPaneControls').append(paneControls());
  // Toolbar "Window" menu (reference: Window menu lists dockable windows).
  const windowMenu = paneControls(undefined, 'Window');
  windowMenu.classList.add('toolbar-window-menu');
  (document.getElementById('controlMenu') || document.querySelector('.brand'))!.after(windowMenu);
  // Display units never change the chosen accounting source or numeric sorting.
  const units = element('select');
  units.id = 'displayUnits';
  units.setAttribute('aria-label', 'Display units');
  units.title = 'Display bytes or bits using decimal units.';
  for (const value of DISPLAY_UNITS) units.add(new Option(value, value));
  const applyUnit = (value: DisplayUnit) => {
    displayUnit = value;
    units.value = value;
    graph?.setUnit(value);
    if (state) updateObservedUsage(state, value);
    if (state) renderTree();
  };
  units.onchange = () => {
    if (!isDisplayUnit(units.value)) return;
    applyUnit(units.value);
    void window.flowgate.paneUpdate({ unit: displayUnit }).catch(message);
  };
  void window.flowgate
    .preferences()
    .then((p) => applyUnit(isDisplayUnit(p.displayUnit) ? p.displayUnit : 'autoByte'));
  setupMainMenus(windowMenu, units);
  $<HTMLSelectElement>('layoutPreset').onchange = () => {
    const v = $<HTMLSelectElement>('layoutPreset').value;
    void window.flowgate.paneControl('info', v === 'activity' ? 'close' : 'dock');
    void window.flowgate.paneControl('chart', v === 'chart' ? 'dock' : 'close');
  };
  const chartHead = document.querySelector('#trafficGraph .graph-heading');
  if (chartHead) {
    const c = element('span', '', 'pane-controls');
    const controls = paneControls('chart');
    // Chart source / window options live in the chart's ▾ menu (reference header has no selects).
    const panel = controls.querySelector('.menu-panel')!;
    for (const [id, heading] of [
      ['graphSource', 'Source'],
      ['graphWindow', 'Window'],
    ]) {
      const select = document.getElementById(id) as HTMLSelectElement;
      panel.append(element('hr'), element('div', heading, 'menu-heading'));
      for (const option of Array.from(select.options)) {
        const item = element('button', option.textContent || '');
        item.setAttribute('role', 'menuitemradio');
        const sync = () => item.setAttribute('aria-checked', String(select.value === option.value));
        sync();
        select.addEventListener('change', sync);
        item.onclick = () => {
          select.value = option.value;
          select.dispatchEvent(new Event('change'));
          (controls.querySelector('details') as HTMLDetailsElement).open = false;
        };
        panel.append(item);
      }
    }
    c.append(controls);
    chartHead.append(c);
  }
  $('rateMode').onclick = () => {
    const was = rateKeys();
    rateMode = rateMode === 'rate' ? 'total' : 'rate';
    if (was.includes(sort as Metric)) sort = rateKeys()[was.indexOf(sort as Metric)];
    applyRateMode();
    renderTree();
  };
  $('columnPreset').onchange = applyColumnPreset;
  $('refreshNow').onclick = () => void window.flowgate.snapshot().then(consume);
  applyRateMode();
  applyColumnPreset();
  document.addEventListener('pointerdown', (event) => {
    for (const menu of document.querySelectorAll<HTMLDetailsElement>('.pane-menu[open]'))
      if (!menu.contains(event.target as Node)) menu.open = false;
  });
  applyPanes();
}
const renderedRows = new Map<
  string,
  { signature: string; binding: string; presentation: string; policyRevision: number; node: HTMLTableRowElement }
>();
let treePolicyRevision = 0;
let treeDirty = false;
function renderTree(refresh = false) {
  // Keep the model, footer and open reviews current on other tabs. Only the
  // hidden table can wait, and callers expect its rows as soon as the tab opens.
  treeDirty = tab !== 'activity' && !!state?.observation.activity;
  if (treeDirty) return;
  if (lastSeen) {
    visible = [];
    if (!renderedRows.size) return;
    renderedRows.clear();
    // Text only. A last-seen label cannot be a rule target or a live rate.
    $('rows').replaceChildren(...lastSeen.map(({ label, depth }) => {
      const row = element('tr');
      const name = element('td', label, `name depth-${depth}`);
      name.colSpan = $('headers').childElementCount;
      row.append(name);
      return row;
    }));
    return;
  }
  for (const th of document.querySelectorAll<HTMLElement>('#headers th:not(.col-filler)')) {
    const key = th.className.replace('col-', '');
    const actual =
      key === 'download_bps' ? rateKeys()[0] : key === 'upload_bps' ? rateKeys()[1] : key;
    th.setAttribute(
      'aria-sort',
      actual === sort ? (descending ? 'descending' : 'ascending') : 'none',
    );
  }
  const focused = document.activeElement as HTMLElement;
  const focusedPolicy = focused?.classList.contains('policy-cell') ? focused.dataset.direction : undefined;
  const body = $('rows');
  const scroller = $('tree').parentElement!;
  const now = performance.now();
  const projection = display.project(roots, now);
  clearTimeout(expiryTimer);
  const next = Math.min(projection.next, state.observation.activity ? selection.deadline : Infinity);
  if (Number.isFinite(next))
    expiryTimer = setTimeout(() => {
      if (performance.now() >= selection.deadline) buildTree();
      else renderTree(true);
    }, Math.ceil(next - now));
  const orderKey = JSON.stringify([sort, descending, measurementSource, state.observation.context,
    state.observation.generation, $<HTMLInputElement>('search').value, $<HTMLSelectElement>('filter').value]);
  const inspecting = scroller.matches(':hover') || focused === $('tree') ||
    body.contains(focused) || now - scrolledAt < 1500;
  const hold = inspecting && orderKey === sortContext &&
    ['download_bps', 'upload_bps', 'downloaded', 'uploaded', 'count'].includes(sort);
  const flat = flatten(projection.roots, expanded, sort, descending, measurementSource, hold ? displayOrder : undefined);
  const live = currentRows;
  visible = flat.filter(v => !projection.retained.has(v.row.id)).map(v => ({ ...v, row: live.get(v.row.id)! }));
  const preserve = refresh && inspecting && orderKey === sortContext && scroller.scrollTop > 0;
  const scroll = preserve ? scroller.scrollTop : 0;
  const first = body.firstElementChild as HTMLElement | null;
  const height = preserve && first ? first.getBoundingClientRect().height : 0;
  const oldOrder = displayOrder;
  sortContext = orderKey;
  displayOrder = new Map(flat.map(({row}, i) => [row.id, i]));
  // When several labels expire together, anchor the first surviving row.
  let anchor: string | undefined;
  if (height) for (let i = Math.floor(scroll / height); i < body.children.length; i++) {
    const id = (body.children[i] as HTMLElement).dataset.id;
    if (id && displayOrder.has(id)) { anchor = id; break; }
  }
  const oldRank = anchor ? oldOrder.get(anchor) : undefined;
  const focusRow = focused?.closest('tr') as HTMLTableRowElement | null;
  const focusedId = focusRow?.dataset.id;
  const ordered: HTMLTableRowElement[] = [];
  const liveIds = new Set<string>();
  for (const { row, depth, branches } of flat) {
    if (liveIds.has(row.id)) continue;
    liveIds.add(row.id);
    const cached = renderedRows.get(row.id);
    if (projection.retained.has(row.id)) {
      const status = state.observation.activity?.complete ? 'No longer listed' : 'Not observed';
      const signature = JSON.stringify(['retained', depth, row.label, status]);
      if (cached?.signature === signature) {
        if (cached.node.getAttribute('aria-selected') !== String(selected === row.id))
          cached.node.setAttribute('aria-selected', String(selected === row.id));
        ordered.push(cached.node);
        continue;
      }
      const node = element('tr');
      node.dataset.id = row.id;
      node.dataset.retained = '';
      node.setAttribute('aria-disabled', 'true');
      node.setAttribute('aria-selected', String(selected === row.id));
      node.setAttribute('aria-level', String(depth + 1));
      const name = element('td', '', 'name depth-' + depth);
      name.colSpan = $('headers').childElementCount;
      name.append(element('span', row.label, 'row-name-text'), element('span', ' · ' + status, 'row-inactive-note'));
      node.append(name);
      replaceKeyedRow(cached?.node, node);
      renderedRows.set(row.id, { signature, binding: '', presentation: '', policyRevision: -1, node });
      ordered.push(node);
      continue;
    }
    const r = live.get(row.id)!;
    const binding = rowStructure(r, depth, false, expanded.has(r.id));
    // Descendant turnover invalidates policy inputs, not the identity of
    // the parent row. Refresh controls independently of the row shell.
    const rowSignature = !r.inactive && ['application','process','overview','launch','program'].includes(r.kind)
      ? JSON.stringify([r.kind, r.parent, depth, r.label, r.presentationLabel, r.identityNote,
          r.applicationZone, r.pid, r.process, r.runtimeApplication?.application, r.displayApplication,
          r.program, r.requestEvent?.id, r.requestEvent?.state,
          expanded.has(r.id), !!row.children.length])
      : binding;
    const rateValues = rateKeys().map((key) => sum(r.rows, key, measurementSource));
    const totalValues = (['downloaded', 'uploaded'] as Metric[]).map((key) =>
      sum(r.rows, key, measurementSource),
    );
    const cellPresentation = JSON.stringify([
      measurementSource,
      displayUnit,
      rateMode,
      rateValues,
      totalValues,
    ]);
    if (cached?.signature === rowSignature) {
      // A click can have changed the DOM since this signature was produced.
      const active = String(selected === r.id);
      if (cached.node.getAttribute('aria-selected') !== active)
        cached.node.setAttribute('aria-selected', active);
      if (cached.presentation !== cellPresentation) {
        for (const [index, key] of rateKeys().entries()) {
          const value = rateValues[index],
            cell = cached.node.cells[index + 1];
          const className =
            'numeric ' +
            (value.value && value.value > 0 ? (key.startsWith('download') ? 'down' : 'up') : '');
          if (cell.className !== className) cell.className = className;
          const text = displayMetric(value, rateMode === 'rate'),
            span = cell.querySelector('.rate-value')!;
          setLiveText(span, text);
          cell.title = `${measurementSource.toUpperCase()} · ${value.known}/${value.count} measured sockets${value.mixed ? ' · incompatible measurement sources' : ''}`;
        }
        for (const [index, key] of (['downloaded', 'uploaded'] as Metric[]).entries()) {
          const cell = cached.node.cells[index + 6],
            text = displayMetric(totalValues[index]);
          setLiveText(cell, text);
        }
        cached.presentation = cellPresentation;
      }
      setLiveText(cached.node.cells[4], r.applicationZone ? '—' : String(r.rows.length));
      const guides = cached.node.querySelector('.tree-guides');
      if (guides) branches.forEach((continues, i) => {
        const name = i === branches.length - 1 ? (continues ? 'tree-junction' : 'tree-elbow') : (continues ? 'tree-trunk' : '');
        if (guides.children[i].className !== name) guides.children[i].className = name;
      });
      if (cached.policyRevision !== treePolicyRevision || cached.binding !== binding) {
        const policy = statusStrip(r),
          previous = cached.node.querySelector('.rule-status')!;
        // Keep unchanged controls/focus. Handlers capture only the stable row ID;
        // current row identity is resolved by renderInfo and the main rule service.
        if (previous.innerHTML !== policy.innerHTML) previous.replaceWith(policy);
        cached.policyRevision = treePolicyRevision;
        cached.binding = binding;
      }
      const status=cached.node.querySelector<HTMLElement>('.connection-status-slot');
      if (status) {
        updateConnectionStatus(status, r);
        if (!r.inactive && cached.node.title !== status.title) cached.node.title = status.title;
      }
      ordered.push(cached.node);
      continue;
    }
    const tr = element('tr');
    tr.dataset.id = r.id;
    if (r.inactive) {
      tr.classList.add('inactive-app');
      tr.title = `${state.observation.activity?.complete ? 'Not running' : 'Not observed'} · ${r.inactive.rules} stored rule${r.inactive.rules === 1 ? '' : 's'}${r.inactive.earlierVersion ? ' · earlier version of a running program' : ''}\n${r.inactive.executable}`;
    }
    tr.setAttribute('aria-level', String(depth + 1));
    tr.setAttribute('aria-selected', String(selected === r.id));
    if (row.children.length) tr.setAttribute('aria-expanded', String(expanded.has(r.id)));
    const selectTreeRow = () => {
      selected = selectKeyedRow(renderedRows, selected, r.id);
      renderInfo();
      reopenInfo(r);
      $('tree').focus();
    };
    tr.tabIndex = -1;
    tr.onclick = selectTreeRow;
    tr.onkeydown = (event) => {
      if (event.target !== tr || (event.key !== 'Enter' && event.key !== ' ')) return;
      event.preventDefault();
      selectTreeRow();
    };
    tr.ondblclick = (event) => {
      if ((event.target as HTMLElement).closest('button,input,select')) return;
      if (row.children.length) {
        if (expanded.has(r.id)) expanded.delete(r.id);
        else expanded.add(r.id);
        renderTree();
        renderInfo();
      } else void window.flowgate.paneControl('info', 'open').catch(message);
    };
    const name = element('td');
    name.className = `name depth-${depth}`;
    if (branches.length) {
      const guides = element('span', '', 'tree-guides');
      guides.setAttribute('aria-hidden', 'true');
      branches.forEach((continues, level) => {
        const guide = element('span');
        guide.className = level === branches.length - 1
          ? (continues ? 'tree-junction' : 'tree-elbow')
          : (continues ? 'tree-trunk' : '');
        guides.append(guide);
      });
      name.append(guides);
    }
    const toggle = element(
      'button',
      row.children.length ? (expanded.has(r.id) ? '◢' : '▷') : '',
      'disclosure',
    );
    toggle.tabIndex = -1;
    toggle.setAttribute('aria-label', (expanded.has(r.id) ? 'Collapse ' : 'Expand ') + r.label);
    toggle.disabled = !row.children.length;
    toggle.onclick = (e) => {
      e.stopPropagation();
      if (expanded.has(r.id)) {
        expanded.delete(r.id);
        const current = allRows(roots).find((v) => v.id === r.id) || r;
        if (allRows([current]).some((v) => v.id === selected)) selected = r.id;
      } else expanded.add(r.id);
      renderTree();
      renderInfo();
    };
    const inactiveApp = r.inactive && {
      key: r.inactive.key,
      revision: r.inactive.revision,
      name: r.label,
      executable: r.inactive.executable,
    };
    const displayApp = r.runtimeApplication?.application || r.process?.application || r.displayApplication || inactiveApp;
    const displayKey =
      displayApp && JSON.stringify([displayApp.key, displayApp.revision, displayApp.executable]);
    let rowLabel =
      r.presentationLabel ? r.presentationLabel : r.applicationZone ? r.label : r.kind === 'application' && displayKey ? appNames.get(displayKey) || r.label : r.label;
    const zone = r.applicationZone?.zone ??
      (r.kind === 'network' ? r.id === 'network:local' ? 'local' : 'internet' : undefined);
    let icon: HTMLElement = zone ? element('span', '', 'application-icon') : installedIcon(
      r.kind === 'application' || r.kind === 'process' ? r.displayApplication || inactiveApp || rowApplication(r)
        : r.kind === 'program' ? r.children.map(c => c.process?.application || c.displayApplication || (c.inactive && {key:c.inactive.key, revision:c.inactive.revision, executable:c.inactive.executable, name:c.label})).find(Boolean) || undefined : undefined,
      r.kind,
    );
    if (zone) {
      icon.append(rowIcon(zone));
      if (r.applicationZone) icon.title = 'Application + ' + zoneLabel(zone) + ' filter';
    }
    if (r.socket) {
      const direction = initiationPresentation(r.socket);
      icon = element('span', direction.glyph, 'connection-direction ' + direction.className);
      icon.title = direction.hover;
      icon.setAttribute('role', 'img');
      icon.setAttribute('aria-label', direction.label);
      if (direction.state === 'listening') rowLabel = r.socket.socket.local;
      if (direction.state === 'unconnected') rowLabel = r.socket.socket.local;
    }
    // Every row uses the identical slot. Hover explains the observation;
    // clicking also opens the persistent Info panel.
    const clickable=r.kind==='application'&&!r.applicationZone;
    const led=element(clickable?'button':'span','','connection-status-slot');
    if(clickable) {
      (led as HTMLButtonElement).type='button';
      led.onclick=(event)=>{
        event.stopPropagation();
        selected = selectKeyedRow(renderedRows, selected, r.id);
        renderInfo();void window.flowgate.paneControl('info','open').catch(message);
      };
    } else led.setAttribute('aria-hidden','true');
    updateConnectionStatus(led,r);
    if(!r.inactive) tr.title=led.title;
    const textLabel = element('span', rowLabel, 'row-name-text');
    if (r.kind === 'application' && displayKey && !r.applicationZone) textLabel.dataset.displayKey = displayKey;
    name.append(led, toggle, icon, textLabel);
    if (r.identityNote) name.append(element('span', ' · ' + r.identityNote, 'row-inactive-note'));
    if (r.requestEvent && !r.process && !r.inactive && !r.rows.length)
      name.append(element('span', awaiting(r.requestEvent) ? ' · awaiting permission' : ' · recent request, no observed socket', 'row-inactive-note'));
    if (r.inactive && (r.inactive.earlierVersion || r.inactive.where))
      name.append(
        element(
          'span',
          (r.inactive.earlierVersion ? ' · earlier version' : '') +
            (r.inactive.where ? ' · ' + r.inactive.where : ''),
          'row-inactive-note',
        ),
      );
    name.title = r.process?.executable || r.inactive?.executable || r.socket?.socket.remote || r.label;
    tr.append(name);
    for (const key of rateKeys()) {
      const s = sum(r.rows, key, measurementSource);
      const td = element(
        'td',
        displayMetric(s, rateMode === 'rate'),
        'numeric ' + (s.value && s.value > 0 ? (key.startsWith('download') ? 'down' : 'up') : ''),
      );
      const rateText = td.textContent || '';
      td.replaceChildren(element('span', rateText, 'rate-value'));
      td.title = `${measurementSource.toUpperCase()} · ${s.known}/${s.count} measured sockets${s.mixed ? ' · incompatible measurement sources' : ''}`;
      tr.append(td);
    }
    tr.append(statusStrip(r));
    tr.append(
      element('td', r.applicationZone?'—':String(r.rows.length), 'numeric'),
      element('td', r.pid === undefined ? '' : String(r.pid), 'numeric'),
    );
    for (const key of ['downloaded', 'uploaded'] as Metric[])
      tr.append(element('td', displayMetric(sum(r.rows, key, measurementSource)), 'numeric'));
    for (const value of [
      r.socket?.socket.protocol,
      r.socket?.socket.local,
      r.socket?.socket.remote,
      r.socket?.state,
    ]) {
      const td = element('td', value ?? '');
      td.title = value ?? '';
      tr.append(td);
    }
    const filler = element('td', '', 'filler');
    // The blank area still selects the row, but must not inherit its tooltip.
    filler.title = '';
    filler.setAttribute('aria-hidden', 'true');
    tr.append(filler);
    // Replace the old keyed node in place before ordering. Leaving it in tbody
    // shifts every following sibling and turns one selection change into N moves.
    replaceKeyedRow(cached?.node, tr);
    renderedRows.set(r.id, {
      signature: rowSignature, binding,
      presentation: cellPresentation,
      policyRevision: treePolicyRevision,
      node: tr,
    });
    ordered.push(tr);
  }
  for (const [id, cached] of renderedRows)
    if (!liveIds.has(id)) {
      cached.node.remove();
      renderedRows.delete(id);
    }
  for (let i = 0; i < ordered.length; i++)
    if (body.children[i] !== ordered[i]) body.insertBefore(ordered[i], body.children[i] || null);
  while (body.children.length > ordered.length) body.lastElementChild!.remove();
  if (anchor && oldRank !== undefined) {
    const rank = displayOrder.get(anchor);
    if (rank !== undefined && rank !== oldRank) scroller.scrollTop = scroll + (rank - oldRank) * height;
  }
  if (focusedId && focused.isConnected && document.activeElement !== focused)
    focused.focus({ preventScroll: true });
  if (focusedId && !focused.isConnected && document.activeElement === document.body)
    $('tree').focus({ preventScroll: true });
  if (state?.observation.activity && recoveryScroll !== undefined) {
    $('tree').parentElement!.scrollTop = recoveryScroll;
    recoveryScroll = undefined;
  }
  // A refreshed status strip can keep focus within its original row.
  // Never transfer a held key into a new process that reused the row ID.
  if (focusedPolicy && focusRow?.isConnected)
    focusRow.querySelector<HTMLButtonElement>(`.policy-cell[data-direction="${focusedPolicy}"]`)
      ?.focus({ preventScroll: true });
  for (const th of Array.from($('headers').children)) {
    const key = th.className.slice(4);
    const held = key === sort && hold;
    th.toggleAttribute('data-held', held);
    th.setAttribute('aria-sort', held ? 'other' : key === sort ? (descending ? 'descending' : 'ascending') : 'none');
    const button = th.querySelector('button');
    if (button) {
      if (held) {
        button.title = 'Order held while inspecting Activity. Values are live.';
        button.setAttribute('aria-description', button.title);
      } else {
        button.removeAttribute('title');
        button.removeAttribute('aria-description');
      }
    }
  }
}
function renderInfo() {
  const resolved = selection.resolve(selected, currentRows, state.observation.activity, performance.now());
  if (selected !== resolved) selected = selectKeyedRow(renderedRows, selected, resolved);
  syncSelection();
  const r = currentRows.get(selected);
  if (r) void graph?.update(selected, sequence);
  else graph?.clear();
  const info = element('dl');
  const commit = () => updateInspector(info, JSON.stringify([selected, state.control.generation]));
  if (r || !Number.isFinite(selection.deadline)) selectedLabel = r?.label;
  $('activityDetails').hidden = r ? r.kind === 'overview' : !selectedLabel;
  activityPolicy?.update(r, state);
  renderTemporary($('appTemporaryRows'), state, decisionNow(), r ?? null);
  renderSessions($('appSessionRows'), state, r ?? null);
  setLiveText($('infoProperties'),
    r?.kind === 'socket'
      ? 'Connection properties'
      : r?.kind === 'process'
        ? 'Process properties'
        : r?.kind === 'application'
          ? 'Application properties'
          : r?.kind === 'launch'
            ? 'Launch properties'
            : selectedLabel && !r ? 'Last observation' : 'Overview');
  const selectedApp = r?.runtimeApplication?.application || r?.process?.application || r?.displayApplication;
  const rawPath = r?.runtimeApplication?.application.executable || r?.process?.executable || r?.displayApplication?.executable || '';
  const pathText = selectedApp?.display_executable || rawPath.replace(/ \(deleted\)$/, '');
  if ($('selectedExecutable').textContent !== pathText)
    $('selectedExecutable').textContent = pathText;
  $('selectedExecutable').title =
    rawPath +
    (rawPath.endsWith(' (deleted)')
      ? ' · Running the original executable identity.'
      : '');
  $('selectedExecutable').hidden = !pathText;
  const selectedName = $('selectedName');
  const application = r?.process?.application || r?.inactive;
  const installedName = application && appNames.get(JSON.stringify([
    application.key, application.revision, application.executable,
  ]));
  const applicationName = r?.process
    ? installedName || r.process.application.display_name || r.process.application.name.replace(/ \(deleted\)$/, '')
    : r?.presentationLabel || installedName || r?.label || '';
  if (selectedName.dataset.identity !== (r?.id || '') || selectedName.dataset.label !== (r?.label || '') || selectedName.dataset.appName !== applicationName) {
    selectedName.dataset.identity = r?.id || '';
    selectedName.dataset.appName = applicationName;
    // The chart legend follows the selected tree row.
    selectedName.dataset.label = r?.label || '';
    selectedName.replaceChildren(
      ...(r ? [installedIcon(r.displayApplication || rowApplication(r), r.kind)] : []),
      document.createTextNode(
        !r
          ? 'FlowGate Activity'
          : r.kind === 'application'
            ? (r.applicationZone ? r.label : applicationName)
            : r.kind === 'launch'
              ? 'Game launch'
              : r.kind === 'process'
              ? `Process ${r.pid ?? ''}`.trim()
              : r.kind === 'socket'
                ? 'Connection'
                : r.kind === 'unidentified'
                  ? 'Unidentified'
                  : r.label,
      ),
    );
  }
  if (!r && !state.observation.connected) {
    field(info, 'Activity', state.observation.message);
    commit();
    return;
  }
  if (!r) {
    if (selectedLabel) field(info, 'Last seen', selectedLabel);
    field(
      info,
      'Selection',
      !state.observation.activity ? state.observation.message
        : !state.observation.activity.complete ? 'Not in this partial list. The item may still be active.'
        : selected
        ? 'No longer listed. Actions unavailable.'
        : 'Select an application, process or connection.',
    );
    commit();
    return;
  }
  if (r.kind === 'network') {
    field(info, 'Network', r.label);
    const config = state.control.networkZones;
    field(info, 'Target', 'All programs · configured ' + r.label + ' policy zone');
    field(
      info,
      'Coverage',
      config
        ? 'Traffic totals unavailable; UDP socket totals may span peers.'
        : NETWORK_UNAVAILABLE,
    );
    if (config) {
      field(info, 'Definition', config.model);
      field(
        info,
        'Prefixes',
        (r.id === 'network:local' ? config.local_prefixes : config.internet_prefixes).join(', ') ||
          'No configured prefixes',
      );
    }

    commit();
    return;
  }
  if (r.kind === 'inactive-group') {
    field(info, 'Programs', String(r.children.length));
    field(info, 'Status', 'Saved programs without a currently observed running instance. Expand to view or edit their individual rules.');
    commit();
    return;
  }
  if (r.kind === 'program') {
    field(info, 'Program', r.label);
    field(info, 'Executable', r.program?.executable || '');
    field(info, 'Accounts and identities', r.children.map(c => c.presentationLabel || c.label).join('\n'));
    field(info, 'Permissions', 'Expand this program to edit each account separately. This group does not grant or combine permissions.');
    commit();
    return;
  }
  if (r.kind === 'launch') {
    const prov = r.children.find((c) => c.process?.provenance)?.process?.provenance;
    field(info, 'Game', r.label);
    if (prov?.launch?.game) field(info, 'Executable', prov.launch.game.executable);
    if (prov?.launch)
      field(
        info,
        'Launch',
        `${prov.launch.kind} · ${prov.launch.launcher_name} PID ${prov.launch.launcher_pid}${prov.launch.runtime ? ' · ' + prov.launch.runtime : ''}`,
      );
    if (prov?.launch?.prefix) field(info, 'Prefix', prov.launch.prefix);
    field(info, 'Processes', r.children.map((c) => c.label).join('\n'));
    field(
      info,
      'Observation only',
      'Grouped by verified launch provenance (unbroken parent chain). Not a firewall target: each process keeps its own application identity and rules.',
    );
    commit();
    return;
  }
  if (r.kind === 'overview') {
    field(
      info,
      'Scope',
      state.observation.permissions?.observation_scope === 'machine'
        ? 'Machine · current network namespace'
        : 'Visible sockets · current network namespace',
    );
    // Nested (launched-by) applications are applications too.
    field(info, 'Applications', String(allRows(r.children).filter((c) => c.kind === 'application').length));
    field(info, 'Sockets', String(r.rows.length));
    const evidence = state.observation.activity?.tcp_initiation;
    field(
      info,
      'TCP initiation',
      evidence
        ? evidence.state + ' · ' + evidence.reason
        : 'Snapshot evidence only; established direction may be unknown.',
    );
    field(
      info,
      'Measurement',
      'TCP transport payload and UDP API-reported payload are shown separately. Socket sums include local perspectives; they are not deduplicated internet usage.',
    );
    field(
      info,
      'Coverage',
      state.observation.activity?.complete ? 'Complete visible census' : 'Partial visibility',
    );
    commit();
    return;
  }
  if(r.applicationZone){
    const status=ruleStatus(r,state);
    field(info,'Name',r.label);
    field(info,'Scope',`${zoneLabel(r.applicationZone.zone)} · ${r.applicationZone.model==='automatic-peer-v1'?'automatic':'legacy configured prefixes'}`);
    field(info,'Target',`${r.process?.application.display_name||r.process?.application.name||r.inactive?.executable||r.applicationZone.parentLabel} · application/revision/user, not all programs`);
    field(info,'Rules',[...status.incoming,...status.outgoing].map(x=>ruleDescription(x,status.now)).join('\n')||'No own rule in this zone. Parent/application and global policies may still apply.');
    field(info,'Edit','Use this row’s In or Out control. Multiple rules are listed separately; parent Any-network rules are not edited here.');
    field(info,'Measurement','Zone-attributed traffic intervals are not supplied by the backend; no lifetime totals are relabelled.');
    field(info,'Enforcement',firewallPresentation(state.control).label);
    commit();return;
  }
  if(r.kind==='application'&&!r.applicationZone&&r.process) {
    if (r.process.application.executable && r.process.application.executable !== r.process.executable)
      field(info, 'Running application', r.process.application.executable);
    field(info,'Observed processes',r.children.filter(c=>c.kind==='process'&&c.process).map(c=>`PID ${c.process!.pid} · start ${c.process!.start_ticks}`).join('\n')||`PID ${r.process.pid} · start ${r.process.start_ticks}`);
    if(!r.rows.length) field(info,'Connections','No socket is currently attributed to this application. Its process identity and saved rules are still available; no traffic ownership is inferred.');
  }
  if(r.kind==='application'&&!r.applicationZone) {
    const details=appFastPathDetails(r.rows);
    field(info,'Fast path',details?.title||'No UDP fast-path evidence for this application. The dot describes an observed connected peer, not permission or delivery.');
  }
  if (r.checkedHolder) {
    const h = r.checkedHolder;
    field(info, 'Rechecked holder', h.executable);
    field(info, 'Process', 'PID ' + h.pid + ' · start ' + h.start_ticks + ' · ' + accountLabel(h.uid));
    field(info, 'Visibility', 'This process still held the socket when rechecked. Other holders may exist. This observation cannot grant permissions.');
  }
  if (r.sharedExecutable) {
    field(info, 'Shared executable', r.sharedExecutable);
    field(info, 'Ownership', 'The same executable holds this socket under multiple accounts. Each account keeps its own rules.');
    const accounts = r.rows.flatMap(s => s.owners.map(id => state.observation.activity?.processes[id]?.uid));
    field(info, 'Accounts', [...new Set(accounts)].map(accountLabel).join(', '));
  }
  if (r.wineOpening) {
    const o = r.wineOpening;
    field(info, 'At connection open', o.corroborated ? 'Wine and Linux identified this program.' : 'Wine reported this program for the opening connection.');
    field(info, 'Current ownership', 'Unverified. This label cannot grant permissions.');
    field(info, 'Program', o.executable);
    field(info, 'Wine prefix', o.prefix);
    field(info, 'Windows process', 'PID ' + o.pid + ' · creation ' + o.creation_time);
    field(info, 'User', accountLabel(o.uid));
    if (r.socket) field(info, 'Observed at', o.observed_at);
  }
  if (r.runtimeApplication) {
    const a=r.runtimeApplication;
    for (const [label, value] of activityRuntimeFields(r, state.observation.activity?.processes))
      field(info, label, value);
    field(info,'Rule identity',`${a.application.key} · revision ${a.application.revision} · ${accountLabel(a.uid)}`);
  }
  if (r.requestEvent) {
    const e=r.requestEvent;
    field(info, 'Last request', `${e.state} · ${e.flow.direction} ${e.flow.protocol} · ${e.flow.remote}`);
    if (e.reason) field(info, 'Request reason', e.reason);
    if (e.attribution.reason_code)
      field(info, 'Recorded attribution category', `${attributionReasonLabel(e.attribution.reason_code)} (${e.attribution.reason_code})`);
    field(info, 'Recorded executable', e.attribution.application?.executable || 'Unknown');
    if (e.attribution.runtime_table) {
      for (const [label, value] of runtimeFields(e.attribution.runtime_table))
        field(info, 'Recorded ' + label, value);
      field(info, 'Recorded Wine prefix', e.attribution.runtime_table.prefix);
    }
    if (e.wine_process_session === 'unsupported' && e.wine_process_session_reason)
      field(info, 'Windows process permission at request', e.wine_process_session_reason);
    else if (e.wine_process_session !== 'process' && e.process_session === 'unsupported' && e.process_session_reason)
      field(info, 'Process permission at request', e.process_session_reason);
    field(info, 'Recorded caller', e.attribution.owners.map(p => `${linuxHolder(p, e.attribution.runtime_table)} · ${p.provenance?.invocation?.path || p.provenance?.parent?.invocation?.path || p.provenance?.parent?.executable || 'caller unavailable'}`).join('\n'));
    field(info, 'Request history', 'Request evidence retained by the daemon; absence of a current socket does not establish that the process exited.');
    if (awaiting(e) || requestRuleAvailable(e, state.control.capabilities)) {
      const review=element('button', awaiting(e) ? 'Review pending request' : 'Create rule for future connections');
      review.onclick=()=>{selectRequest(e.id); $('requestsTab').click(); udpPanel?.ordinary(); renderRequests();};
      info.append(review);
    }
  }
  if (r.displayApplication && !r.requestEvent) {
    field(info, 'Display application', r.displayApplication.executable);
    field(
      info,
      'Observation only',
      'Common application of shared holders. Not a firewall permission target.',
    );
  }
  if (r.kind === 'process') field(info, 'Name', applicationName);
  if (r.inactive) {
    // Not running: only its stored rules are known; nothing is observed or verified now.
    field(info, 'State', 'Not currently observed · listed because stored rules name this application');
    if (r.inactive.followsUpdates)
      field(info, 'Version', 'Rules follow updates of this program: same verified executable path, user and prefix; any revision. Newest recorded revision is shown below.');
    else if (r.inactive.earlierVersion)
      field(info, 'Version', 'Earlier version (the executable changed since these rules were made); they do not apply to the current file');
    field(info, 'Executable', r.inactive.executable);
    if (r.inactive.invocations?.length) {
      field(info, 'Recorded scripts', r.inactive.invocations.join('\n'));
      field(info, 'Permission scope', 'These rules match the interpreter executable, not only the named script. Script context was recorded when the rule was created.');
    }
    field(info, 'User', accountLabel(r.inactive.uid));
    field(info, 'Identity', `${r.inactive.key}\nRevision: ${r.inactive.revision}`);
    const callers = applicationCallers.forApplication(r.inactive.key,r.inactive.revision,r.inactive.uid);
    const nodeRuntime = /^(node|nodejs)$/.test(r.inactive.executable.split('/').pop()||'');
    if(callers.length){
      field(info,'Recorded callers',callers.map(c=>`${c.name} · ${new Date(c.captured).toLocaleString()}`).join('\n'));
      field(info,'Caller evidence','Recent connection snapshots, not the creator of this rule. Historical processes may have ended.');
      field(info,'Recorded caller paths',callers.map(c=>`${c.executable}\nCaller PID ${c.pid} · start ${c.start} · socket-owner PID ${c.ownerPid}\nRequest ${c.request} · captured ${c.captured}`).join('\n\n'));
    }else if(nodeRuntime)field(info,'Recorded callers','Unavailable: no caller snapshot retained for this identity.');
    if(nodeRuntime)field(info,'Script','No script path was retained in this stored executable identity.');

    const now = state.control.serverNow ?? Date.now();
    const rules = (state.control.rules || []).filter((x) => inactiveRuleMatches(r.inactive!, x) && (!r.applicationZone || matchesApplicationZone(x.filter, r.applicationZone)));
    field(info, 'Rules', rules.map((x) => ruleDescription(x, now)).join('\n') || 'None');
    field(info, 'Edit', 'Add or edit saved rules without starting the program. Select its Local Network or Internet row for network-specific permissions.');
  }
  if (r.revisions && r.revisions.length > 1)
    field(info, 'Running revisions', r.revisions.join('\n') + '\nSame verified program and user; each process keeps its own exact identity.');
  if (r.foldedVersions?.length) {
    // Saved rules of other revisions of this program/user: listed with their exact
    // scope, never presented as separate programs and never merged into another scope.
    const now = state.control.serverNow ?? Date.now();
    field(info, 'Other recorded versions', r.foldedVersions.map((v) => {
      const rules = (state.control.rules || []).filter((x) => inactiveRuleMatches(v, x));
      return `${v.followsUpdates ? 'Rules following updates' : `Revision ${v.revision} only`} · ${v.executable}\n` +
        (rules.map((x) => ruleDescription(x, now)).join('\n') || 'None');
    }).join('\n\n'));
  }
  if (r.kind === 'application' && r.parent?.startsWith('app:')) {
    // Grouped beneath the verified application that launched it (display only).
    const launcher = r.process?.provenance?.parent;
    field(
      info,
      'Launched by',
      `${appNames.get(JSON.stringify([launcher?.application?.key, launcher?.application?.revision, launcher?.application?.executable])) || launcher?.application?.display_name || launcher?.name || 'verified application'}` +
        ' · verified process chain. Display only: its own rules apply; allowing the launcher grants it nothing.',
    );
  }
  if (r.process) {
    if (
      r.process.application.executable_status === 'deleted' ||
      r.process.executable.endsWith(' (deleted)')
    )
      field(
        info,
        'Executable status',
        'Replaced/deleted on disk; this running image retains its original identity. Installed icon/name are display metadata only.',
      );
    field(info, 'Executable', r.process.executable);
    field(info, 'User', accountLabel(r.process.uid));
    field(
      info,
      'Application identity',
      `${r.process.application.key}\nRevision: ${r.process.application.revision}`,
    );
    const launch = r.process.provenance;
    if (launch && launch.evidence !== 'none')
      field(
        info,
        'Launch provenance',
        launch.evidence === 'verified' && launch.launch
          ? `${launch.role || 'process'} of ${launch.launch.game?.name || launch.launch.launcher_name} · ${launch.launch.kind} launcher PID ${launch.launch.launcher_pid}${launch.launch.prefix ? '\nPrefix ' + launch.launch.prefix : ''}\nDisplay only; rules use this process's own identity.`
          : `Unavailable · ${launch.reason}`,
      );
    if (r.kind === 'process')
      field(
        info,
        'Process',
        `${r.process.thread_group_pid ? `Worker TID ${r.process.pid} · thread-group PID ${r.process.thread_group_pid}` : r.process.pid} · start ${r.process.start_ticks} · ${accountLabel(r.process.uid)}`,
      );
  }
  if (r.socket) {
    const s = r.socket;
    if (isKernelLifecycle(s)) field(info, 'Lifecycle', KERNEL_LIFECYCLE_EXPLANATION);
    for (const [label, value] of [
      ['Protocol', s.socket.protocol],
      ['Fast path', fastPathIndicator(s).label+' · '+fastPathIndicator(s).title],
      ['Local endpoint', s.socket.local],
      ['Remote endpoint', s.socket.remote],
      ['State', s.state],
      ['Initiation', initiationPresentation(s).title],
      ['Ownership', s.ownership],
      ['Ownership evidence category', ownershipExplanation(s.ownership_category)],
      ['Socket creation user', accountLabel(s.socket.uid)],
      ...(s.display_application
        ? [
            [
              'Display association',
              `${s.display_application.name || s.display_application.executable} · observation only, not a permission target`,
            ],
          ]
        : []),
      ['Evidence', s.evidence],
      [
        'Network zone',
        scopeZoneText(s.network_scope),
      ],
      ['Measurement', trafficDetails(s.traffic)],
      ['Socket identity', `${s.socket.netns} · ${s.socket.cookie}`],
    ])
      field(info, label, value);
    for (const id of s.owners) {
      const p = state.observation.activity?.processes[id];
      field(
        info,
        'Visible Linux holder',
        p
          ? [holderLabel(p), p.thread_group_pid && `thread-group PID ${p.thread_group_pid}`,
              p.executable, p.application.executable !== p.executable && p.application.executable,
              p.application.prefix && p.application.prefix !== '.' && `Wine prefix ${p.application.prefix}`].filter(Boolean).join(' · ')
          : id,
      );
    }
  } else {
    field(info, 'Visible sockets', String(r.rows.length));
    field(
      info,
      'Totals',
      'Currently visible socket intervals, not historical bytes exclusively transferred by this owner.',
    );
    const s = sum(r.rows, 'uploaded');
    field(
      info,
      'Coverage',
      `${s.known}/${s.count} supported sockets${s.mixed ? ' · mixed sources are not summed' : ''}`,
    );
    if (r.kind === 'unidentified')
      field(
        info,
        'Ownership',
        'Unresolved and mixed-application shared sockets, counted once. This group is not an application or permission target.',
      );
    if (r.kind === 'kernel-lifecycle') field(info, 'Lifecycle', KERNEL_LIFECYCLE_EXPLANATION);
  }
  commit();
}
function eventName(e: ViewEvent) {
  if (e.attribution.reported_wine) return e.attribution.reported_wine.application.name + ' · reported by Wine';
  return (
    windowsName(e.attribution) ||
    e.attribution.application?.display_name ||
    e.attribution.application?.name.replace(/ \(deleted\)$/, '') ||
    e.attribution.application?.executable ||
    'Unidentified application'
  );
}
// The permission window keeps showing a request decided "For a while" while
// its lease is active (main.ts holds the card), even after the list drops it.
let decidedEvent: ViewEvent | undefined;
function currentEvent() {
  if (promptID && promptGeneration !== state?.control.generation) return undefined;
  const found = state?.control.events.find((e) => e.id === selectedRequest);
  if (found || !promptID) {
    if (promptID) decidedEvent = found;
    return found;
  }
  return decidedEvent?.id === selectedRequest && leaseHolds(state.control, selectedRequest)
    ? decidedEvent
    : undefined;
}
function keepPromptPresentation(e: ViewEvent | undefined) {
  return !!promptID && !!e && (endedRequest(e) || e.state === 'expired' ||
    (e.state === 'awaiting-decision' && e.remainingMs <= 0));
}
// Between accepted clock publications the last decision tick can be stale.
// Wake once at the deadline, and check again synchronously on input.
let frameAt = 0;
const decisionNow = () => state.control.serverNow === undefined ? Date.now()
  : state.control.serverNow + Math.max(0, performance.now() - frameAt);
let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
// Never infer a decision from the visible list, an application name or a count.
// Standalone cards have a filtered frame prepared by main. Pending has the full list.
function onceGroup(e: ViewEvent | undefined, now: number) {
  if (durationChoice !== 'once' || !e || !actionable(e, 'once') ||
      (promptID ? !popupTemporaryOnce : chosenScope !== 'once' || forAWhileOn)) return;
  const offer = promptID ? state.prompt?.blockGroup : reviewedBlockGroup(state.control, e);
  if (!offer || offer.id !== e.id || offer.block_group !== e.block_group ||
      offer.generation !== state.control.generation || offer.ids.length !== e.block_group_count) return;
  const { remainingMs, ...choice } = offer;
  const deadline = (state.control.serverNow ?? now) + remainingMs;
  if (deadline > now && !choice.ids.some(id => localSubmitted.has(choice.generation + ':' + id)))
    return { choice, deadline };
}
let displayedGroup: ReturnType<typeof onceGroup>;
let split: ReturnType<typeof blockSplit> | undefined;
window.addEventListener('blur', () => split?.close());
window.addEventListener('resize', () => split?.close());
function onceGroupDetail(e: ViewEvent, count: number, similar: number) {
  const f = e.flow;
  const [source, target] = f.direction === 'outgoing' ? [f.local, f.remote] : [f.remote, f.local];
  const size = similar > count ? count + ' of ' + similar : count;
  return `Block ${size} once · Linux PID ${e.attribution.owners[0].pid} · ${f.direction} ${f.protocol.toUpperCase()} · ${source.slice(0, source.lastIndexOf(':'))} → ${target}. Source ports may differ. Allow once covers only this request. No rule is saved.`;
}
function cardLock(e: ViewEvent | undefined) {
  const c = state.control;
  const submitted = !!e && localSubmitted.has(c.generation + ':' + e.id);
  const reason = requestLock(e, decisionNow(), submitted);
  if (reason) return reason;
  if (!c.connected || !e || !c.events.includes(e)) return 'Disconnected · decisions unavailable';
  return c.readOnly ? 'Read-only · decisions unavailable' : '';
}
let retainedDialog: { dialog: HTMLDialogElement; valid: () => boolean } | undefined;
function canReviewRetained(e: ViewEvent | undefined) {
  return !!e && decisionZone === 'any' && !rememberFields.process &&
    !localSubmitted.has(state.control.generation + ':' + e.id) &&
    retainedRuleAvailable(state.control, e, decisionNow());
}
async function reviewRetained(source: ViewEvent) {
  if (retainedDialog || !canReviewRetained(source)) return;
  const draft = ruleKey(source);
  const instance = selectedInstance;
  const evidence = (e: ViewEvent) => JSON.stringify([e.first_seen, e.attribution.application?.key,
    e.attribution.application?.revision, e.attribution.application?.prefix, e.remembered_filter, e.flow]);
  const original = evidence(source);
  const valid = () => {
    const current = currentEvent();
    return !!draft && current?.id === source.id && instance === selectedInstance &&
      canReviewRetained(current) && evidence(current) === original && ruleKey(current) === draft;
  };
  const dialog = element('dialog');
  dialog.id = 'retainedReview';
  dialog.setAttribute('aria-label', 'Review future rule');
  const title = element('strong', eventName(source));
  title.title = eventName(source);
  const warning = element('p', 'Request closed. The rule can affect matching pending and future connections.');
  const detail = element('div', 'Checking the captured application…');
  detail.tabIndex = 0;
  const controls = element('div');
  const cancel = element('button', 'Cancel');
  cancel.onclick = () => dialog.close();
  cancel.autofocus = true;
  controls.append(cancel);
  dialog.append(title, warning, detail, controls);
  document.body.append(dialog);
  retainedDialog = { dialog, valid };
  dialog.onclose = () => {
    if (retainedDialog?.dialog === dialog) retainedDialog = undefined;
    dialog.remove();
    measurePrompt();
  };
  dialog.showModal();
  measurePrompt();
  const flow = new EndedRuleFlow({
    requestRulePreview: c => window.flowgate.requestRulePreview(c),
    requestRuleSave: c => window.flowgate.requestRuleSave(c),
  });
  const choices = { allow: ruleChoice(source, 'allow'), block: ruleChoice(source, 'block') };
  try {
    await Promise.all([flow.review(choices.allow), flow.review(choices.block)]);
    if (!dialog.open || !valid()) return dialog.close();
    const summary = describeRemember(source, flow.reviews.allow!, flow.reviews.block!);
    const scope = element('p', summary.notice);
    const fields = element('dl');
    for (const [label, value, full] of summary.fields)
      fields.append(element('dt', label), element('dd', full ? value + ' · ' + full : value));
    detail.replaceChildren(element('strong', summary.duration), scope, fields,
      element('p', flow.reviews.allow!.scope_preview), element('p', flow.reviews.block!.scope_preview));
    for (const action of ['allow', 'block'] as const) {
      const verb = action === 'allow' ? 'Allow' : 'Block';
      const button = element('button', verb + ' ' + (rememberDuration ? durationLabel(rememberDuration) : 'always'), action);
      controls.append(button);
      button.onclick = async () => {
        if (!dialog.open || !valid()) return dialog.close();
        for (const b of controls.querySelectorAll('button')) b.disabled = true;
        const result = await flow.save(choices[action], decisionNow());
        if (!dialog.open) return;
        if (result.phase === 'saved') return dialog.close();
        warning.textContent = result.text;
        cancel.disabled = false;
        if (result.phase === 'unknown') {
          button.textContent = 'Check result';
          button.disabled = false;
        }
      };
    }
  } catch (error) {
    detail.textContent = shortError(errorText(error));
  }
}
function syncCardLock(e: ViewEvent | undefined) {
  if (retainedDialog && !retainedDialog.valid()) retainedDialog.dialog.close();
  const review = $('reviewRetained');
  if (review) review.hidden = !canReviewRetained(e);
  clearTimeout(deadlineTimer);
  const lock = cardLock(e);
  // A settled card can stay visible while the user is holding a key. Retire
  // its menu here too, since that path does not refresh decision controls.
  if (lock) split?.update();
  const container = $('requestDetails');
  container.toggleAttribute('data-inactive', !!lock);
  const countdown = $('promptCountdown');
  countdown?.toggleAttribute('data-inactive', !!lock);
  if (!lock && e) {
    const now = decisionNow();
    const end = validReviews(now)
      ? Math.min(...Object.values(decisionReviews).map(p => Date.parse(p.expires_at)), Date.parse(e.deadline))
      : Date.parse(e.deadline);
    const due = Math.min(end, displayedGroup?.deadline ?? Infinity, sessionReview.expires(), temporaryReview.expires());
    deadlineTimer = setTimeout(updateDecisions, Math.min(2147483647, Math.ceil((due > now ? due : end) - now)));
    return;
  }
  // The popup duration lives outside the dock. Leave navigation, Details,
  // independently managed leases and Check result outside this lock.
  type Control = HTMLInputElement | HTMLSelectElement | HTMLButtonElement;
  for (const id of ['decisionDock', 'decisionActions', 'rememberPanel', 'temporaryFields']) {
    const group = $(id);
    if (!group) continue;
    for (const control of group.querySelectorAll<Control>(id === 'decisionActions' ? 'button' : 'button,input,select'))
      control.disabled = true;
  }
  for (const id of ['decisionDuration', 'sessionAddress', 'sessionPort', 'sessionRefresh', 'wineAllowScope', 'futureApplicationRule', 'openSelectedPrompt']) {
    const control = $<Control>(id);
    if (control) control.disabled = true;
  }
  if (countdown) {
    setCardText(countdown, lock);
    countdown.hidden = false;
  }
  if ($('futureApplicationRule')) $('futureApplicationRule').hidden = true;
  const target = $('permissionTarget');
  if (target) {
    target.hidden = false;
    target.textContent = lock;
  }
  const status = $('requestStatusLine');
  if (status) {
    status.textContent = status.title = lock;
    status.classList.add('ended');
    delete status.dataset.requestClock;
  }
  for (const id of ['allow', 'block', 'allowForAWhile', 'blockForAWhile']) {
    const button = $(id);
    if (button) button.title = lock;
  }
  if ($('forAWhileExpiry')) $('forAWhileExpiry').textContent = '';
  if ($('rememberSummary')) $('rememberSummary').textContent = '';
  if ($('decisionNote')) $('decisionNote').hidden = true;
  if ($('udpOnceNote')) $('udpOnceNote').hidden = true;
  if ($('forAWhileNote')) $('forAWhileNote').hidden = true;
  if ($('rememberPreview')) {
    delete $('rememberPreview').dataset.reviewed;
    paintRemember($('rememberPreview'));
  }
  $('decisionActions')?.removeAttribute('data-refreshing');
  if ($('promptReviewJump')) {
    $('promptReviewJump').textContent = 'Rule scope';
    $('promptReviewJump').removeAttribute('data-multiple');
  }
  if ($('pairWarning')) $('pairWarning').hidden = true;
  if ($('ruleWarning')) $('ruleWarning').textContent = '';
  if ($('decisionWarning')) $('decisionWarning').textContent = '';
  if (reviewChecking || ruleChecking || (reviewFor && !localSubmitted.has(state.control.generation + ':' + e?.id)))
    clearCardReviews();
}
function actionable(e: ViewEvent | undefined, scope: Scope | 'for-a-while' = chosenScope) {
  return (
    !!e &&
    !cardLock(e) &&
    state.control.connected &&
    canDecide(state.control) &&
    e.state === 'awaiting-decision' &&
    e.remainingMs > 0 &&
    !e.attempt &&
    !reviewFailureOf(e) &&
    !localSubmitted.has(state.control.generation + ':' + e.id) &&
    !!e.scope_previews[scope]
  );
}
function canReviewWineRetries(e: ViewEvent | undefined, scope?: string) {
  return !!e && !cardLock(e) && state.control.connected && canDecide(state.control) && !e.attempt &&
    !localSubmitted.has(state.control.generation + ':' + e.id) &&
    wineRetryOffer(e, scope, state.control.serverNow || Date.now());
}
let selectedInstance = '';
let stopNameObserver: (() => void) | undefined;
function selectRequest(id: string) {
  selectedRequest = id;
  selectedInstance = '';
  chosenScope = 'once';
  decisionZone = 'any';
  resetRemember();
  popupTemporaryOnce = true;
  popupRuleEdited = false;
  detailsOpenFor = '';
  autoReviewAt = -Infinity;
  clearCardReviews();
  cardNote = undefined;
  detailSignature = '';
}
function clearCardReviews() {
  reviewRequested = false;
  clearTimeout(reviewTimer);
  clearTimeout(ruleTimer);
  decisionReviews = {};
  reviewChecking = false;
  reviewFor = '';
  reviewMessage = '';
  ++reviewSequence;
  ++ruleSequence;
  ruleChecking = false;
  ruleMessage = '';
  endedFlow.clearReviews();
}
function renderRequests() {
  const events = state.control.events;
  if (!promptID) {
    const groups = requestGroups(events);
    // Settled/finalized/expired requests leave at once; selection moves to the
    // next group unless the user is following their own decision's result.
    const selected = events.find((e) => e.id === selectedRequest);
    if (
      !selected ||
      !(
        awaiting(selected) || selected.state === 'expired' ||
        (selected.state === 'awaiting-decision' && selected.remainingMs <= 0) ||
        selected.attempt ||
        reviewFailureOf(selected) ||
        requestRuleAvailable(selected, state.control.capabilities) ||
        localSubmitted.has(state.control.generation + ':' + selected.id)
      )
    ) {
      const next = groups[0]?.representative.id ?? '';
      if (next !== selectedRequest) selectRequest(next);
    }
    const selectedGroup = (() => {
      const s = events.find((e) => e.id === selectedRequest);
      return s ? groupKey(s) : '';
    })();
    const signature = JSON.stringify([
      selectedGroup,
      state.control.generation,
      state.control.connected,
      state.control.readOnly,
      state.control.permissions,
      groups.map((g) => [g.key, g.representative.id, g.count, g.representative.attempt?.phase]),
    ]);
    if (signature !== eventSignature) {
      eventSignature = signature;
      const body = $('requestRows');
      const old = new Map(Array.from(body.querySelectorAll('tr'), row => [row.dataset.group, row]));
      const focused = document.activeElement;
      for (const [index, g] of groups.entries()) {
        const e = g.representative;
        const tr = old.get(g.key) ?? element('tr');
        old.delete(g.key);
        tr.dataset.id = e.id;
        tr.dataset.group = g.key;
        tr.tabIndex = 0;
        tr.setAttribute('aria-selected', String(selectedGroup === g.key));
        const cells = [
          eventName(e),
          e.flow.direction,
          e.flow.protocol,
          e.flow.remote,
          String(g.count),
          e.attempt ? e.attempt.phase : 'awaiting decision',
        ];
        cells.forEach((value, i) => setCardText(tr.cells[i] || tr.insertCell(), value));
        tr.title = g.count > 1
          ? 'Similar requests may have different destinations. Only a numbered Block once covers several requests.'
          : '';
        const select = () => {
          // Selection opens the representative. Only an explicit signed choice can block a set.
          udpPanel?.ordinary();
          const current = requestGroups(state.control.events).find((x) => x.key === g.key);
          const id = current?.representative.id ?? e.id;
          if (selectedRequest !== id) selectRequest(id);
          renderRequests();
        };
        tr.onclick = select;
        tr.onkeydown = (k) => {
          if (k.key === 'Enter' || k.key === ' ') {
            k.preventDefault();
            select();
          }
        };
        if (body.children[index] !== tr) body.insertBefore(tr, body.children[index] ?? null);
      }
      for (const row of old.values()) row.remove();
      if (focused instanceof HTMLElement && body.contains(focused) && document.activeElement !== focused)
        focused.focus({ preventScroll: true });
    }
  }
  const e = currentEvent();
  const instance = e && JSON.stringify([state.control.generation, e.id, e.first_seen,
    e.flow.direction, e.flow.protocol, e.flow.netns, e.flow.local, e.flow.remote,
    e.remembered_filter?.uid, e.attribution.application?.key, e.attribution.application?.revision,
    e.attribution.application?.prefix, e.wine_execution, e.attribution.owners.map(p => [p.uid, p.pid, p.start_ticks])]);
  const replaced = !!(instance && selectedInstance && instance !== selectedInstance);
  const freshSelection = !selectedInstance;
  if (replaced && e) selectRequest(e.id);
  selectedInstance = instance ?? '';
  // Native dismissal may finish after the backend publishes a settled list.
  // Keep the presented card intact until it is hidden or retargeted.
  if (promptID && $('requestDetails').dataset.eventId === promptID &&
      (!e || e.state === 'allowed' || e.state === 'blocked')) {
    updatePromptNavigation(e);
    syncCardLock(e);
    return;
  }
  if (keepPromptPresentation(e) && $('requestDetails').dataset.eventId === e?.id) {
    updateDecisions();
    return;
  }
  // Late desktop names are cosmetic. Identity, ownership, warning and
  // effect changes must still invalidate the whole decision surface.
  const sig = JSON.stringify([
    selectedRequest,
    state.control.generation,
    e ? [e.id, e.flow, e.attribution, e.deadline, e.scope_previews, e.decision_effects] : null,
    rememberMode(),
    forAWhileMode(),
    state.control.scoped_temporary_capability, state.control.scopedTemporaryDurations, e?.scoped_temporary,
    state.control.wine_process_session_capability, e?.wine_process_session, e?.wine_process_session_reason,
    state.control.process_session_capability, e?.process_session, e?.process_session_reason,
    forAWhileDurations(state.control),
    requestZoneRevision(),
    state.control.capabilities?.includes(REMEMBER_ZONE_CAPABILITY),
    state.control.permissions?.can_manage_rules,
    e?.previous_revision_rules,
    e ? pairSignature(e, state.control.events) : null,
  ], promptID ? (key, value) => key === 'display_name' ? undefined : value : undefined);
  // A different request can be selected while a confirmation is being
  // reconciled. Its wire fields need not change when authority returns.
  const offer = e && scopedTemporaryOffer(state.control, e);
  const lifetime = !!e && processSessionOffer(state.control, e);
  const restored = (offer && !$('temporaryFields')) || (lifetime && !$('sessionFields'));
  if (sig !== detailSignature || restored) {
    detailSignature = sig;
    if (!promptID) {
      const actions = $('pendingRequestActions');
      actions.replaceChildren();
      if (e) {
        const open = element('button', 'Open permission window', 'open-prompt');
        open.id = 'openSelectedPrompt';
        open.type = 'button';
        const generation = state.control.generation;
        open.onclick = () => {
          if (state.control.generation === generation && currentEvent()?.id === e.id)
            void window.flowgate.openPrompt(e.id).catch((error) => message(errorText(error)));
        };
        actions.append(open);
      }
    }
    const container = $('requestDetails');
    const requestChanged = freshSelection || replaced || container.dataset.eventId !== (e?.id ?? '') ||
      container.dataset.generation !== state.control.generation;
    if (requestChanged && e) {
      resetRemember();
      temporaryMatch = narrowTemporary(offer);
      // Keep application, protocol, destination and service as narrow as this
      // request permits. Widening requires an explicit edit in Details.
      const options = rememberOptions(e, eventName(e));
      for (const field of ['address', 'port', 'protocol'] as const)
        rememberFields[field] = !!options.find(o => o.field === field)?.available;
      decisionZone = state.control.capabilities?.includes(REMEMBER_ZONE_CAPABILITY) &&
        e.flow.network_scope?.state === 'known' && e.flow.network_scope.revision === requestZoneRevision() &&
        !e.scope_previews['process-remember'] ? e.flow.network_scope.zone || 'any' : 'any';
    }
    if (offer && !offeredMatch(temporaryMatch, offer)) {
      // An edited choice was withdrawn. Fall back only to fixed current
      // fields. Application-only offers still require an explicit choice.
      temporaryMatch = narrowTemporary(offer);
      temporaryReview.reset();
    }
    const previousWineScope = requestChanged ? undefined : $<HTMLSelectElement>('wineAllowScope')?.value;
    container.dataset.generation = state.control.generation ?? '';
    container.dataset.eventId = e?.id ?? '';
    stopNameObserver?.();
    stopNameObserver = undefined;
    container.replaceChildren();
    if (!promptID && requestChanged) container.scrollTop = 0;
    const popupDuration = $('promptLeaseDuration');
    split?.close();
    split = undefined;
    if (promptID) $('decisionActions')?.remove();
    if (popupDuration) {
      popupDuration.replaceChildren();
      popupDuration.hidden = true;
    }
    if (!e) {
      container.append(
        element(
          'p',
          promptID && promptGeneration !== state.control.generation
            ? 'Daemon session changed. This old request is no longer actionable.'
            : selectedRequest
              ? 'Request no longer present. It may have expired or been resolved by another client.'
              : 'No pending connection selected.',
          'hint',
        ),
      );
      return;
    }
    container.tabIndex = -1;
    container.onkeydown = (event) => {
      if (event.key === 'Enter' && event.target === container) event.preventDefault();
    };
    container.append(
      ...buildRequestCard(e, {
        popup: Boolean(promptID),
        name: eventName(e),
        canSaveRules: canManageRules(state.control) && state.control.permissions?.can_manage_rules === true,
        rememberMode: rememberMode(),
        temporary: offer,
        temporaryDurations: state.control.scopedTemporaryDurations,
        forAWhile: forAWhileMode() && (endedRequest(e) || state.control.scoped_temporary_capability !== SCOPED_TEMPORARY_CAPABILITY),
        session: lifetime,
        sessionSupported: state.control.process_session_capability === PROCESS_SESSION_CAPABILITY ||
          state.control.wine_process_session_capability === WINE_PROCESS_SESSION_CAPABILITY,
        rememberOptions: rememberOptions(e, eventName(e)),
        forAWhileDurations: forAWhileDurations(state.control),
        pair: localPairView(e, state.control.events, state.control.capabilities),
        gameApplication: gameApplication(e),
        detailsOpen: detailsOpenFor === e.id,
        onDetails: (open) => {
          detailsOpenFor = open ? e.id : '';
          measurePrompt();
        },
      }),
    );
    if (!promptID) updateCreateRule(state);
    stopNameObserver = observeRequestName(container);
    const actions = $('decisionActions');
    if (promptID) {
      document.querySelector('footer')!.append(actions);
      if (focusNextHeading) {
        focusNextHeading = false;
        $('requestApplication').focus();
      }
    }
    const controls = $('decisionControls');
    // An open native select can deliver a final change after its card was
    // disabled. Also reject input from detached controls after replacement.
    const card = $('requestCard');
    const guard = (event: Event) => {
      const target = event.target as HTMLElement;
      if (!target.closest('#decisionDock, #decisionActions, #rememberPanel, #decisionDuration, #temporaryFields, #sessionFields, #wineAllowScope, #futureApplicationRule') ||
          target.closest('#decisionReconcile')) return;
      if (card.isConnected && selectedInstance === instance && !cardLock(currentEvent())) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      updateDecisions();
    };
    for (const type of ['change', 'click']) card.addEventListener(type, guard, true);
    if (promptID) actions.addEventListener('click', guard, true);
    for (const action of ['allow', 'block'] as const) {
      const button = $<HTMLButtonElement>(action);
      const bind = (control: HTMLButtonElement, temporary: boolean, activate: () => void,
                    option?: 'single' | 'group') => {
        const groupButton = action === 'block' && temporary === !!promptID;
        if (groupButton && !option) {
          split = blockSplit(control);
          bind(split.one, temporary, activate, 'single');
          bind(split.group, temporary, activate, 'group');
        }
        const snapshot = () => ({
          disabled: control.disabled,
          review: temporarySeconds(durationChoice) ? currentTemporary()?.[action].token
            : durationChoice === 'session' ? currentSession()?.[action].token
            : temporary ? undefined : decisionReviews[action]?.token,
          choice: groupButton ? displayedGroup?.choice : undefined,
          mode: JSON.stringify([durationChoice, temporaryMatch, chosenScope, $<HTMLSelectElement>('wineAllowScope')?.value]),
          changing: groupButton && durationChoice === 'once' && performance.now() - groupChangedAt < 500,
        });
        let press: ReturnType<typeof snapshot> | undefined;
        control.onpointercancel = () => { press = undefined; };
        control.onpointerdown = () => { press = snapshot(); };
        control.onkeydown = event => {
          if (event.key !== 'Enter' && event.key !== ' ') return;
          if (event.repeat) event.preventDefault();
          else press = snapshot();
        };
        control.onclick = event => {
          const down = press;
          press = undefined;
          if (!control.isConnected || control.hidden || control.disabled || (!promptID && event.detail > 1)) return;
          const current = snapshot();
          if ((!down && event.detail > 0) || current.changing || down?.changing || (down && (down.disabled || down.review !== current.review || down.mode !== current.mode ||
              !sameChoice(down.choice, current.choice))) ||
              (groupButton && !sameChoice(current.choice, onceGroup(currentEvent(), decisionNow())?.choice))) {
            if (currentEvent()?.id === e.id && !cardLock(e)) note(e, 'Review changed · confirm again');
            return;
          }
          if (option && (durationChoice !== 'once' || !split?.accept(current.choice))) return;
          if (temporarySeconds(durationChoice)) void submitTemporary(e.id, action);
          else if (durationChoice === 'session') void submitSession(e.id, action);
          else if (current.choice && option !== 'single') void submitGroup(e.id, down?.choice ?? current.choice);
          else activate();
        };
      };
      bind(button, false, () => {
        if (reviewOnClick(currentEvent())) {
          cardNote = undefined;
          void prepareDecisions(button.textContent?.trim());
          return;
        }
        const scope = $<HTMLSelectElement>('wineAllowScope')?.value;
        void decideFromCard(e.id, action, false, action === 'allow' && isWineAllowScope(scope) ? scope : undefined);
      });
      const temporary = $<HTMLButtonElement>(action + 'ForAWhile');
      if (temporary) bind(temporary, true, () => void decideFromCard(e.id, action, true));
    }
    const wineScope = $<HTMLSelectElement>('wineAllowScope');
    if (wineScope) {
      if (previousWineScope && Array.from(wineScope.options).some(option => option.value === previousWineScope))
        wineScope.value = previousWineScope;
      wineScope.onchange = () => updateDecisions();
    }
    if (popupDuration) {
      popupDuration.append($('decisionOptions'));
      popupDuration.hidden = false;
      popupDuration.onchange = guard;
    }
    const duration = $<HTMLSelectElement>('decisionDuration');
    if (duration) {
      if (![...duration.options].some(o => o.value === durationChoice)) {
        const invalid = new Option('Unavailable · choose again', durationChoice);
        invalid.disabled = true;
        duration.append(invalid);
      }
      duration.value = durationChoice;
      duration.onchange = () => {
        if (!card.isConnected || selectedInstance !== instance || cardLock(currentEvent()) ||
            duration.disabled || duration.selectedOptions[0]?.disabled) return;
        durationChoice = duration.value;
        clearTimeout(temporaryTimer);
        temporaryReview.reset();
        sessionReview.reset();
        rememberOn = durationChoice === 'remember';
        forAWhileOn = forAWhileMode() && forAWhileDurations(state.control).includes(Number(durationChoice));
        popupTemporaryOnce = !forAWhileOn;
        if (forAWhileOn) forAWhileSeconds = Number(durationChoice);
        if (rememberMode() || chosenScope === 'once') syncRememberScope();
        cardNote = undefined;
        popupRuleEdited = rememberOn;
        if (durationChoice === 'session') void prepareSession();
        if (temporarySeconds(durationChoice)) scheduleTemporary();
        invalidateReview(0);
      };
    }
    for (const field of ['identity', 'protocol', 'address', 'port'] as const) {
      const select = $<HTMLSelectElement>('temporary' + field[0].toUpperCase() + field.slice(1));
      if (!select) continue;
      select.value = temporaryMatch[field];
      select.title = select.selectedOptions[0]?.text || '';
      select.onchange = () => {
        if (!temporarySeconds(durationChoice) || !card.isConnected || selectedInstance !== instance ||
            select.disabled || !select.selectedOptions[0] || select.selectedOptions[0].disabled) return;
        select.title = select.selectedOptions[0].text;
        temporaryMatch = { ...temporaryMatch, [field]: select.value };
        scheduleTemporary();
      };
    }
    if ($('temporaryRefresh')) $('temporaryRefresh').onclick = () => scheduleTemporary();
    if ($('temporaryManage')) $('temporaryManage').onclick = () =>
      void window.flowgate.openTemporaryPermissions(state.control.generation).catch(err => note(e, errorText(err)));
    for (const field of ['address', 'port'] as const) {
      const select = $<HTMLSelectElement>(field === 'address' ? 'sessionAddress' : 'sessionPort');
      if (!select) continue;
      select.value = sessionMatch[field];
      select.onchange = () => {
        if (durationChoice !== 'session' || !card.isConnected || selectedInstance !== instance) return;
        sessionMatch = { ...sessionMatch, [field]: select.value === 'any' ? 'any' : 'current' };
        void prepareSession();
      };
    }
    for (const id of ['sessionRefresh', 'refreshSessionChoice'])
      if ($(id)) $(id).onclick = () => void prepareSession();
    const panel = $('rememberPanel');
    if (panel) {
      for (const input of panel.querySelectorAll<HTMLInputElement>('input[data-field]')) {
        const field = input.dataset.field as keyof RememberFields | 'application';
        if (field === 'application') continue;
        input.checked = rememberFields[field];
        input.onchange = () => {
          rememberFields = { ...rememberFields, [field]: input.checked };
          if (promptID) popupRuleEdited = true;
          invalidateReview();
        };
      }
      const duration = $<HTMLSelectElement>('rememberDuration');
      if (duration) {
        duration.value = String(rememberDuration);
        duration.onchange = () => {
          rememberDuration = Number(duration.value);
          if (promptID) popupRuleEdited = true;
          syncRememberScope();
          invalidateReview(0);
        };
      }
      $('refreshDecision').onclick = () =>
        void (endedRuleMode(currentEvent()) ? prepareRequestRule() : prepareDecisions());
    }
    if (!rememberMode() && !promptID) {
      // Legacy backend (no Remember fields): scope list and reviewed network scope.
      const scopes = element('select');
      scopes.id = 'scope';
      scopes.setAttribute('aria-label', 'Permission scope');
      const offered = Object.keys(e.scope_previews) as Scope[];
      if (!offered.includes(chosenScope)) chosenScope = offered[0] ?? 'once';
      for (const key of offered) {
        const option = element('option', scopeLabels[key]);
        option.value = key;
        scopes.append(option);
      }
      scopes.value = chosenScope;
      scopes.onchange = () => {
        chosenScope = scopes.value as Scope;
        void prepareDecisions();
      };
      ($('decisionOptions') || controls).append(scopes);
    }
    const knownZone = state.control.capabilities?.includes(REMEMBER_ZONE_CAPABILITY) &&
      e.flow.network_scope?.state === 'known' && e.flow.network_scope.revision === requestZoneRevision()
      ? e.flow.network_scope.zone : undefined;
    if ((panel && (knownZone || decisionZone !== 'any')) || (!rememberMode() && !promptID)) {
      const networks = element('div', '', 'decision-network');
      const networkLabel = element('label', 'Network ');
      const zone = element('select');
      zone.id = 'decisionZone';
      zone.setAttribute('aria-label', 'Remember network scope');
      zone.append(new Option('Any network', 'any'));
      if (knownZone) zone.append(new Option(zoneLabel(knownZone), knownZone));
      if (decisionZone !== 'any' && decisionZone !== knownZone) {
        const unavailable = new Option(zoneLabel(decisionZone) + ' (unavailable)', decisionZone);
        unavailable.disabled = true;
        zone.append(unavailable);
      }
      zone.value = decisionZone;
      zone.onchange = () => {
        decisionZone = zone.value as typeof decisionZone;
        if (promptID) popupRuleEdited = true;
        invalidateReview(0);
      };
      networkLabel.append(zone);
      networks.append(networkLabel);
      if (panel) panel.insertBefore(networks, (promptID && panel.querySelector('.remember-duration')) || $('refreshDecision'));
      else {
        const refresh = element('button', 'Refresh review', 'link-button');
        refresh.id = 'refreshDecision';
        refresh.onclick = () => void prepareDecisions();
        networks.append(refresh);
        controls.after(networks);
      }
    }
    const reconcile = $<HTMLButtonElement>('decisionReconcile');
    reconcile.onclick = async () => {
      const current = currentEvent(),
        token = current?.attempt?.reconcile;
      if (!current || !token) return;
      reconcile.disabled = true;
      const submitted = state.control.generation;
      try {
        const result = await window.flowgate.decisionReconcile({
          generation: submitted,
          id: current.id,
          preview_token: token,
        });
        recordDecisionResult(cardResults, current.id, submitted, state.control.generation, { text: shortAttempt(result, current), detail: result.message, phase: result.phase });
      } catch (error) {
        note(current, shortError(errorText(error)), errorText(error));
      } finally {
        updateDecisions();
      }
    };
    const retained = $('reviewRetained');
    if (retained) retained.onclick = () => {
      const source = currentEvent();
      if (source?.id === e.id && card.isConnected && selectedInstance === instance) void reviewRetained(source);
    };
    const future = $<HTMLButtonElement>('futureApplicationRule');
    future.onclick = async () => {
      const original = currentEvent();
      if (!original || cardLock(original) || !reviewFailureOf(original)) return;
      future.disabled = true;
      try {
        await window.flowgate.openFutureApplicationRule({ generation: state.control.generation, id: original.id });
        note(original, 'Application-rule editor opened. The original connection was not allowed.');
      } catch (error) {
        note(original, shortError(errorText(error)), errorText(error));
      } finally {
        updateDecisions();
      }
    };
  }
  if (!promptID) {
    const open = $<HTMLButtonElement>('openSelectedPrompt');
    if (open)
      open.disabled = !e || !awaiting(e) || !!e.attempt || !canDecide(state.control) || !!state.control.reconciling;
  }
  updateDecisions();
}
function shortAttempt(a: Attempt, e?: ViewEvent) {
  if (a.phase === 'submitting') return 'Submitting…';
  if (a.phase === 'unknown')
    return a.reconcile ? 'Result unknown · no retry sent. Use Check result.' : 'Result unknown · no retry sent.';
  if (a.phase === 'rejected' && a.message === 'Skipped · refreshing') return a.message;
  if (a.phase === 'rejected') return 'Not decided: ' + shortError(a.message.replace(/^Backend rejected: /, ''));
  const verdict = /\bblocked\b/.test(a.message) || e?.state === 'blocked' ? 'Blocked' : 'Allowed';
  if (a.scope === 'wine-always') return 'Always allow saved for this version and Wine prefix.';
  if (a.scope === 'wine-remember') return 'Allow saved for this Wine executable and prefix.';
  const grant = acknowledgedRetryGrant(a);
  if (grant) return grant.text + '.';
  return a.scope === 'for-a-while'
    ? a.leaseUntil
      ? `${verdict} for a while (until ${new Date(a.leaseUntil).toLocaleTimeString()}).`
      : `${verdict} for a while.`
    : a.rule
      ? `${verdict} · rule saved.`
      : `${verdict} once.`;
}
function temporaryDraft() {
  const e = currentEvent(), c = state.control;
  const seconds = temporarySeconds(durationChoice);
  if (!seconds || !e || cardLock(e) || e.temporaryRevision === undefined ||
      !c.scopedTemporaryDurations?.includes(seconds)) return;
  const match = offeredMatch(temporaryMatch, scopedTemporaryOffer(c, e));
  if (!match) return;
  const choice = { id: e.id, generation: c.generation, temporaryRevision: e.temporaryRevision,
    temporary_match: match, duration_seconds: seconds };
  const key = JSON.stringify([choice, selectedInstance, requestZoneRevision(), e.flow.network_scope,
    e.ask_rule, e.scoped_temporary, c.scopedTemporaryDurations]);
  return { choice, key };
}
function currentTemporary() {
  const draft = temporaryDraft();
  if (draft) return temporaryReview.reviewed(draft.key, decisionNow());
}
function scheduleTemporary() {
  clearTimeout(temporaryTimer);
  temporaryReview.reset();
  cardNote = undefined;
  const draft = temporaryDraft();
  if (draft) {
    temporaryReview.busy = true;
    temporaryTimer = setTimeout(async () => {
      if (draft.key !== temporaryDraft()?.key) {
        temporaryReview.reset();
      } else {
        await temporaryReview.prepare(draft.key, action =>
          window.flowgate.scopedTemporaryPreview({ ...draft.choice, action }));
      }
      updateDecisions();
    }, 100);
  }
  updateDecisions();
}
async function submitTemporary(id: string, action: ScopedTemporaryChoice['action']) {
  const draft = temporaryDraft(), preview = currentTemporary()?.[action];
  if (!draft || draft.choice.id !== id || !preview || (promptID && !promptLayoutReady)) return;
  const { generation } = draft.choice;
  const key = generation + ':' + id;
  temporaryReview.reset();
  localSubmitted.add(key);
  cardNote = undefined;
  updateDecisions();
  try {
    const result = await window.flowgate.scopedTemporary({ ...draft.choice, action, preview_token: preview.token });
    recordDecisionResult(cardResults, id, generation, state.control.generation,
      { text: result.message, detail: result.message, phase: result.phase });
    if (result.phase !== 'acknowledged' && state.control.generation === generation && currentEvent()?.id === id)
      cardNote = { id, text: result.message };
  } catch (error) {
    if (state.control.generation === generation && currentEvent()?.id === id)
      cardNote = { id, text: shortError(errorText(error)) };
  } finally {
    localSubmitted.delete(key);
    updateDecisions();
  }
}
function sessionKey() {
  const e = currentEvent();
  return JSON.stringify([selectedInstance, sessionMatch, e?.sessionRevision, e?.wine_process_session, e?.wine_execution, requestZoneRevision(),
    e?.attribution.owners, e?.ask_rule, e?.flow.network_scope]);
}
function currentSession() {
  const e = currentEvent();
  if (durationChoice === 'session' && e && processSessionOffer(state.control, e) && !cardLock(e))
    return sessionReview.reviewed(sessionKey(), decisionNow());
}
async function prepareSession() {
  const e = currentEvent();
  if (durationChoice !== 'session' || !e || !processSessionOffer(state.control, e) || cardLock(e)) return;
  const draft = { id: e.id, generation: state.control.generation,
    ...(e.wine_process_session === 'process' && { wine: true as const }), session_match: { ...sessionMatch } };
  const ready = sessionReview.prepare(sessionKey(), action =>
    window.flowgate.processSessionPreview({ ...draft, action }));
  cardNote = undefined;
  updateDecisions();
  await ready;
  updateDecisions();
}
async function submitSession(id: string, action: ProcessSessionChoice['action']) {
  const e = currentEvent();
  const review = currentSession()?.[action];
  if (!review || !e || e.id !== id || (promptID && !promptLayoutReady)) return;
  const generation = state.control.generation;
  const key = generation + ':' + e.id;
  const confirmation = { generation, id, action,
    ...(review.permission.lifetime === 'windows-process' && { wine: true as const }), session_match: { ...sessionMatch }, preview_token: review.token };
  sessionReview.reset();
  localSubmitted.add(key);
  cardNote = undefined;
  updateDecisions();
  try {
    const result = await window.flowgate.processSession(confirmation);
    recordDecisionResult(cardResults, id, generation, state.control.generation,
      { text: result.message, detail: result.message, phase: result.phase });
    if (result.phase !== 'acknowledged' && state.control.generation === generation && currentEvent()?.id === id)
      cardNote = { id, text: result.message };
  } catch (error) {
    if (state.control.generation === generation && currentEvent()?.id === id)
      cardNote = { id, text: shortError(errorText(error)) };
  } finally {
    localSubmitted.delete(key);
    updateDecisions();
  }
}
// Both surfaces present the same choice. A withdrawn capability leaves an
// unavailable choice until the user deliberately selects another duration.
function renderDuration(e: ViewEvent, now: number, count: number | undefined, similar: number,
                        pacing: boolean, leaseReason: string) {
  const duration = $<HTMLSelectElement>('decisionDuration');
  const summary = $('decisionScopeSummary');
  if (!summary) return;
  const wine = $<HTMLSelectElement>('wineAllowScope');
  const reported = !!e.attribution.reported_wine;
  const session = durationChoice === 'session';
  const timed = temporarySeconds(durationChoice);
  const timedOffer = scopedTemporaryOffer(state.control, e);
  const pair = currentTemporary();
  const review = currentSession();
  const locked = pacing || !!cardLock(e);
  const primary = !promptID || rememberOn || session || reported;
  const ended = endedRequest(e);
  const offered = !!processSessionOffer(state.control, e);
  if (duration) {
    duration.disabled = locked;
    for (const option of duration.options) {
      if (option.value === 'remember')
        option.disabled = !rememberMode() || !canManageRules(state.control) ||
          (e.attribution.permission_target?.kind === 'runtime-unverified' && !e.scope_previews['process-remember']);
      else if (option.value === 'session') option.disabled = !offered;
      else if (temporarySeconds(option.value)) option.disabled = !timedOffer ||
        !state.control.scopedTemporaryDurations?.includes(temporarySeconds(option.value));
      else if (option.value === 'once') option.disabled = ended || !e.scope_previews.once;
      else option.disabled = (!ended && state.control.scoped_temporary_capability === SCOPED_TEMPORARY_CAPABILITY) || !forAWhileMode() || !!leaseReason || !forAWhileDurations(state.control).includes(Number(option.value));
    }
  }
  const unavailable = !!duration && (duration.value !== durationChoice || !!duration.selectedOptions[0]?.disabled);
  const fixed = $('fixedScope');
  if (fixed) {
    fixed.hidden = (!!timed && !!$('temporaryFields')) || $('rememberPanel')?.hidden === false || (session && !!$('sessionFields'));
    fixed.classList.toggle('timed', forAWhileOn);
    setCardText($('fixedScopeTitle'), unavailable ? 'Scope unavailable'
      : forAWhileOn ? 'This process · fixed scope'
      : count ? 'This request · matching group for Block' : 'This request · fixed scope');
  }
  const timedFields = $('temporaryFields');
  if (timedFields) {
    timedFields.hidden = !timed;
    $('temporaryManage').hidden = !timed;
    $('temporaryRefresh').hidden = !!pair || temporaryReview.busy || !temporaryMatch.identity;
    for (const field of timedFields.querySelectorAll<HTMLSelectElement>('select'))
      field.disabled = locked || !timedOffer || field.options.length < 2;
    $<HTMLButtonElement>('temporaryRefresh').disabled = locked || !temporaryDraft() || temporaryReview.busy;
    $<HTMLButtonElement>('temporaryManage').disabled = !state.control.connected;
    $('temporaryDescription').hidden = !timed;
  }
  const explanation = $('sessionExplanation');
  if (explanation) {
    explanation.hidden = !session;
    $<HTMLButtonElement>('sessionRefresh').disabled = locked || !offered || sessionReview.busy;
  }
  const sessionFields = $('sessionFields');
  if (sessionFields) {
    sessionFields.hidden = !session;
    for (const field of sessionFields.querySelectorAll<HTMLInputElement>('select,button'))
      field.disabled = locked || !offered || (field.id === 'sessionRefresh' && sessionReview.busy);
  }
  for (const id of ['allow', 'block'] as const) {
    const main = $<HTMLButtonElement>(id);
    const quick = $<HTMLButtonElement>(id + 'ForAWhile');
    if (!main) continue;
    main.hidden = !primary;
    if (quick) quick.hidden = primary;
    const button = primary ? main : quick;
    if (!button || reported) continue;
    const verb = id === 'allow' ? 'Allow' : 'Block';
    if (timed) {
      setCardText(button, verb + ' ' + temporaryDuration(timed));
      button.disabled = locked || !pair;
      button.title = pair?.[id].permission.description || 'Review this temporary permission first.';
    } else if (session) {
      setCardText(button, verb + ' until exit');
      button.disabled = locked || !review;
      button.title = review?.[id].permission.description || 'Review this process permission first.';
    } else if (forAWhileOn) setCardText(button, verb + ' ' + durationLabel(forAWhileSeconds));
    else if (!rememberOn && chosenScope === 'once')
      setCardText(button, id === 'block' && count ? `Block ${count} once` : verb + ' once');
    else if (rememberOn && rememberFields.process && !rememberDuration)
      setCardText(button, verb + ' · process rule');
    if (unavailable || (durationChoice === 'remember' && !rememberOn)) button.disabled = true;
  }
  // Daemon previews last at most 30 seconds. Rounding and the clock
  // offset between list and preview must not suggest an extra second.
  const reviewSeconds = (expiry: number) => Math.min(30, Math.max(0, Math.ceil((expiry - decisionNow()) / 1000)));
  let text = '', matches = '';
  if (reported) {
    text = wine?.value && wine.value !== 'once' ? 'Allow scope only · Block applies once' : 'Reported identity · this request only';
  } else if (unavailable) {
    text = ended ? 'Request ended · choose a supported future permission' : 'Option unavailable · choose another duration';
  } else if (timed) {
    const permission = pair?.allow.permission;
    let detail = '';
    if (pair && permission) {
      if (pair.allow.matching === pair.block.matching) matches = 'Est. ' + pair.allow.matching + ' matching';
      const cap = permission.policy_expires_at;
      const limit = cap ? ' · Ends by ' + new Date(cap).toLocaleTimeString() : '';
      text = temporarySummary(permission) + ' · Retries included · No saved rule' + limit;
      const warning = $('decisionWarning');
      if (warning) {
        const fixed = permission.identity_scope === 'application'
          ? permission.wine_execution ? 'Verified launches in this prefix and server only'
            : 'Each launch must verify as this application revision'
          : 'Saved rules still apply';
        setCardText(warning, [fixed, cardNote?.id === e.id && cardNote.text].filter(Boolean).join(' · '));
      }
      const remaining = reviewSeconds(temporaryReview.expires());
      if ($('promptCountdown')) setCardText($('promptCountdown'), 'Review · ' + remaining + ' s');
      detail = [
        'Up to ' + temporaryDuration(timed, true) + ' from confirmation. Applies to eligible pending requests and future retries that would ask.',
        'Confirmation requires the requesting process. Each instance must verify independently against this revision and user.',
        'Matching counts are estimates. Saved rules take precedence. Discarded packets cannot be recovered.',
        'Ends on revocation or daemon restart and may end earlier if verification, policy or network changes. Open connections may continue.',
        'Only the same address family, local address, network and interface can match.',
        pair.allow.permission.description, pair.block.permission.description,
      ].join(' ');
    } else text = !temporaryMatch.identity ? 'Choose application scope to include other verified instances and launches'
      : temporaryReview.busy ? 'Checking temporary scope…'
      : temporaryReview.message.replace(/^Error: /, '') || (decisionNow() >= temporaryReview.expires() ? 'Review expired' : 'Review changed') + ' · Refresh review';
    setCardText($('temporaryDescription'), detail || text);
    if ($('permissionScope')) setCardText($('permissionScope'), 'Temporary · ' + temporaryDuration(timed, true));
    if ($('permissionTarget')) setCardText($('permissionTarget'), permission?.application_name || text);
    if ($('scopePreview')) setCardText($('scopePreview'), text);
  } else if (session) {
    const p = review?.allow.permission;
    const owner = p?.wine_execution ? 'Windows PID ' + p.wine_execution.windows_pid : 'Linux PID ' + p?.pid;
    if (p && review) {
      const match = review.allow.matching;
      if (match === review.block.matching) matches = match + (match === 1 ? ' match at review' : ' matches at review');
      const port = p.direction === 'incoming' ? 'local port' : 'remote port';
      text = [owner, p.remote_address === '*' ? 'Any address' : 'This address',
        p.service_port ? port + ' ' + p.service_port : 'any ' + port, 'Matching retries until exit'].join(' · ');
    } else text = sessionReview.busy ? 'Checking process scope…' :
      sessionReview.message || (decisionNow() >= sessionReview.expires() ? 'Review expired' : 'Review changed');
    const effect = 'Saved rules still apply · Open connections may stay active';
    if ($('decisionWarning') && p)
      setCardText($('decisionWarning'), [effect, cardNote?.id === e.id && cardNote.text].filter(Boolean).join(' · '));
    const remaining = reviewSeconds(sessionReview.expires());
    if (p && $('promptCountdown')) setCardText($('promptCountdown'), 'Review · ' + remaining + ' s');
    if ($('permissionScope')) setCardText($('permissionScope'), p ? 'Until this process exits' : text);
    if ($('permissionTarget')) setCardText($('permissionTarget'), p ? p.application_name + ' · ' + owner : text);
    if ($('scopePreview')) setCardText($('scopePreview'), p ? processSessionScope(p) : text);
    const details = $('sessionDescription');
    if (details) setCardText(details, p
      ? [owner + ' · ' + processSessionScope(p) + '.',
          ...(p.wine_execution ? [p.description, review!.block.permission.description] : []), 'Local ' + p.local_address + ' · ' + p.network_zone + ' · interface ' + p.interface_index + '.',
          'Review expires in ' + remaining + ' s. Applies to matching pending and new requests that would ask. Saved rules take precedence. Existing connections may stay open. Ends on process exit, lost verification, policy or network changes, manual revocation or controller restart.'].join(' ')
      : text);
  } else if (forAWhileOn) {
    text = (ended ? 'Future requests only · ' : '') +
      'This process · any address and port · TCP and UDP · this direction';
  } else if (rememberOn) {
    const preview = validReviews(now) ? decisionReviews.allow : undefined;
    if (preview) {
      const f = preview.rule.filter;
      text = [rememberFields.process ? 'Process rule' : 'Saved rule',
        f.remote_address === '*' || (!f.remote_address && !f.remote) ? 'Any address' : 'This address',
        (e.flow.direction === 'incoming' ? f.local_port : f.remote_port || f.remote) ? 'This service' : 'Any port',
        f.protocol === '*' ? 'TCP and UDP' : f.protocol.toUpperCase(),
        preview.network_zone === 'any' ? 'Any network' : zoneLabel(preview.network_zone)].join(' · ');
    } else text = ended ? 'Future connections only · review in Details' : 'Review saved rule in Details';
  } else if (count) {
    matches = count + (similar > count ? ' of ' + similar : '') + ' matching requests';
    text = 'Allow covers one · ▾ to block one · New attempts may ask again';
  } else if (similar > 1) text = 'One request only · other requests may remain pending';
  else if (!ended && !e.local_peer && durationChoice === 'once' && e.scope_previews.once &&
           !offered && (e.process_session === 'unsupported' || e.wine_process_session === 'unsupported') && windowsName(e.attribution)) {
    const scope = e.flow.protocol === 'tcp' ? 'Once · this TCP connection' : 'Once · this flow';
    text = scope + ' · Process duration unavailable';
  }
  if (!text && durationChoice === 'once' && timedOffer) text = 'New attempts may ask again';
  const caption = $('durationCaption');
  if (caption && promptID) {
    // At very short logical heights the countdown in the scrolling card can
    // be off screen. Keep the same review deadline next to the selector.
    const expiry = pair ? temporaryReview.expires() : review ? sessionReview.expires() : Infinity;
    const short = window.innerHeight < 260 && Number.isFinite(expiry);
    setCardText(caption, short ? 'Review ' + reviewSeconds(expiry) + ' s' : 'Apply to');
    caption.classList.toggle('review-time', short);
  }
  const matching = $('requestMatches');
  if (matching) setCardText(matching, matches);
  if (session && !review && !sessionReview.busy && !locked && offered) {
    const refresh = $('refreshSessionChoice');
    if (refresh) refresh.hidden = false;
  } else if ($('refreshSessionChoice')) $('refreshSessionChoice').hidden = true;
  setCardText(summary, text);
  summary.title = text;
}
async function submitGroup(id: string, choice: BlockGroupChoice) {
  const e = currentEvent();
  if (!e || e.id !== id || (promptID && !promptLayoutReady) ||
      !sameChoice(choice, onceGroup(e, decisionNow())?.choice)) return;
  const keys = choice.ids.map(member => choice.generation + ':' + member);
  keys.forEach(key => localSubmitted.add(key));
  cardNote = undefined;
  updateDecisions();
  try {
    const result = await window.flowgate.blockGroupOnce(choice);
    recordDecisionResult(cardResults, id, choice.generation, state.control.generation,
      { text: result.message, detail: result.message, phase: result.phase });
  } catch (error) {
    if (choice.generation === state.control.generation && currentEvent()?.id === id)
      note(e, shortError(errorText(error)), errorText(error));
  } finally {
    // Main locks every member through the post-decision list and publishes
    // mixed or unknown outcomes independently of this card's lifetime.
    keys.forEach(key => localSubmitted.delete(key));
    updateDecisions();
  }
}
async function decideFromCard(id: string, action: 'allow' | 'block', temporaryAction = false, wineScope?: WineAllowScope) {
  syncRememberScope();
  const e = currentEvent();
  if (durationChoice === 'session' || temporarySeconds(durationChoice)) return;
  if (!e || e.id !== id || cardLock(e) || (Boolean(promptID) && !promptLayoutReady))
    return;
  if (!e.attribution.reported_wine && promptID && !temporaryAction && (!rememberMode() || !rememberOn)) return;
  if (e.attribution.reported_wine) {
    if (!actionable(e, 'once') && !canReviewWineRetries(e, wineScope)) return;
    rememberOn = false;
    forAWhileOn = false;
    chosenScope = 'once';
  }
  const directLease = temporaryAction && !popupTemporaryOnce;
  const scope = temporaryAction ? (directLease ? 'for-a-while' : 'once') : chosenScope;
  if (temporaryAction && scope === 'once' && !actionable(e, scope)) return;
  const plan = promptPlan(e, action, {
    generation: state.control.generation,
    zoneRevision: requestZoneRevision() || '',
    capabilities: state.control.capabilities,
    wineScope,
    serverNow: state.control.serverNow,
    forAWhile: directLease || forAWhileOn,
    forAWhileSeconds,
    remember: !temporaryAction && rememberMode() && rememberOn,
    fields: rememberFields,
    duration: rememberDuration,
    pairIds: localPairView(e, state.control.events, state.control.capabilities)?.pairIds,
  });
  if (plan.kind === 'unavailable') return note(e, plan.note);
  if (plan.kind === 'pair') {
    // One click answers both hooks of this exact connection (Once); the backend
    // confirms the pair and returns both verdicts, or refuses without a change.
    if (!state.control.connected || !canDecide(state.control)) return;
    const keys = plan.choice.ids.map((x) => state.control.generation + ':' + x);
    if (keys.some((k) => localSubmitted.has(k))) return;
    keys.forEach((k) => localSubmitted.add(k));
    cardNote = undefined;
    updateDecisions();
    try {
      const r = await window.flowgate.decidePair(plan.choice);
      if (r.phase === 'rejected') keys.forEach((k) => localSubmitted.delete(k));
      const outcome = pairSubmissionOutcome(r, action);
      recordDecisionResult(cardResults, e.id, plan.choice.generation, state.control.generation,
        { text: outcome.text, detail: outcome.detail, phase: r.phase });
    } catch (error) {
      keys.forEach((k) => localSubmitted.delete(k));
      note(e, shortError(errorText(error)), errorText(error));
    }
    updateDecisions();
    return;
  }
  if (plan.kind === 'ended-lease') {
    // A process lease only: the ended request is never decided or delivered.
    if (endedLeaseBusy.has(e.id) || endedLeaseDone.has(e.id)) return;
    endedLeaseBusy.add(e.id);
    cardNote = undefined;
    updateDecisions();
    try {
      const r = await window.flowgate.requestForAWhile(plan.choice);
      endedLeaseDone.add(e.id);
      cardResults.set(e.id, { text: endedLeaseResult(r.lease), detail: r.message });
    } catch (error) {
      note(e, shortError(errorText(error)), errorText(error));
    } finally {
      endedLeaseBusy.delete(e.id);
      updateDecisions();
    }
    return;
  }
  if (plan.kind === 'request-rule') {
    // Never a decision for the ended request: a rule for future connections.
    if (!state.control.connected || !canManageRules(state.control))
      return note(e, 'Rule management is unavailable.');
    if (ruleBusy.has(e.id)) return;
    ruleBusy.add(e.id);
    cardNote = undefined;
    updateDecisions();
    try {
      const outcome = await endedFlow.save(plan.choice, state.control.serverNow || Date.now());
      if (outcome.phase === 'saved') cardResults.set(e.id, { text: outcome.text, detail: outcome.detail });
      else {
        cardNote = { id: e.id, text: outcome.text, detail: outcome.detail };
        if (outcome.phase === 'refused' && !endedFlow.pinned.has(e.id)) void prepareRequestRule();
      }
    } finally {
      ruleBusy.delete(e.id);
      updateDecisions();
    }
    return;
  }
  if (!actionable(e, scope) && !canReviewWineRetries(e, wineScope)) return;
  const reviewRequired = !wineScope && !temporaryAction && needsDecisionReview();
  const preview = decisionReviews[action];
  if (
    reviewRequired &&
    (!preview || !validReviews(decisionNow()))
  )
    return;
  const decision = (wineScope || e.attribution.reported_wine || temporaryAction) ? plan.decision : decisionFor(action, e, reviewRequired ? preview : undefined),
    key = state.control.generation + ':' + e.id;
  localSubmitted.add(key);
  cardNote = undefined;
  updateDecisions();
  try {
    const result = await window.flowgate.decide(decision);
    recordDecisionResult(cardResults, e.id, decision.generation, state.control.generation, { text: shortAttempt(result, e), detail: result.message, phase: result.phase });
  } catch (error) {
    // Thrown before or instead of a decision (e.g. For a while refused): nothing
    // was decided, so the request stays answerable with another choice.
    localSubmitted.delete(key);
    const message = errorText(error);
    if (
      message.startsWith(REMEMBER_REVIEW_CHANGED) &&
      state.control.generation === decision.generation &&
      currentEvent()?.id === e.id &&
      preview && (!decisionReviews[action] || decisionReviews[action]?.token === preview.token)
    ) {
      // Explicit pre-write refusal. Renew the preview only. A second click
      // on the reviewed rule is always required to submit another decision.
      cardNote = { id: e.id, text: 'Review changed · confirm again', detail: message.slice(REMEMBER_REVIEW_CHANGED.length) };
      void prepareDecisions();
    } else {
      note(e, directLease && message.startsWith('process_scope_unavailable:')
        ? 'For a while needs one verified running process.'
        : shortError(message), message);
    }
  }
  updateDecisions();
}
const ruleBusy = new Set<string>();
// Details view of the request card stays open across rebuilds of the same request.
let detailsOpenFor = '';
// The verified game's own Activity application (for its icon), never a target.
function gameApplication(e: ViewEvent): Application | undefined {
  if (state.prompt) return state.prompt.gameApplication;
  const p = verifiedLaunch(e.attribution.provenance);
  if (!p) return;
  const game = Object.values(state.observation.activity?.processes || {}).find(
    (x) => x.provenance?.group === p.group && x.provenance?.role === 'game' && verifiedLaunch(x.provenance),
  );
  return game?.application?.key ? game.application : undefined;
}
// Temporary decisions (For a while leases), keyed so an open disclosure stays open.
function renderLeases(container: HTMLElement | null, leases: ProcessLease[], ownEvent = '') {
  if (!container) return;
  const now = state.control.serverNow || Date.now(),
    keep = new Set(leases.map((l) => l.id));
  for (const old of [...container.querySelectorAll<HTMLElement>('details[data-lease]')])
    if (!keep.has(old.dataset.lease!)) old.remove();
  for (const lease of leases) {
    let box = container.querySelector<HTMLDetailsElement>(`details[data-lease="${CSS.escape(lease.id)}"]`);
    if (!box) {
      box = element('details', '', 'lease');
      box.dataset.lease = lease.id;
      const summary = element('summary', '', 'lease-line');
      const list = element('dl', '', 'connection-fields');
      for (const [label, value] of leaseDetails(lease)) field(list, label, value);
      box.append(summary, list);
      container.append(box);
    }
    const summary = box.querySelector('summary')!;
    summary.id = lease.event_id === ownEvent && ownEvent ? 'leaseLine' : '';
    summary.textContent = leaseLine(lease, now);
    summary.title = FOR_A_WHILE_TOOLTIP;
  }
  container.hidden = leases.length === 0;
}
// Both surfaces review the selected rule draft.
function renderRuleSummary(e: ViewEvent | undefined, now: number, ruleMode: boolean) {
  const panel = $('rememberPreview');
  if (!panel) return;
  const jump = $('promptReviewJump');
  let summary;
  if (e && needsDecisionReview() && !cardLock(e) && !e.attribution.reported_wine) {
    if (ruleMode) {
      const { allow, block } = endedFlow.reviews;
      if (allow && block && !ruleChecking && !ruleMessage && !endedFlow.saved.has(e.id) &&
          !endedFlow.pinned.has(e.id) && endedFlow.fresh(ruleChoice(e, 'allow'), now) &&
          endedFlow.fresh(ruleChoice(e, 'block'), now)) {
        summary = describeRemember(e, allow, block);
      }
    } else if (actionable(e) && validReviews(now)) {
      summary = describeRemember(e, decisionReviews.allow!, decisionReviews.block!);
    }
  }
  const message = !summary && e && !cardLock(e) && !e.attribution.reported_wine && needsDecisionReview()
    ? ruleMode ? ruleMessage : rememberBlockReason(e, now)
    : '';
  // Keep the scroll position during renewal of an unchanged draft.
  const draft = reviewKey(false);
  const renewing = !!message && !ruleMode && !reviewRequested && !reviewMessage && !!reviewFor &&
    (panel.dataset.reviewed === draft || (reviewChecking && requestedDraft === draft)) && actionable(e);
  if (jump) jump.hidden = !$('rememberPanel') || $('rememberPanel').hidden;
  if (renewing && refreshingSince === undefined) {
    refreshingSince = performance.now();
    refreshNotice = setTimeout(updateDecisions, refreshGrace + 1);
  } else if (!renewing) {
    refreshingSince = undefined;
    clearTimeout(refreshNotice);
  }
  const quick = refreshingSince !== undefined && performance.now() - refreshingSince < refreshGrace;
  panel.setAttribute('aria-busy', String(renewing));
  $('decisionActions')?.toggleAttribute('data-refreshing', quick);
  if (quick) return;
  panel.toggleAttribute('data-renewing', renewing);
  // Keep the verified rule count beside its scope, separate from the
  // whole queue. Neither the scope text nor the packet warning reflows.
  const showCount = promptID && jump && !jump.hidden && summary?.matches !== undefined;
  if (jump) {
    const label = showCount && summary ? 'Rule scope · ' + summary.matches + (summary.matches === 1 ? ' match' : ' matches') : 'Rule scope';
    if (jump.textContent !== label) jump.textContent = label;
    jump.toggleAttribute('data-multiple', !!showCount && !!summary?.broad);
  }
  const warning = $('ruleWarning');
  if (warning) {
    warning.toggleAttribute('data-important', !!message || (!showCount && !!summary?.broad));
    const notice = summary ? [summary.notice, !showCount && summary.broad && summary.impact].filter(Boolean).join(' · ') : message;
    if (warning.textContent !== notice) warning.textContent = notice;
  }
  if (renewing) return;
  panel.dataset.reviewed = summary && !ruleMode ? draft : '';
  paintRemember(panel, summary, message);
}
function showUDPEffects(container: HTMLElement, ...options: (UDPDecisionInfo | undefined)[]) {
  const effects = options.filter((o): o is UDPDecisionInfo => !!o);
  const key = JSON.stringify(effects);
  if (key === container.dataset.content) return;
  container.dataset.content = key;
  container.hidden = !effects.length;
  container.replaceChildren();
  for (const info of effects) {
    const group = element('section', '', 'udp-decision');
    group.append(element('strong', info.title));
    if (info.scope) group.append(element('span', info.scope, 'udp-decision-scope'));
    const rows = element('dl');
    for (const [action, text] of [['Allow', info.allow], ['Block', info.block]]) {
      rows.append(element('dt', action), element('dd', text));
    }
    group.append(rows);
    if (info.legacy) {
      const legacy = element('details');
      legacy.append(element('summary', 'Daemon explanation'), element('p', info.legacy));
      group.append(legacy);
    }
    container.append(group);
  }
}

function setCardText(node: HTMLElement, value: string) {
  if (node.textContent !== value) node.textContent = value;
}
function updatePromptNavigation(e: ViewEvent | undefined) {
  if (promptID && $('dismiss')) {
    const other = state.prompt?.nextGroups ?? 0;
    const dismiss = $('dismiss');
    dismiss.dataset.nextRequest = String(other > 0);
    setCardText(dismiss, other ? 'Next request'
      : e && awaiting(e) && !cardLock(e) ? 'Decide later' : 'Close');
    dismiss.title = other ? 'Show the next pending group without deciding this request.' :
      'Dismiss without deciding. The deadline stays. This group won’t reopen automatically.';
  }
  if ($('promptPending')) setCardText($('promptPending'), `Pending requests (${state.prompt?.pendingRequests ?? state.prompt?.pendingGroups ?? 0})`);
}
function updateDecisions() {
  const e = currentEvent(),
    keepPresentation = keepPromptPresentation(e),
    now = decisionNow(),
    groups = !promptID && state.control.connected ? requestGroups(state.control.events) : [],
    similar = state.prompt?.similar ?? (e ? groups.find((g) => g.key === groupKey(e))?.count ?? 0 : 0);
  // Remember needs a verified application, or an explicitly offered process scope.
  const runtimeUnverified = e?.attribution.permission_target?.kind === 'runtime-unverified';
  const processRemember = runtimeUnverified && !endedRequest(e) && !!e?.scope_previews['process-remember'];
  if (runtimeUnverified && !processRemember) rememberOn = false;
  syncRememberScope();
  updatePromptNavigation(e);
  const nextGroup = onceGroup(e, now);
  if (displayedFor === selectedInstance && !sameChoice(displayedGroup?.choice, nextGroup?.choice))
    groupChangedAt = performance.now();
  displayedFor = selectedInstance;
  displayedGroup = nextGroup;
  const count = displayedGroup?.choice.ids.length;
  const groupDetail = e && count ? onceGroupDetail(e, count, similar) : '';
  if ($('onceScope') && e) setCardText($('onceScope'), groupDetail || e.scope_previews.once || '');
  if (!promptID) {
    const leases = activeLeases(state.control.processLeases, now);
    renderLeases($('leaseRows'), leases);
    const sessions = renderSessions($('sessionRows'), state);
    const scoped = renderTemporary($('scopedTemporaryRows'), state, now);
    if ($('temporaryDecisions')) $('temporaryDecisions').hidden = !leases.length && !sessions && !scoped;
    renderTemporary($('appTemporaryRows'), state, now, currentRows.get(selected) ?? null);
    renderSessions($('appSessionRows'), state, currentRows.get(selected) ?? null);
  }
  renderLeases($('leaseInfo'), leasesForRequest(state.control.processLeases, e, now), e?.id);
  if ($('similarRequests'))
    $('similarRequests').textContent =
      similar > 1 ? `+${similar - 1} similar requests` : 'None';
  if ($('similarRequests'))
    $('similarRequests').title = similar > 1 ? 'Grouped requests may have different rule matches.' : '';
  if ($('askSource') && e) $('askSource').textContent = askSource(e, state.control.rules);
  const ended = endedRequest(e),
    ruleMode = endedRuleMode(e),
    instanceEnded = processInstanceEnded(e),
    ruleDone = !!e && (endedFlow.saved.has(e.id) || cardResults.get(e.id)?.text === ENDED_RULE_RESULT),
    rulePinned = !!e && endedFlow.pinned.has(e.id),
    pacing = Boolean(promptID) && !promptLayoutReady,
    remembering = rememberMode() && rememberOn,
    temporary = forAWhileOn && forAWhileMode() && !remembering,
    leaseMode = endedLeaseAvailable(e, state.control.capabilities),
    liveLeaseUnavailable = liveLeaseReason(e, state.control.capabilities),
    leaseDone = !!e && endedLeaseDone.has(e.id),
    unverifiable = e ? ruleUnverifiable.get(e.id) : undefined;
  const leaseAvailable = leaseMode && !leaseDone && state.control.connected && canDecide(state.control);
  const unverifiableHint = promptID
    ? IDENTITY_UNVERIFIABLE_TEXT.replace('Choose Remember', 'Use Allow always or Block always')
    : IDENTITY_UNVERIFIABLE_TEXT;
  const ordinaryUDP = e?.flow.protocol === 'udp' && !e.attribution.reported_wine;
  // A review-only click can invite confirmation only for the pair it fetched.
  if (cardNote?.reviewToken && (cardNote.reviewToken !== decisionReviews.allow?.token || !validReviews(now)))
    cardNote = undefined;
  if (reviewFor && reviewFor !== reviewKey()) {
    const tracksMatches = state.control.capabilities?.includes(DECISION_IMPACT_CAPABILITY);
    clearCardReviews();
    if (!ended && needsDecisionReview() && actionable(e)) {
      autoReviewAt = performance.now();
      if (!tracksMatches) return void prepareDecisions();
      if (scheduleReplacement(autoReviewAt)) return;
    }
  }
  const liveUDP = ordinaryUDP && !ended && e.state === 'awaiting-decision' && e.remainingMs > 0;
  const onceCopy = liveUDP && durationChoice === 'once' && chosenScope === 'once'
    ? udpOnce(e) : undefined;
  const ruleCopy = liveUDP && needsDecisionReview() && validReviews(now)
    ? udpRemember(e, decisionReviews, now) : undefined;
  const onceNote = $('udpOnceNote');
  if (onceNote && !keepPresentation) showUDPEffects(onceNote, onceCopy);
  // Live Remember: a review that no longer matches (zones, fields, expiry duration
  // changed) or that expired is renewed automatically, at most every 2 s.
  if (!ended && !e?.attribution.reported_wine && needsDecisionReview() && actionable(e) && !reviewChecking && !reviewMessage && !reviewRequested) {
    const fresh = validReviews(now);
    if (!fresh && performance.now() - autoReviewAt > 2000) {
      autoReviewAt = performance.now();
      clearTimeout(reviewTimer);
      reviewTimer = setTimeout(() => void prepareDecisions(), 0);
    }
  }
  if (ruleMode && remembering && !ruleDone && !rulePinned && !ruleChecking && !unverifiable && !(rememberFields.process && instanceEnded)) {
    // Review (again) when missing or expired; a refusal waits for Refresh review,
    // and re-reviews are spaced so an odd preview can never loop.
    const key = ruleKey(e);
    if (
      (ruleMessageFor !== key || !ruleMessage) &&
      performance.now() - ruleReviewedAt > 2000 &&
      !(['allow', 'block'] as const).every((a) => endedFlow.fresh(ruleChoice(e!, a), now))
    ) {
      ruleReviewedAt = performance.now();
      scheduleRequestRule(0);
    }
  }
  for (const id of ['allow', 'block'] as const) {
    const b = $<HTMLButtonElement>(id);
    if (!b || (!promptID && temporarySeconds(durationChoice))) continue;
    const ruleHint = id === 'allow' ? 'Save an Allow rule for this scope.' : 'Save a Block rule for this scope.';
    if (promptID && !remembering && durationChoice !== 'session') {
      b.disabled = true;
      b.title = '';
      continue;
    }
    const review = decisionReviews[id];
    if (promptID && remembering && !e?.attribution.reported_wine) {
      const verb = id === 'allow' ? 'Allow' : 'Block';
      setCardText(b, rememberDuration ? verb + ' rule · ' + durationLabel(rememberDuration)
        : rememberFields.process ? verb + ' until exit' : verb + ' always');
    } else if (!promptID && !e?.attribution.reported_wine) {
      const verb = id === 'allow' ? 'Allow' : 'Block';
      b.textContent = count ? (id === 'block' ? `Block ${count} once` : 'Allow once') : !remembering ? verb
        : rememberDuration ? verb + ' · ' + durationLabel(rememberDuration)
        : rememberFields.process ? verb + ' until exit' : verb + ' always';
    }
    if (ended && temporary) {
      // For a while on an ended request: creates the process lease only.
      b.disabled =
        pacing || !leaseMode || leaseDone || endedLeaseBusy.has(e!.id) || !state.control.connected || !canDecide(state.control);
      b.title = leaseMode
        ? `${actionWord(id)} future connections from Linux PID ${e!.request_rule?.pid ?? ''} for a while.`
        : endedLeaseReason(e, state.control.capabilities);
      continue;
    }
    if (ended) {
      const pinned = e && endedFlow.pinned.get(e.id);
      b.disabled =
        pacing ||
        !ruleMode ||
        !remembering || !!ruleMessage ||
        ruleDone ||
        ruleBusy.has(e!.id) ||
        endedLeaseBusy.has(e!.id) ||
        !!unverifiable ||
        !state.control.connected ||
        !canManageRules(state.control) ||
        (rememberFields.process && instanceEnded) ||
        (pinned ? pinned.action !== id : !endedFlow.fresh(ruleChoice(e!, id), now));
      const effect = tcpBlockWarning(endedFlow.reviews[id]?.rule);
      if (promptID) b.title = [ruleHint, 'This request has ended.', effect].filter(Boolean).join(' ');
      else if (!keepPresentation)
        b.title = !remembering ? ENDED_NEEDS_REMEMBER : unverifiable ? unverifiableHint
          : [ruleHint, 'This request has ended.', effect].filter(Boolean).join(' ');
      continue;
    }
    if (reviewOnClick(e)) {
      if (!promptID) b.textContent += '…';
      b.title = 'Review the current rule. Confirm separately to save it.';
      b.disabled = pacing;
      continue;
    }
    b.disabled =
      pacing ||
      !actionable(e) ||
      (temporary && !!liveLeaseUnavailable) ||
      (needsDecisionReview() && !validReviews(now));
    const effects = ruleCopy || (!promptID && onceCopy);
    b.title = count && !promptID && id === 'block' ? groupDetail : effects ? [effects.title, effects.scope, effects[id]].join(' · ')
      : promptID ? [ruleHint, tcpBlockWarning(review?.rule)].filter(Boolean).join(' ') : needsDecisionReview()
      ? rememberBlockReason(e, now) || splitPreview(review?.scope_preview || '').preview || 'Review required'
      : temporary
        ? liveLeaseUnavailable || FOR_A_WHILE_TOOLTIP
        : rememberMode()
          ? (e?.scope_previews.once || (ordinaryUDP ? 'UDP scope unavailable' : 'Once: this connection attempt only')) + ' · creates no rule'
          : e?.scope_previews[chosenScope] || '';
  }
  const locked =
    pacing ||
    !e ||
    !!e.attempt ||
    ended ||
    localSubmitted.has(state.control.generation + ':' + e.id) ||
    !state.control.connected ||
    !canDecide(state.control) ||
    e.state !== 'awaiting-decision' ||
    e.remainingMs <= 0;
  const scope = $<HTMLSelectElement>('scope');
  if (scope) scope.disabled = locked;
  if (processRemember) {
    rememberFields = { ...rememberFields, process: true };
    const processBox = document.querySelector<HTMLInputElement>('#rememberPanel input[data-field=process]');
    if (processBox) processBox.checked = true;
  }
  const scopeLine = $('permissionScope');
  if (scopeLine)
    scopeLine.textContent =
      (rememberOn ? scopeLine.dataset.remember : forAWhileOn
        ? `For a while: ${ended ? (endedLeaseReason(e, state.control.capabilities) || forAWhileNote(forAWhileSeconds)) : (liveLeaseUnavailable || forAWhileNote(forAWhileSeconds))}`
        : scopeLine.dataset.once) ||
      scopeLine.textContent;
  const leaseReason = ended ? endedLeaseReason(e, state.control.capabilities) : liveLeaseUnavailable;
  for (const id of ['allowForAWhile', 'blockForAWhile']) {
    const button = $<HTMLButtonElement>(id);
    if (!button || temporarySeconds(durationChoice)) continue;
    const action = id === 'allowForAWhile' ? 'Allow' : 'Block';
    if (popupTemporaryOnce) {
      setCardText(button, count && action === 'Block' ? `Block ${count} once` : action + ' once');
      button.disabled = pacing || !actionable(e, 'once');
      if (!keepPresentation)
        button.title = count && action === 'Block' ? groupDetail : onceCopy
          ? [onceCopy.title, onceCopy.scope, id === 'allowForAWhile' ? onceCopy.allow : onceCopy.block].join(' · ')
          : ordinaryUDP ? `${action} once · UDP scope unavailable` : `${action} this connection only.`;
      continue;
    }
    setCardText(button, action + ' process · ' + durationLabel(forAWhileSeconds));
    button.disabled = pacing || !!leaseReason || (ended
      ? leaseDone || endedLeaseBusy.has(e!.id) || ruleBusy.has(e!.id) || !state.control.connected || !canDecide(state.control)
      : !actionable(e, 'for-a-while'));
    if (!keepPresentation)
      button.title = leaseReason ? '' : `${action} connections from this process for ${durationLabel(forAWhileSeconds)}.`;
  }
  const showLease = (promptID ? !popupTemporaryOnce : temporary) && (!ended || leaseMode) && !leaseDone;
  if (!keepPresentation && $('forAWhileNote')) {
    $('forAWhileNote').hidden = !showLease || Boolean(promptID && leaseReason);
    $('forAWhileNote').textContent = forAWhileNote(forAWhileSeconds) +
      (liveUDP ? ' Queued packet effect unavailable for this option.' : '');
  }
  if (!keepPresentation && $('forAWhileExpiry'))
    $('forAWhileExpiry').textContent = showLease && !leaseReason ? expiryPreview(forAWhileSeconds, now) : '';
  const panel = $('rememberPanel');
  if (panel) {
    if (!keepPresentation)
      panel.hidden = !remembering || (runtimeUnverified && !processRemember) || (ended && !ruleMode && !cardLock(e));
    if (promptID && !keepPresentation) $('rememberScope').hidden = !remembering;
    for (const input of panel.querySelectorAll<HTMLInputElement>('input[data-field]')) {
      if (promptID && !keepPresentation) input.parentElement!.hidden = !remembering;
      if (input.dataset.field === 'application') continue;
      if (!ruleMode) {
        const zoneBlocksProcess = decisionZone !== 'any' && input.dataset.field === 'process';
        input.disabled = !remembering || locked || input.dataset.available !== 'true' ||
          ((processRemember || zoneBlocksProcess) && input.dataset.field === 'process');
        if (promptID && input.dataset.field === 'process' && input.dataset.available === 'true')
          input.parentElement!.title = zoneBlocksProcess ? 'Process rules require Any network.'
            : 'Only this process instance. Inactive when it exits.';
        continue;
      }
      const endedProcess = input.dataset.field === 'process' && instanceEnded;
      // Never silently unchecked: an ended process stays checked until the user unchecks it.
      input.disabled =
        ruleDone || rulePinned || input.dataset.available !== 'true' || (endedProcess && !input.checked);
      if (endedProcess && !keepPresentation)
        input.parentElement!.title =
          'Process ended. Clear Process to use application scope.';
      if (!keepPresentation) input.parentElement!.classList.toggle('instance-ended', endedProcess);
    }
    const duration = $<HTMLSelectElement>('rememberDuration');
    if (duration) {
      duration.disabled = ruleMode ? ruleDone || rulePinned : locked;
      for (const option of duration.options)
        option.disabled = !ruleMode && !e?.scope_previews[rememberScope(Number(option.value))];
    }
    const allowReview = ruleMode && e ? endedFlow.reviews.allow : undefined;
    $('rememberSummary').textContent = ruleMode
      ? ruleDone || unverifiable
        ? ''
        : rememberFields.process && instanceEnded
          ? ''
          : ruleChecking
            ? 'Checking rule…'
            : allowReview && endedFlow.fresh(ruleChoice(e!, 'allow'), now)
              ? ['This request has ended.', tcpBlockWarning(endedFlow.reviews.block?.rule)].filter(Boolean).join(' ')
              : ruleMessage
                ? ''
                : 'Rule review required.'
      : rememberBlockReason(e, now);
  }
  if ($('refreshDecision')) {
    const refresh = $<HTMLButtonElement>('refreshDecision');
    const failed = ruleMode ? !!ruleMessage : !!reviewMessage;
    // Legacy scope list keeps its explicit review button; Remember shows it only to recover.
    if (!keepPresentation) refresh.hidden = rememberMode()
      ? (ended && !ruleMode) || !failed || ruleDone || !!unverifiable
      : !needsDecisionReview() || ended;
    refresh.disabled = ruleMode ? ruleChecking || rulePinned : reviewChecking || !actionable(e);
  }
  if ($('scopePreview')) {
    // Include the Block effect even when the shared scope comes from Allow.
    const reviews = ruleMode ? endedFlow.reviews : needsDecisionReview() ? decisionReviews : undefined;
    const text = reviews
      ? [reviews.allow?.scope_preview ?? reviews.block?.scope_preview ?? 'Review required',
          reviews.allow && tcpBlockWarning(reviews.block?.rule)].filter(Boolean).join(' ')
      : e?.scope_previews[chosenScope] || 'Authoritative scope unavailable; decisions disabled.';
    const split = splitPreview(text);
    $('scopePreview').textContent = split.preview || '—';
    if ($('ruleOverlaps')) $('ruleOverlaps').textContent = split.overlaps.join('\n') || 'None reported';
  }
  const zone = $<HTMLSelectElement>('decisionZone');
  if (zone) {
    zone.disabled = locked || !!scope?.disabled || !needsDecisionReview() || processRemember || (remembering && rememberFields.process);
    zone.title = needsDecisionReview()
      ? 'Scope of the remembered rule'
      : 'Update the daemon to save network scopes.';
    zone.parentElement!.parentElement!.hidden = chosenScope === 'once';
  }
  if ($('decisionReview'))
    $('decisionReview').textContent = reviewChecking
      ? remembering
        ? ''
        : 'Checking remembered scope…'
      : remembering || ended
        ? ''
        : (reviewMessage ? shortError(reviewMessage) : '') ||
          (needsDecisionReview() && !decisionReviews.allow
            ? 'Choose scope, then refresh review.'
            : needsDecisionReview() && Date.parse(decisionReviews.allow?.expires_at || '') <= now
              ? 'Review expired · refresh to decide.'
              : '');
  if ($('decisionReconcile')) {
    const reconcile = $<HTMLButtonElement>('decisionReconcile');
    reconcile.hidden = !e?.attempt?.reconcile;
    reconcile.disabled = !state.control.connected;
  }
  // Outcome text lives in Details → Status so state changes do not resize the compact card.
  // A submission from a hidden window that did not succeed is shown on its card again.
  const kept = e && state.control.permissionResults?.find((r) => r.eventId === e.id && r.severity !== 'ok');
  const local = e ? cardResults.get(e.id) ?? (kept ? { text: kept.text, detail: kept.detail } : undefined) : undefined,
    failure = reviewFailureOf(e);
  if ($('requestResult')) {
    $('requestResult').textContent = !e
      ? ''
      : ruleDone
        ? ENDED_RULE_RESULT
        : showsLocalResult(local, e.attempt, state.control.generation)
          ? local!.text
          : e.attempt
            ? shortAttempt(e.attempt, e)
            : !state.control.connected
              ? 'Disconnected · decisions unavailable. No retry sent.'
              : failure
                ? endedSummary(failure)
                : '';
    $('requestResult').hidden = !$('requestResult').textContent;
  }
  if ($('decisionNote')) {
    const own = cardNote && e && cardNote.id === e.id ? cardNote : undefined;
    const endedChoices = promptID && ruleMode && e && remembering && !ruleChecking &&
      endedFlow.fresh(ruleChoice(e, 'allow'), now) && endedFlow.fresh(ruleChoice(e, 'block'), now)
      ? [
          'This request has ended. A saved rule only affects future connections.',
          tcpBlockWarning(endedFlow.reviews.block?.rule),
          leaseMode ? 'A temporary decision can still cover the running process.' : '',
        ].filter(Boolean).join(' ')
      : '';
    $('decisionNote').textContent = ruleDone
      ? ''
      : own?.text ||
        (leaseDone
          ? ''
          : ended && temporary && !leaseMode
          ? endedLeaseReason(e, state.control.capabilities)
          : ended && ruleMode && !remembering && !temporary
          ? promptID ? '' : leaseMode ? ENDED_NEEDS_CHOICE : ENDED_NEEDS_REMEMBER
          : ended && ruleMode && rememberFields.process && instanceEnded
            ? ENDED_PROCESS
            : ruleMode && unverifiable
              ? unverifiableHint
            : ruleMode && ruleMessage
              ? shortError(ruleMessage) + ' · Selections kept.'
              : endedChoices); // live Remember: the reason is the panel's summary line
    $('decisionNote').hidden = !$('decisionNote').textContent;
  }
  if ($('requestStatus') && e) {
    // Short labelled fields; only the latest result, never an older error after a success.
    const own = cardNote && cardNote.id === e.id ? cardNote.detail : '';
    $('requestStatus').textContent = e.reason || '—';
    $('requestLastResult').textContent =
      (ruleDone ? endedFlow.saved.get(e.id) || (showsLocalResult(local, e.attempt, state.control.generation) ? local?.detail : undefined) : (showsLocalResult(local, e.attempt, state.control.generation) ? local?.detail : undefined) || own || e.attempt?.message) ||
      (e.attempt?.phase === 'unknown' && e.state !== 'awaiting-decision'
        ? `Backend now reports ${e.state}; the original acknowledgement remains unknown.`
        : '—');
    $('requestReviewDetail').textContent = (ruleDone ? '' : ruleMode ? ruleMessage || unverifiable : reviewMessage) || '—';
  }
  if ($('revalidationDetails')) {
    $('revalidationDetails').textContent = failure ? `${failure.code}: ${failure.message}` : '—';
  }
  if ($('futureApplicationRule')) {
    const future = $<HTMLButtonElement>('futureApplicationRule');
    future.hidden = !failure || ruleMode;
    future.disabled = !state.control.connected || !canManageRules(state.control) ||
      !!e?.attempt && ['unknown', 'submitting'].includes(e.attempt.phase);
    future.textContent = rememberFields.process
      ? 'Switch to application scope for future connections…'
      : 'Create application rule for future connections…';
    future.title = 'Review a separate app rule for future connections.';
  }
  const targetLine = $('permissionTarget');
  if (targetLine) {
    targetLine.hidden = !promptID && !failure && (!!onceCopy || needsDecisionReview());
    targetLine.textContent = count && !promptID ? groupDetail : ended && temporary && leaseMode
      ? `Ended request: For a while covers new ${e!.flow.direction} connections of process ${e!.request_rule?.pid ?? ''} only; this request is not delivered.`
      : ruleMode
      ? 'Saving a rule leaves this request closed.'
      : failure
        ? 'No rule saved · the original connection was not allowed.'
        : temporary
          ? liveLeaseUnavailable || (ordinaryUDP ? 'For a while · process permission' : `For a while: this connection and new connections. ${forAWhileNote(forAWhileSeconds)}`)
          : rememberMode()
            ? remembering
              ? validReviews(now) ? decisionReviews.allow!.scope_preview : 'Review required'
              : ordinaryUDP ? 'Once · no saved rule' : 'Once: this connection attempt only · no rule'
            : needsDecisionReview() && reviewFor === reviewKey() && decisionReviews.allow
              ? `Application + peer/service · ${decisionZone === 'any' ? 'Any network' : zoneLabel(decisionZone)} · ${decisionReviews.allow.rule.expires.startsWith('0001-') ? 'persistent' : 'until ' + new Date(decisionReviews.allow.rule.expires).toLocaleTimeString()}`
              : permissionTarget(chosenScope, e?.flow.protocol || '', needsDecisionReview() ? decisionZone : 'any');
  }
  renderRuleSummary(e, now, ruleMode);
  if ($('pairWarning'))
    $('pairWarning').hidden = !!cardLock(e) || !(promptID ? popupTemporaryOnce : !temporary && chosenScope === 'once');
  if ($('decisionWarning') && e) {
    const effects = e.decision_effects;
    const warnings: string[] = [];
    const identity = identityWarning(e.attribution);
    if (identity) warnings.push(identity);
    if (e.attribution.permission_target?.shared_with_note)
      warnings.push(e.attribution.permission_target.kind === 'helper' ? 'Rule shared across this Wine prefix' : 'Shared permission · check rule scope');
    if (!e.scope_previews.once && !e.attribution.reported_wine && !ended) warnings.push('Once unavailable');
    if (onceCopy) {
      if (effects?.allow_once === 'discard_future_only') warnings.push('Allow once: future sends only · queued packets discarded · retry required');
      if (effects?.block_once === 'discard_may_reprompt') warnings.push('Block once: held packets only · may prompt again');
      if (!effects?.allow_once || !effects?.block_once) warnings.push('Once: packet effect unavailable');
      if (effects?.once_window_seconds) warnings.push('Once · ' + durationLabel(effects.once_window_seconds));
    }
    if (showLease && (leaseReason || liveUDP)) warnings.push(leaseReason || 'Queued UDP packet effect unavailable');
    if (ended && ruleMode) warnings.push('Future connections only');
    if (cardNote?.id === e.id) warnings.push(cardNote.text);
    if (failure) warnings.push(endedSummary(failure));
    setCardText($('decisionWarning'), warnings.join(' · '));
  }
  const countdown = $('promptCountdown');
  if (countdown) {
    let text = '';
    if (e) {
      if (e.state === 'expired' || (e.state === 'awaiting-decision' && e.remainingMs <= 0))
        text = 'Request expired';
      else if (ended || e.state !== 'awaiting-decision') text = 'Request ended';
      else text = Math.ceil(e.remainingMs / 1000) + ' s left';
    }
    setCardText(countdown, text);
    countdown.hidden = !text;
  }
  const retryGrant = acknowledgedRetryGrant(e?.attempt);
  if (e?.attribution.reported_wine) {
    for (const id of ['rememberPanel', 'forAWhileNote',
      'allowForAWhile', 'blockForAWhile', 'futureApplicationRule', 'createRule']) {
      const control = $(id);
      if (control) control.hidden = true;
    }
    const wineScope = $<HTMLSelectElement>('wineAllowScope');
    const retriesAvailable = canReviewWineRetries(e, 'wine-retries');
    if (wineScope) {
      wineScope.disabled = !actionable(e, 'once') && !retriesAvailable;
      // The other window may have submitted a different duration. Only reflect
      // it on the read-only card for this acknowledged request.
      if (wineScope.disabled && retryGrant && e.scope_previews[retryGrant.scope])
        wineScope.value = retryGrant.scope;
    }
    const scope = wineScope?.value;
    if (countdown && retriesAvailable && (e.state === 'expired' || e.remainingMs <= 0))
      countdown.textContent = isSavedWineScope(scope) ? 'Connection ended · choose a temporary permission for retries' : 'Connection ended · you can still allow retries';
    const scopeText = $('wineScopeText');
    if (scopeText) scopeText.textContent = isWineAllowScope(scope) ? e.scope_previews[scope] || '' : '';
    for (const action of ['allow', 'block'] as const) {
      const button = $<HTMLButtonElement>(action);
      if (!button) continue;
      button.hidden = false;
      setCardText(button, action === 'block' ? 'Block once' : scope === 'wine-always' ? 'Always allow' : scope === 'wine-remember' ? 'Allow and remember' : scope === 'wine-process' ? 'Allow until program exits' : scope === 'wine-retries' ? 'Allow for 5 minutes' : 'Allow once');
      button.title = button.textContent;
      const saveUnavailable = action === 'allow' && isSavedWineScope(scope) &&
        (!state.control.permissions?.can_manage_rules || !canManageRules(state.control) || !e.scope_previews[scope]);
      button.disabled = pacing || saveUnavailable || (!actionable(e, 'once') && !(action === 'allow' && canReviewWineRetries(e, scope)));
    }
    const target = $('permissionTarget');
    if (target) {
      if (promptID) target.textContent = scopeText?.textContent || e.scope_previews.once || '';
      else target.hidden = true;
    }
    const preview = $('scopePreview');
    if (preview) preview.textContent = scopeText?.textContent || e.scope_previews.once || '';
  }
  if (e) renderDuration(e, now, count, similar, pacing, leaseReason);
  const expiry = document.querySelector<HTMLElement>('.expiry');
  if (expiry && (!keepPresentation || promptID)) {
    const limited = !!e && !windowsName(e.attribution) &&
      (!e.attribution.visibility_complete || e.attribution.status !== 'directly-associated');
    const endedLine = failure?.code === 'identity_changed' && retryGrant
      ? 'Retry permission recorded. Connection check failed.'
      : ended ? endedStatusLine($('decisionNote')?.textContent, $('requestResult')?.textContent) : '';
    expiry.classList.toggle('ended', !!endedLine);
    expiry.title = endedLine;
    const counting = e && !promptID && !ended && e.remainingMs > 0 && e.state === 'awaiting-decision';
    // Keep the displayed countdown tied to the accepted frame. A later selection
    // change can redraw it without receiving a newer clock from the main process.
    if (counting) {
      expiry.dataset.requestClock = JSON.stringify({
        ...frameTime,
        eventId: e.id,
        generation: state.control.generation,
        publication: state.publication,
        serverNow: state.control.serverNow,
        anchor: state.control.clockAnchor,
        deadline: e.deadline,
        remainingMs: e.remainingMs,
      });
    } else {
      delete expiry.dataset.requestClock;
    }
    expiry.textContent = !e
      ? ''
      : ended
        ? endedLine
        : promptID
          ? ''
          : counting
            ? `${ordinaryUDP ? 'Decision deadline · ' : ''}${Math.ceil(e.remainingMs / 1000)} s left` +
              (similar > 1 ? ` · +${similar - 1} similar` : '') +
              (limited ? ' · limited attribution' : '')
            : `Request ${e.state === 'awaiting-decision' ? 'expired' : e.state}`;
  }
  syncCardLock(e);
  if (!$('requestDetails').hasAttribute('data-inactive')) split?.update(displayedGroup?.choice);
  measurePrompt();
}
let guiBuild: GuiBuild | undefined;
function renderAboutBuild() {
  const el = document.getElementById('aboutBuild');
  if (!el) return;
  // guiBuild() may resolve before the first state publication.
  const v = headerVersion(guiBuild, state?.control.connected ? state.control.daemonBuild : undefined);
  setLiveText(el, v.title + (v.mismatch ? '\nThe GUI and daemon are running different builds.' : ''));
}
function consume(next: ClientState, source: 'state' | 'clock' = 'state') {
  if (!acceptsPublication(state, next)) return;
  if (!promptID && state && state.observation !== next.observation) {
    const old = state.observation, current = next.observation;
    const changed = old.context !== current.context || old.generation !== current.generation;
    if (changed || (old.activity && !current.activity)) {
      graph?.clear();
      selectedLabel = undefined;
      if (old.activity && !current.activity)
        recoveryScroll = $('tree').parentElement!.scrollTop;
    }
    if (changed) lastSeen = undefined;
    if (old.selectionContext !== current.selectionContext || old.generation !== current.generation) {
      selected = 'overview';
      selection.reset();
      selectionPending = '';
      expanded.clear();
      expanded.add('overview');
      lastSeen = undefined;
    }
    if (!current.lastVerifiedAt) lastSeen = undefined;
    else if (!changed && old.activity?.collected === current.lastVerifiedAt && !treeDirty)
      lastSeen = visible.map(({ row, depth }) => ({ label: row.label, depth }));
  }
  state = next;
  frameAt = performance.now();
  frameTime = { source, observedAtMs: Date.now() };
  // A clock cannot change authority or metadata. On a reviewed ordinary
  // card only countdown and queue navigation can change between full frames.
  // Expiry, peers, leases and review renewal still take the full lock path.
  if (promptID && source === 'clock' && promptLayoutReady && popupTemporaryOnce &&
      durationChoice !== 'session' && !temporarySeconds(durationChoice) && !next.prompt?.blockGroup && next.control.events.length === 1 && !next.control.processLeases?.length) {
    const event = currentEvent();
    if (event && !event.attribution.reported_wine && !cardLock(event) && validReviews(decisionNow())) {
      updatePromptNavigation(event);
      setCardText($('promptCountdown'), Math.ceil(event.remainingMs / 1000) + ' s left');
      return;
    }
  }
  updateConnectionAnalysis?.(next.observation);
  if (!promptID) refreshUpload(state);
  applicationCallers.observe(next);
  const present = new Set(state.control.events.map((e) => state.control.generation + ':' + e.id));
  for (const key of localSubmitted) if (!present.has(key)) localSubmitted.delete(key);
  const controlStatus = $('controlStatus');
  if (controlStatus) {
    const degraded = state.control.connected ? runtimeDegradation(state.control.runtimeChecks) : undefined;
    const controller = state.control.connected && state.control.mode !== 'isolated-lab'
      ? firewallPresentation(state.control).label + ' · ' + state.control.message
      : state.control.message;
    setLiveText(controlStatus,
      controller +
      (state.control.connected && state.control.readOnly ? ' · read-only' : '') +
      (degraded ? ' · ' + degraded.text : ''));
    controlStatus.title = [
      controller,
      firewallPresentation(state.control).detail,
      ...(degraded?.lines || []),
      state.control.permissions
        ? `${state.control.permissions.role} · ${state.control.permissions.policy_scope} policy · rule management ${state.control.permissions.can_manage_rules ? 'permitted' : 'denied'} · decisions ${state.control.permissions.can_decide ? 'permitted' : 'denied'}`
        : 'Legacy permission contract',
    ].filter(Boolean).join('\n');
  }
  while (cardResults.size > 128) cardResults.delete(cardResults.keys().next().value!);
  renderAboutBuild();
  if (!promptID) {
    updateFirewallStatus();
    for (const th of $('headers').querySelectorAll<HTMLElement>('.col-rule_status button'))
      th.title = state.control.capabilities?.includes(POLICY_CAPABILITY)
        ? STATUS_SLOTS.map((slot) => slot.label).join(' · ') + '. Shaping and firewall rules are separate.'
        : 'Compatibility inventory (listed rules; no backend summary).';
    if(udpPanel)udpPanel.count();
    else setLiveText($('pendingCount'), String(state.control.events.filter(awaiting).length));
    const o = state.observation;
    const stamp = JSON.stringify([o.context, o.selectionContext, o.generation, o.activity?.sequence,
      o.activity?.complete, o.activity ? undefined : o.message, o.lastVerifiedAt]);
    if (stamp !== sequence) {
      sequence = stamp;
      buildTree();
    }
    if (lastGeneration && lastGeneration !== state.control.generation) {
      selectRequest('');
    }
    lastGeneration = state.control.generation;
    const rulesStamp = JSON.stringify([
      state.control.connected,
      state.control.generation,
      state.control.permissions,
      state.control.enforcement?.state,
      firewallPresentation(state.control).label,
      state.control.rules,
      state.control.rule_states,
      requestZoneRevision(),
      state.control.policy
        ? [
            state.control.policy.snapshot.token,
            state.control.policy.applications.map((a) => [a.ref, a.process_ids]),
            state.control.policy.rows,
            state.control.policy.processes,
          ]
        : state.control.policyError,
      (state.control.rules || []).map((r) => ruleState(r, state.control.serverNow ?? NaN)),
    ]);
    if (ruleSignature !== rulesStamp) {
      ruleSignature = rulesStamp;
      treePolicyRevision++;
      renderTree();
      renderInfo();
    }
  }
  renderRequests();
  if (!promptID) {
    const details = $('requestDetails');
    details.dataset.eventId = currentEvent()?.id || '';
    updateWorkflows(state);
    updateDecisionLog(state);
    updateObservedUsage(state, displayUnit);
    renderPermissionResults();
  }
}
// Pending requests › Results: every submission outcome, newest first; the ones
// that did not succeed (refused, unknown, conflicting rule) are flagged in the
// footer until reviewed.
let resultsSignature = '';
let resultsSeen = '';
function renderPermissionResults() {
  const list = state.control.permissionResults ?? [];
  const attention = list.filter((r) => r.severity !== 'ok' && Number(r.id) > Number(resultsSeen || 0));
  const button = $<HTMLButtonElement>('resultsAttention');
  if (button) {
    button.hidden = attention.length === 0;
    setLiveText(button, `${attention.length} permission result${attention.length === 1 ? '' : 's'} to review`);
    button.onclick = () => {
      $('requestsTab').click();
      $('permissionResultsView')?.scrollIntoView({ block: 'nearest' });
    };
  }
  if (!$('requestsView').hidden && list[0]) resultsSeen = list[0].id;
  const visible = list.slice(0, 20);
  const signature = JSON.stringify(visible);
  if (signature === resultsSignature) return;
  resultsSignature = signature;
  const rows = $('permissionResultRows');
  const existing = new Map(
    Array.from(rows.querySelectorAll<HTMLLIElement>('li'), row => [row.dataset.resultId!, row]),
  );
  for (const [index, result] of visible.entries()) {
    let row = existing.get(result.id);
    if (!row) {
      row = element('li');
      row.dataset.resultId = result.id;
      const details = element('details');
      const summary = element('summary');
      summary.append(
        element('span', '', 'result-time'),
        element('strong'),
        element('span', '', 'result-destination'),
        element('span', '', 'result-text'),
      );
      details.append(summary, element('p', '', 'result-detail'));
      row.append(details);
    }
    existing.delete(result.id);
    // Receipt reconciliation updates an existing outcome. Retain the disclosure
    // and its summary so an expanded, keyboard-focused result stays in place.
    row.dataset.event = result.eventId;
    row.className = 'permission-result result-' + result.severity;
    row.querySelector('.result-time')!.textContent = new Date(result.at).toLocaleTimeString();
    row.querySelector('strong')!.textContent = result.application;
    row.querySelector('.result-destination')!.textContent = result.destination;
    row.querySelector('.result-text')!.textContent = result.text;
    row.querySelector('.result-detail')!.textContent = result.detail || result.text;
    const before = rows.children.item(index);
    if (row !== before) {
      if (row.parentElement === rows) rows.moveBefore(row, before);
      else rows.insertBefore(row, before);
    }
  }
  for (const row of existing.values()) row.remove();
  $('permissionResultsView').hidden = list.length === 0;
}
function consumePresentation(frame: Pick<PaneFrame, 'presentation'>) {
  if (promptID || (presentation && frame.presentation.revision < presentation.revision)) return;
  const old = presentation;
  presentation = frame.presentation;
  if (!$('activityView')) return;
  const p = presentation;
  const nextSelection =
    (selectionPending && selectionPending !== p.selection) || Number.isFinite(selection.deadline)
      ? selected : p.selection;
  const selectionChanged = selected !== nextSelection;
  selected = nextSelection;
  measurementSource = p.source;
  displayUnit = p.unit;
  $<HTMLSelectElement>('displayUnits').value = p.unit;
  $<HTMLSelectElement>('activitySource').value = p.source;
  graph?.setSource(p.source);
  graph?.setUnit(p.unit);
  graph?.setPresentation(p.chart);
  applyPanes();
  if (state && (selectionChanged || old?.source !== p.source || old?.unit !== p.unit)) {
    renderTree();
    renderInfo();
  }
}
if (!promptID) {
  window.flowgate.onPaneFrame(consumePresentation);
  void window.flowgate.paneSnapshot().then(consumePresentation);
  window.flowgate.onPaneRule((action) => {
    if (
      !state ||
      !currentRows.has(selected) ||
      action.selection !== selected ||
      action.generation !== state.observation.generation
    ) {
      message('Selection changed; review the current Activity target.');
      return;
    }
    if (activityPolicy?.hasOutstandingAction()) {
      message('Resolve the current quick action before opening another rule action.');
      return;
    }
    if (resumeRuleEditor()) {
      message('Finish the existing editor before opening another rule action.');
      return;
    }
    if (($('confirmation') as HTMLDialogElement)?.open) {
      message('Finish the current confirmation first.');
      return;
    }
    const editor = $('ruleEditor');
    if (editor && !editor.hidden) {
      editor.querySelector<HTMLElement>('input,button')?.focus();
      message('Finish the open editor before opening another rule action.');
      return;
    }
    $('activityTab').click();
    if (action.kind === 'quick' && presentation?.panes.info !== 'docked') {
      showFloatingRuleStatus();
    }
    const focus =
      action.kind === 'quick'
        ? `cell:${action.tier}:${action.direction}`
        : action.kind === 'new'
          ? 'add-rule'
          : action.kind === 'delete-app-rules'
            ? 'delete-app-rules'
            : `list:${action.id}:${action.kind === 'edit' ? 'advanced' : 'delete'}`;
    const button = document.querySelector<HTMLButtonElement>(
      `#infoRules [data-focus="${CSS.escape(focus)}"]`,
    );
    if (!button || button.disabled) {
      message('Rule entry is unavailable for the current target.');
      return;
    }
    const details = button.closest('details');
    if (details) details.open = true;
    button.click();
  });
  // The permission window shares this renderer but has no Activity tree.
  void window.flowgate.hostIdentity?.().then(label => {
    hostLabel = label;
    if (state) buildTree();
  }).catch(() => {});
  window.addEventListener('flowgate-account-name', () => { if (state) buildTree(); });
}
let resyncingActivity = false;
window.flowgate.subscribe((next: ActivityFrame) => {
  if (!acceptsPublication(state, next)) return;
  const full = restoreActivity(state, next);
  if (full) return consume(full);
  // Keep the new control publication even if this document missed the base.
  // Never apply old socket evidence to a different observer or generation.
  consume({ ...next, observation: {
    connected: false, generation: next.observation.generation, message: 'Activity unavailable · refreshing',
  } });
  if (resyncingActivity) return;
  resyncingActivity = true;
  void window.flowgate.snapshot().then(consume).catch(message)
    .finally(() => { resyncingActivity = false; });
});
if (!promptID) window.setInterval(() => { if (state && !document.hidden) refreshUpload(state); }, 400);
window.flowgate.onClock((clock) => {
  const next = advanceClock(state, clock);
  if (next && next !== state) consume(next, 'clock');
});
void window.flowgate
  .snapshot()
  .then(consume)
  .catch((e) => {
    root.textContent = 'FlowGate could not initialize: ' + String(e);
  });

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    if (!promptID) ageConnectionStatus();
    void window.flowgate.snapshot().then(consume);
    if (currentRows.has(selected)) void graph?.update(selected, sequence + ':resume:' + performance.now());
  }
});

// Only sampled UDP evidence ages between observations. Use the same row
// bindings as the displayed tree, including after a sort or collapse.
function ageConnectionStatus() {
  if (document.hidden || tab !== 'activity') return;
  for (const { row } of visible) {
    if (!row.rows.some(r => r.socket.protocol === 'udp' && r.fast_path)) continue;
    const tr = renderedRows.get(row.id)?.node;
    const slot = tr?.querySelector<HTMLElement>('.connection-status-slot');
    if (!tr || !slot) continue;
    updateConnectionStatus(slot, row);
    if (!row.inactive && tr.title !== slot.title) tr.title = slot.title;
  }
}
if (!promptID) window.setInterval(ageConnectionStatus, 1000);
