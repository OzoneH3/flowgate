import type { Row } from './model';
import { isWineConsentSchema, runtimeWitness, type Application, type ClientState } from './protocol';
export const SAVED_SHAPING_CAPABILITY = 'saved-shaping-settings-v1';
export const WINE_TARGETS = 'wine-shaping-targets-v1';
export const WINE_SHAPING_CAPABILITY = 'experimental-wine-tcp-shaping-v1';
export const MAX_STORED_CAPS = 1024;
export const ZONE_CAPABILITY = 'experimental-zone-shaping-v1';
export type LimitScope = 'all' | 'internet' | 'local';
export const scopeOf = (t: {scope?: string}): LimitScope => (t.scope || 'all') as LimitScope;
export const scopeLabel = (scope: LimitScope): string => scope==='local'?'Local Network':scope==='internet'?'Internet':'All networks';
export const sameTarget = (a: UploadTarget, b: UploadTarget): boolean => a.uid===b.uid && a.application===b.application && scopeOf(a)===scopeOf(b);
export const DOWNLOAD_CAPABILITY = 'experimental-native-download-v1';
export type LimitDirection = 'upload' | 'download';
export const UPLOAD_CAPABILITY = 'experimental-native-upload-v1';
export const PRIORITY_CAPABILITY = 'experimental-traffic-priority-v1';
// One traffic priority per application/scope for both directions. All-network
// Normal is omitted; explicit zone Normal overrides inherited priority.
export type TrafficPriority = 'low' | 'normal' | 'high';
export const TRAFFIC_PRIORITIES: readonly TrafficPriority[] = ['low','normal','high'];
export const MIN_BUDGET = 16000000, MAX_BUDGET = 10000000000;
export interface UploadTarget { wine?: boolean; scope?: '' | LimitScope; uid: number; application: string; label?: string; revision?: string; stored_only?: boolean }
export interface UploadCap extends UploadTarget { bits_per_second: number; download_bits_per_second?: number; traffic_priority?: TrafficPriority }
export interface UploadSnapshot {
  recovering?: boolean; recovery_attempts?: number; recovery_cause?: string; failure_age_ms?: number;
  enforcement?: {version:number; current_state?:string; current_reason?:string; valid_for_ms:number; limits:EnforcementLimit[]; priorities?:EnforcementLimit[]; used:number; available:number};

  version: number; applied_version: number; enabled: boolean; interface: string; status: string; interface_pending?: boolean;
  configured_caps: UploadCap[]; upload_budget_bits_per_second?: number; download_budget_bits_per_second?: number; last_error?: string; coverage_snapshot_expired?: boolean; coverage_valid_for_ms?: number;
  kernel?: { valid_for_ms?: number; covered_bindings?: number; bindings?: {app: string; zone?: string; covered?: boolean; download?: boolean; upload_class?: boolean; download_class?: boolean}[]; limitations?: string[]; fault?: string };
}
export interface UploadView {
  supported: boolean; downloadSupported?: boolean; prioritySupported?: boolean; zoneSupported?: boolean;
  writable: boolean; generation?: string; snapshot?: UploadSnapshot; message: string;
  limitUnits?: Record<LimitDirection, UploadRateUnit>;
}
export interface UploadCleanup { generation: string; expected_version: number; cleanup_only: true }
export interface UploadEdit { generation: string; expected_version: number; target: UploadTarget; direction?: LimitDirection; bits_per_second: number | null; priority?: TrafficPriority | null }
export interface BudgetEdit { generation: string; expected_version: number; budgets: { upload: number; download: number } }
export function savedUploadTarget(state: ClientState, target: UploadTarget): UploadTarget | undefined {
  if (!state.control?.connected || !target.application || !target.revision) return;
  const rules = state.control.rules?.filter(rule =>
    !isWineConsentSchema(rule.schema) && !rule.preset && !rule.network_endpoint && !rule.filter.all_programs && !rule.filter.all_uids &&
    rule.filter.application === target.application && rule.filter.revision === target.revision &&
    rule.filter.uid === target.uid);
  if (rules?.some(rule => rule.native_shaping_identity === true)) return target;
  if (state.control.capabilities?.includes(WINE_SHAPING_CAPABILITY) &&
      rules?.some(rule => rule.wine_shaping_candidate === true))
    return { ...target, wine:true, stored_only: false };
  if (rules?.length && state.control.capabilities?.includes(SAVED_SHAPING_CAPABILITY))
    return { ...target, stored_only: true };
}
// The renderer and main process each use the current daemon snapshot.
// A key selects preferences. No observer or renderer proof goes to the controller.
export function liveWineTarget(state:ClientState, target:UploadTarget): UploadTarget | undefined {
  const caps=state.control?.capabilities, a=state.observation?.activity;
  if (!state.control?.connected || !state.observation?.connected || !a ||
      !caps?.includes(WINE_TARGETS) || !caps.includes(WINE_SHAPING_CAPABILITY) ||
      !target.application || !target.revision) return;
  const exact=(app:Application,uid:number)=>uid===target.uid && app.kind==='wine' && !app.hosted &&
    app.key===target.application && app.revision===target.revision &&
    app.executable?.startsWith('/') && app.prefix?.startsWith('/');
  const matched=(a.rows||[]).some(row=>{
    const r=row.runtime_application;
    if (!r?.wine_shaping_identity || r.display_source || r.display_verified_at ||
        !exact(r.application,r.uid) || r.evidence.prefix!==r.application.prefix ||
        r.evidence.windows_handle_holders.length!==1 || row.socket.uid!==r.uid) return false;
    return !!runtimeWitness(row,a.processes);
  });
  const inspected=Object.values(a.processes||{}).some(p=>p.wine_shaping_identity &&
    p.pid>0 && !!p.start_ticks && exact(p.application,p.uid));
  if (matched || inspected) return {...target,wine:true,stored_only:false};
}

function wineReason(row:Row,state:ClientState): string {
  const r=row.runtimeApplication, a=r?.application||row.process?.application;
  if (row.displayApplication || r?.display_source || r?.display_verified_at)
    return 'Display-only application. Wait for a fresh, verified Windows owner.';
  if (!state.control?.capabilities?.includes(WINE_SHAPING_CAPABILITY))
    return 'Wine/runtime or shared-owner verification unavailable. Check that the Wine observer is enabled.';
  if (row.rows?.some(x=>x.evidence?.includes('ABI unavailable')))
    return 'Wine runtime or observer ABI unavailable. Check the supported runtime and prefix.';
  if (r?.evidence && r.evidence.windows_handle_holders.length!==1)
    return 'Windows socket ownership is shared or ambiguous.';
  if (!a?.executable || !a.revision) return 'Windows executable verification is missing.';
  if (!a.prefix || !a.key) return 'No verified application and Wine prefix identity.';
  if (!state.control.capabilities.includes(WINE_TARGETS))
    return 'This daemon requires an exact saved application identity for Wine TCP shaping.';
  return 'Waiting for a fresh Wine identity. Check the executable, prefix and runtime observer.';
}

export function uploadTarget(row: Row, state: ClientState): UploadTarget | undefined {
  if (row.displayApplication || !['application','process'].includes(row.kind)) return;
  const zone=row.applicationZone;
  if(zone && (!state.control?.capabilities?.includes(ZONE_CAPABILITY) || !state.control.networkZones || zone.model!==state.control.networkZones.model)) return;
  if (row.inactive) {
    const {key, revision, uid} = row.inactive;
    const saved = {uid, application:key, revision, label:row.label, ...(zone ? {scope:zone.zone} : {})};
    return savedUploadTarget(state,saved);
  }
  if (!state.observation?.connected) return;
  if (row.runtimeApplication) {
    const {uid, application} = row.runtimeApplication;
    if (!application?.key || !application.revision) return;
    const target={uid,application:application.key,revision:application.revision,label:row.label,
      ...(zone ? {scope:zone.zone} : {})};
    return liveWineTarget(state,target) || savedUploadTarget(state,target);
  }
  const p = row.process;
  if (!p || !p.application.key || !p.application.revision) return;
  const target = {uid:p.uid, application:p.application.key, revision:p.application.revision, label:row.label,
    ...(zone?{scope:zone.zone}:{})};
  return p.application.kind === 'native' && !p.application.hosted ? target : (p.application.kind==='wine' ? liveWineTarget(state,target) : undefined) || savedUploadTarget(state,target);
}
// Presentation only. Socket binding is verified independently by the controller.
export function shapingUnavailableReason(row: Row, state: ClientState, view: UploadView, kind: LimitDirection|'priority'): string | undefined {
  const reasons:string[]=[];
  const target = uploadTarget(row,state);
  if (row.inactive && !target) reasons.push('No matching saved application identity is available for shaping.');
  else if (!row.inactive && !state.observation?.connected) reasons.push('Current socket observation is disconnected.');
  else if (!target && (row.runtimeApplication || row.displayApplication || row.process?.application.kind?.startsWith('wine'))) reasons.push(wineReason(row,state));
  else if (!target) reasons.push('No verified application identity is available for this row.');
  if (!state.control?.connected) reasons.push('The control connection is disconnected.');
  else if (!state.control.capabilities?.includes(UPLOAD_CAPABILITY) || (kind==='download'&&!state.control.capabilities?.includes(DOWNLOAD_CAPABILITY)) || (kind==='priority'&&!state.control.capabilities?.includes(PRIORITY_CAPABILITY))) reasons.push('This backend does not provide the requested shaping capability.');
  else if (state.control.permissions?.role!=='administrator' || state.control.readOnly) reasons.push('Shaping changes require an administrator with write access.');
  if (!view.supported || (!target?.stored_only && view.snapshot?.status==='Unsupported')) reasons.push('Host shaping unavailable: '+(view.snapshot?.last_error||view.message||'Status unavailable.'));
  else if (!view.writable) reasons.push(view.message||'Host shaping is read-only.');
  return reasons.length ? reasons.join(' ') : undefined;
}
export function parseUpload(raw: unknown): UploadSnapshot {
  const r = raw as UploadSnapshot;
  if (r && r.configured_caps === null) r.configured_caps = [];
  if (!r || !Number.isSafeInteger(r.version) || r.version < 1 || !Number.isSafeInteger(r.applied_version) || typeof r.enabled !== 'boolean' || !Array.isArray(r.configured_caps) || r.configured_caps.length > 48 + MAX_STORED_CAPS || !['Disabled','Applying','Active','Partial','Unsupported'].includes(r.status)) throw Error('Invalid upload-limit status');
  for (const c of r.configured_caps) validateCap(c);
  return r;
}
export function capRate(c: UploadCap | undefined, direction: LimitDirection = 'upload'): number {
  return (direction === 'download' ? c?.download_bits_per_second : c?.bits_per_second) || 0;
}
export function validateCap(c: UploadCap) {
  const validRate=(n:unknown)=>Number.isSafeInteger(n) && (n===0 || Number(n)>=1000000 && Number(n)<=1000000000);
  const prio=c?.traffic_priority;
  if (!['all','local','internet'].includes(scopeOf(c || {}))) throw Error('Invalid network zone');
  if (prio!==undefined && !TRAFFIC_PRIORITIES.includes(prio)) throw Error('Traffic priority must be Low, Normal or High');
  if (!c || !Number.isSafeInteger(c.uid) || c.uid < 0 || typeof c.application !== 'string' || !c.application || c.application.length > 4096 || !validRate(c.bits_per_second) || !validRate(c.download_bits_per_second ?? 0) || !(c.bits_per_second || c.download_bits_per_second || prio)) throw Error('Use a verified application and a rate from 1 to 1000 Mbit/s');
}
export function validateCapacity(caps: UploadCap[]) {
  const active = caps.filter(c => !c.stored_only);
  if (caps.length - active.length > MAX_STORED_CAPS) throw Error('Saved shaping settings capacity exceeded.');
  const apps=new Map<string,boolean>();
  for(const c of active){const key=`${c.uid}:${c.application}`;apps.set(key,!!apps.get(key)||scopeOf(c)!=='all');}
  if(active.length>48 || [...apps.values()].reduce((n,zoned)=>n+(zoned?4:1),0)>16)throw Error('Shaping capacity exceeded: 16 class slots; each zoned application uses four.');
}
export function replaceCap(s: UploadSnapshot, edit: UploadEdit): UploadCap[] {
  if (edit?.priority !== undefined) return replacePriority(s, edit);
  if (!edit || !Number.isSafeInteger(edit.expected_version) || edit.expected_version < 1 || (edit.direction !== undefined && edit.direction !== 'upload' && edit.direction !== 'download') || (edit.bits_per_second !== null && (!Number.isSafeInteger(edit.bits_per_second) || edit.bits_per_second<1000000 || edit.bits_per_second>1000000000))) throw Error("Invalid upload configuration draft or rate");
  if (s.version !== edit.expected_version) throw Error('Configuration changed. Refresh and review the draft before saving.');
  validateCap({...edit.target,bits_per_second:1000000});
  const old=s.configured_caps.find(c=>sameTarget(c,edit.target));
  const cap:UploadCap={...(scopeOf(edit.target)!=='all'?{scope:scopeOf(edit.target)}:{}),uid:edit.target.uid,application:edit.target.application,bits_per_second:old?.bits_per_second || 0, ...((edit.target.stored_only ?? old?.stored_only) ? { stored_only:true } : {})};
  if(old?.download_bits_per_second)cap.download_bits_per_second=old.download_bits_per_second;
  if(old?.traffic_priority)cap.traffic_priority=old.traffic_priority; // a rate edit keeps the priority
  if(edit.direction==='download') {if(edit.bits_per_second===null)delete cap.download_bits_per_second;else cap.download_bits_per_second=edit.bits_per_second;}
  else cap.bits_per_second=edit.bits_per_second ?? 0;
  const caps=s.configured_caps.filter(c=>!sameTarget(c,cap));
  if(cap.bits_per_second || cap.download_bits_per_second || cap.traffic_priority){validateCap(cap);caps.push(cap);}
  validateCapacity(caps);
  return caps;
}
// Priority edit keeps both rates. Null deletes; explicit zone Normal overrides
// an inherited priority. Legacy All networks Normal remains omitted.
export function replacePriority(s: UploadSnapshot, edit: UploadEdit): UploadCap[] {
  if (!edit || !Number.isSafeInteger(edit.expected_version) || edit.expected_version < 1 || (edit.priority!==null && !TRAFFIC_PRIORITIES.includes(edit.priority as TrafficPriority))) throw Error('Invalid traffic priority draft');
  if (s.version !== edit.expected_version) throw Error('Configuration changed. Refresh and review the draft before saving.');
  validateCap({...edit.target,bits_per_second:1000000});
  const old=s.configured_caps.find(c=>sameTarget(c,edit.target));
  const cap:UploadCap={...(scopeOf(edit.target)!=='all'?{scope:scopeOf(edit.target)}:{}),uid:edit.target.uid,application:edit.target.application,bits_per_second:old?.bits_per_second || 0, ...((edit.target.stored_only ?? old?.stored_only) ? { stored_only:true } : {})};
  if(old?.download_bits_per_second)cap.download_bits_per_second=old.download_bits_per_second;
  if(edit.priority!==null && (edit.priority!=='normal' || scopeOf(edit.target)!=='all'))cap.traffic_priority=edit.priority as TrafficPriority;
  const caps=s.configured_caps.filter(c=>!sameTarget(c,cap));
  if(cap.bits_per_second || cap.download_bits_per_second || cap.traffic_priority){validateCap(cap);caps.push(cap);}
  validateCapacity(caps);
  return caps;
}
export function validateBudget(bits:number):number {
  if(!Number.isSafeInteger(bits) || (bits!==0 && (bits<MIN_BUDGET || bits>MAX_BUDGET))) throw Error('Budget: empty for none, or 16–10000 Mbit/s.');
  return bits;
}
export function capPriority(c: UploadCap | undefined): TrafficPriority { return c?.traffic_priority || 'normal'; }
export function prioritySummary(v: UploadView, t?: UploadTarget): string {
  if (!v.supported || !v.snapshot || !v.prioritySupported) return 'Unsupported';
  const s=v.snapshot, c=t && s.configured_caps.find(c=>sameTarget(c,t));
  if (t?.stored_only || c?.stored_only) return c?.traffic_priority ? `${capPriority(c)} · Saved only` : 'Normal · Saved only';
  if (s.status==='Unsupported') return 'Unsupported';
  if (s.recovering) return recoveryLabel(s);
  if (s.status==='Applying' || s.applied_version!==s.version) return 'Pending';
  const prio=capPriority(c), name=prio[0].toUpperCase()+prio.slice(1);
  if (prio==='normal') return 'Normal';
  const active=[s.upload_budget_bits_per_second?'UL':'',s.download_budget_bits_per_second?'DL':''].filter(Boolean);
  return active.length?`${name} · ${active.join('+')} budget · Partial`:`${name} · inactive (no budget)`;
}
// Confirmed bindings carry a class in a budgeted direction; priority never
// claims application-wide enforcement or coverage for unbudgeted directions.
export function priorityCoverage(s:UploadSnapshot | undefined, t:UploadTarget, expired:boolean) {
  const c=s?.configured_caps.find(c=>sameTarget(c,t));
  if(c?.traffic_priority===undefined || !(s?.upload_budget_bits_per_second || s?.download_budget_bits_per_second))return {requested:0,confirmed:0};
  const rows=s?.kernel?.bindings?.filter(b=>b.app===`${t.uid}:${t.application}` && (scopeOf(t)==='all' || b.zone===scopeOf(t)))||[];
  return {requested:rows.length,confirmed:expired?0:rows.filter(b=>b.covered===true && ((s?.upload_budget_bits_per_second && b.upload_class) || (s?.download_budget_bits_per_second && b.download_class))).length};
}
export function limitCoverage(s:UploadSnapshot | undefined, t:UploadTarget, direction:LimitDirection, expired:boolean) {
  const cap=s?.configured_caps.find(c=>sameTarget(c,t));
  if(!capRate(cap,direction))return {requested:0,confirmed:0};
  const rows=s?.kernel?.bindings?.filter(b=>b.app===`${t.uid}:${t.application}` && (scopeOf(t)==='all' || b.zone===scopeOf(t)))||[];
  return {requested:rows.length,confirmed:expired?0:rows.filter(b=>b.covered===true && (direction==='upload'?b.upload_class===true:b.download_class===true && b.download===true)).length};
}
export function limitRateLabel(v: UploadView, bits: number, direction: LimitDirection): string {
  const unit = v.limitUnits?.[direction] ?? DEFAULT_LIMIT_UNIT;
  return `${uploadRateValue(bits, unit)} ${unit}`;
}
export function uploadSummary(v: UploadView, t?: UploadTarget, direction: LimitDirection = 'upload'): string {
  if (!v.supported || !v.snapshot || (direction==='download' && !v.downloadSupported)) return 'Unsupported';
  const s=v.snapshot, c=t && s.configured_caps.find(c=>sameTarget(c,t));
  const bits = capRate(c, direction);
  if (t?.stored_only || c?.stored_only) return bits ? `${limitRateLabel(v,bits,direction)} · Saved only` : 'Off · Saved only';
  if (s.status==='Unsupported') return 'Unsupported';
  if (s.recovering) return recoveryLabel(s);
  if (s.status==='Applying' || s.applied_version!==s.version) return 'Pending';
  if (!bits) return 'Off';
  return `${limitRateLabel(v,bits,direction)} · Partial`;
}

// Reference UI units: byte prefixes are binary, bit prefixes decimal.
// Presentation only; conversion never rounds controller values.
export const UPLOAD_RATE_UNITS = ['B/s','KB/s','MB/s','GB/s','bit/s','Kbit/s','Mbit/s','Gbit/s'] as const;
export type UploadRateUnit = typeof UPLOAD_RATE_UNITS[number];
const uploadRateFactors: Record<UploadRateUnit, bigint> = {
  'B/s':8n,'KB/s':8192n,'MB/s':8388608n,'GB/s':8589934592n,
  'bit/s':1n,'Kbit/s':1000n,'Mbit/s':1000000n,'Gbit/s':1000000000n,
};
export function uploadRateBits(value:string, unit:UploadRateUnit):number {
  if (!Object.hasOwn(uploadRateFactors,unit) || !/^\d{1,16}(?:\.\d{1,33})?$/.test(value.trim())) throw Error('Enter a decimal rate.');
  const [whole,fraction='']=value.trim().split('.'), divisor=10n**BigInt(fraction.length);
  const scaled=BigInt(whole+fraction)*uploadRateFactors[unit];
  if(scaled%divisor!==0n)throw Error('The rate must represent a whole number of bit/s.');
  const bits=scaled/divisor;
  if(bits<1000000n || bits>1000000000n)throw Error('Supported rate: 1–1000 Mbit/s (125000–125000000 B/s).');
  return Number(bits);
}
export function uploadRateValue(bits:number,unit:UploadRateUnit):string {
  if(!Number.isSafeInteger(bits) || bits<1000000 || bits>1000000000 || !Object.hasOwn(uploadRateFactors,unit))throw Error('Invalid limit rate.');
  const factor=uploadRateFactors[unit],n=BigInt(bits),whole=n/factor;
  let remainder=n%factor,fraction='';
  while(remainder && fraction.length<33){remainder*=10n;fraction+=String(remainder/factor);remainder%=factor;}
  return String(whole)+(fraction?'.'+fraction:'');
}

// Frontend starting values only: saving these never creates a shaping rule.
export interface ShapingDefaults {
  priority: TrafficPriority;
  uploadBits: number;
  downloadBits: number;
  uploadUnit: UploadRateUnit;
  downloadUnit: UploadRateUnit;
}
const DEFAULT_LIMIT_UNIT: UploadRateUnit = 'MB/s';
const DEFAULT_LIMIT_BITS = uploadRateBits('1', DEFAULT_LIMIT_UNIT);
export const DEFAULT_SHAPING: Readonly<ShapingDefaults> = {
  priority: 'normal',
  uploadBits: DEFAULT_LIMIT_BITS, downloadBits: DEFAULT_LIMIT_BITS,
  uploadUnit: DEFAULT_LIMIT_UNIT, downloadUnit: DEFAULT_LIMIT_UNIT,
};
export function validateShapingDefaults(value: unknown): ShapingDefaults {
  const d=value as ShapingDefaults;
  if(!d || typeof d!=='object' || Array.isArray(d) || Object.keys(d).some(k=>!Object.hasOwn(DEFAULT_SHAPING,k)) || !TRAFFIC_PRIORITIES.includes(d.priority)) throw Error('Invalid shaping defaults');
  uploadRateValue(d.uploadBits,d.uploadUnit);
  uploadRateValue(d.downloadBits,d.downloadUnit);
  return {...d};
}

export interface EnforcementLimit extends UploadTarget {
  direction: LimitDirection;
  state: 'Active' | 'Applying' | 'Partial' | 'Unknown' | 'Error' | 'Unavailable' | 'Idle' | 'Off';
  configured_bps: number;
  class_ceiling_bps?: number;
  known_eligible: number;
  covered: number;
  pending: number;
  uncovered: number;
  unsupported: number;
  reason?: string;
}

// Limits are per observed connection set. Byte totals from Activity and
// classifier counters cannot be subtracted to estimate escaped traffic.
export function enforcementLines(view: UploadView, target: UploadTarget, direction: LimitDirection,
  expired: boolean, exact = false, priority = false) {
  const s = view.snapshot;
  const report = s?.enforcement;
  if (!s || report?.version !== 1 || !Array.isArray(report.limits)) return [];
  const rows=priority ? report.priorities : report.limits;
  if (!Array.isArray(rows)) return [];
  const fresh = !expired && !s.coverage_snapshot_expired && report.valid_for_ms > 0 &&
    s.applied_version === s.version && s.status !== 'Applying';
  return rows.flatMap(e => {
    if (e.application !== target.application || e.uid !== target.uid || e.direction !== direction ||
        ((exact || scopeOf(target) !== 'all') && !sameTarget(e, target))) return [];
    const cap = s.configured_caps.find(c => sameTarget(c, e));
    const budget=direction==='upload'?s.upload_budget_bits_per_second:s.download_budget_bits_per_second;
    const rate = priority ? (cap?.traffic_priority ? budget : 0) : capRate(cap, direction);
    if (!cap || !rate) return [];
    let state = e.state;
    const valid = [e.known_eligible, e.covered, e.pending, e.uncovered, e.unsupported].every(
      n => Number.isSafeInteger(n) && n >= 0) && e.covered + e.uncovered === e.known_eligible;
    if (cap.stored_only || s.interface_pending) state = 'Unavailable';
    else if (s.status === 'Unsupported') state = 'Error';
    else if (s.status === 'Applying' || s.applied_version !== s.version) state = 'Applying';
    else if (!s.enabled || s.status === 'Disabled') state = 'Off';
    else if (!valid || rate !== e.configured_bps || s.coverage_snapshot_expired) state = 'Unknown';
    else if (e.state === 'Active') {
      if (!fresh) state = 'Unknown';
      else if (e.uncovered || e.unsupported || e.pending) state = 'Partial';
      else if (!e.covered ||
          !Number.isSafeInteger(e.class_ceiling_bps) || !(e.class_ceiling_bps! > 0 && e.class_ceiling_bps! <= rate))
        state = 'Unknown';
    }
    const parts = [scopeLabel(scopeOf(e)), priority ? capPriority(cap)+' priority' : limitRateLabel(view, rate, direction), state];
    if (fresh && valid && ['Active','Partial','Applying'].includes(state) && e.known_eligible) {
      parts.push(`${e.covered}/${e.known_eligible} sockets (${(100*e.covered/e.known_eligible).toFixed(1)}%)`);
      if (e.uncovered && state === 'Partial') parts.push(`${e.uncovered} of ${e.known_eligible} outside the ${direction} ${priority?"priority class":"limit"}`);
      if (e.pending) parts.push(`${e.pending} pending`);
    }
    if (e.unsupported) parts.push(fresh ? `${e.unsupported} unsupported` : 'Unsupported traffic reported');
    if (e.class_ceiling_bps && fresh && (state === 'Active' || state === 'Partial'))
      parts.push('Ceiling ' + limitRateLabel(view,e.class_ceiling_bps,direction));
    if (priority && state === 'Active') parts.push('Scheduled under the shared budget. Actual share depends on demand and limits.');
    if (e.reason) parts.push(e.reason);
    else if (state === 'Applying') parts.push(e.pending ? 'Waiting for socket verification and publication' : 'Preparing traffic classes');
    if (!fresh && (state === 'Unknown' || state === 'Partial')) parts.push('Waiting for fresh verification');
    return [{ state, detail: parts.join(' · ') }];
  });
}

// Keep each direction independent. A saved preference or budget alone
// cannot establish class membership, even for an authenticated live row.
export function schedulerDetails(v:UploadView,t:UploadTarget,expired:boolean,exact=false) {
  const s=v.snapshot;
  if (!v.prioritySupported || !s || !Array.isArray(s.enforcement?.priorities)) return [];
  return (['upload','download'] as const).flatMap(dir=>{
    const name=dir==='upload'?'UL':'DL';
    const rows=enforcementLines(v,t,dir,expired,exact,true);
    if (rows.length) return rows.map(r=>({...r,detail:name+' · '+r.detail}));
    if (!s.configured_caps.some(c=>sameTarget(c,t) && c.traffic_priority)) return [];
    const budget=dir==='upload'?s.upload_budget_bits_per_second:s.download_budget_bits_per_second;
    return [{state:'Unknown' as const,detail:name+' priority · '+(budget?'Waiting for verification':'Inactive (no budget)')}];
  });
}

// Optional scoped summary. Never substitute interface history or a saved
// preference for a live observation of the requested directions.
export function recoveryLabel(s:UploadSnapshot):string {
  const count=s.recovery_attempts;
  return Number.isSafeInteger(count) && count! > 0 ? 'Recovering · attempt '+count : 'Recovering';
}

export function knownCoverage(s: UploadSnapshot | undefined, expired: boolean): string {
  const report = s?.enforcement;
  const state = report?.current_state;
  if (s?.recovering) return 'Recovering';
  if (!s || report?.version !== 1 || !state) return '';
  if (state === 'Active') {
    const rows = [...(report.limits || []), ...(report.priorities || [])];
    if (expired || !s.enabled || s.version !== s.applied_version || s.coverage_snapshot_expired ||
        !(report.valid_for_ms > 0) || !rows.some(r => r.state === 'Active') ||
        rows.some(r => r.state !== 'Idle' && (r.state !== 'Active' || !r.covered ||
          r.covered !== r.known_eligible || r.pending || r.uncovered || r.unsupported))) return 'Unknown';
  }
  return ['Disabled','Applying','Discovering','Active','Idle','Partial','Unavailable',
    'Error','Recovering','Unknown'].includes(state) ? state : 'Unknown';
}
