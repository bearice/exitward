// Pure Review Inbox helpers (group drill-down, bulk filter, evidence parsing).
import { DRILL_KEYS, OPEN_STATUSES } from './constants';
import { blank, tryParse } from './format';
import type { ExternalSignal, Params, ReviewItem } from '../types/api';

export const present = (v: unknown) => v !== undefined && v !== null && v !== '';
// Whether a route/drill param is set: l4_proto '' is an exact blank
// protocol (absent = any), every other key treats '' as unset.
export const paramSet = (params: Params, k: string) =>
  k === 'l4_proto' ? params[k] !== undefined && params[k] !== null : present(params[k]);

export type ReviewQuery = Record<string, string | undefined>;

// Review list/group filters shared by the flat list, the group list and
// every drill-down, from the Reviews route params.
export function reviewBaseQuery(params: Params, status: string, net: string): ReviewQuery {
  return {
    network_id: params.network_id || net || '',
    status: status || 'open',
    min_risk: params.min_risk || '',
    trigger_reason: params.reason || '',
    target_type: params.target_type || '',
    host_id: params.host_id || '',
    role: params.role || '',
    target: params.target || '',
    domain: params.domain || '',
    l4_proto: paramSet(params, 'l4_proto') ? String(params.l4_proto) : undefined,
    dst_port: present(params.dst_port) ? String(params.dst_port) : '',
    ids_sid: present(params.ids_sid) ? String(params.ids_sid) : '',
    search: params.q || '',
  };
}

// Comma-separated AND lists (trigger_reason, domain) as arrays.
export const splitAnd = (v: unknown) => String(v || '').split(',').map(x => x.trim()).filter(Boolean);
// Union (intersection semantics: every value is required), base first.
export const unionList = (...lists: string[][]) => [...new Set(lists.flat().filter(Boolean))];

type DrillValues = Record<string, string | string[]>;

// The group's own value for each drill key, in query spelling.
export function drillValues(filter: Record<string, unknown> | null | undefined): DrillValues {
  const out: DrillValues = {};
  if (!filter) return out;
  for (const k of DRILL_KEYS) {
    if (k === 'l4_proto') {
      if (filter.l4_proto !== undefined && filter.l4_proto !== null) out.l4_proto = String(filter.l4_proto);
      continue;
    }
    if (present(filter[k])) out[k] = String(filter[k]);
  }
  if (Array.isArray(filter.trigger_reasons)) out.trigger_reason = (filter.trigger_reasons as unknown[]).map(String);
  if (Array.isArray(filter.domains)) out.domain = (filter.domains as unknown[]).map(String);
  return out;
}

const asList = (v: string | string[]) => (Array.isArray(v) ? v : [v]);

// The exact reviews of one group: its filter INTERSECTED with the base
// query (list filters are unioned = every value required; a group never
// replaces a narrower base filter).
export function groupDrillQuery(base: ReviewQuery, filter: Record<string, unknown> | null | undefined): ReviewQuery {
  const q: ReviewQuery = { ...base };
  for (const [k, v] of Object.entries(drillValues(filter))) {
    if (k === 'trigger_reason' || k === 'domain') q[k] = unionList(splitAnd(base[k]), asList(v)).join(',');
    else q[k] = asList(v).join(',');
  }
  return q;
}

// Flat-view route params selecting exactly one group (the Filter action).
export function groupFilterParams(params: Params, filter: Record<string, unknown> | null | undefined): Params {
  const p: Params = { ...params };
  for (const k of ['group_by', 'gsort', 'goffset', 'offset', 'review']) delete p[k];
  for (const [k, v] of Object.entries(drillValues(filter))) {
    if (k === 'trigger_reason') p.reason = unionList(splitAnd(params.reason), asList(v)).join(',');
    else if (k === 'domain') p.domain = unionList(splitAnd(params.domain), asList(v)).join(',');
    else p[k] = asList(v).join(',');
  }
  return p;
}

// Server-side bulk filter body for the Reviews view. A single active status
// chip (New, Needs Human, ...) is sent as filter.status so the dismissal never
// broadens to every active review; only "Open" means all active statuses.
export function bulkFilterRequest(params: Params, status: string, net: string, maxLimit: number) {
  const filter: Record<string, string> = {};
  if (status && status !== 'open') filter.status = status;
  if (params.host_id) filter.host_id = params.host_id;
  if (params.reason) filter.trigger_reason = params.reason;
  if (params.target_type) filter.target_type = params.target_type;
  const narrowed = Object.keys(filter).length > 0;
  const body: Record<string, unknown> = { network_id: net, limit: maxLimit };
  if (narrowed) body.filter = filter;
  else body.confirm_all_in_network = true;
  const desc = narrowed
    ? `All active reviews in ${net} matching ${Object.entries(filter).map(([k, v]) => `${k}=${v}`).join(', ')}.`
    : `EVERY active review in network ${net} (no narrowing filter).`;
  return { body, desc };
}

export const isOpen = (r: { status: string }) => OPEN_STATUSES.includes(r.status);

// "ip:port", bracketing IPv6 literals ("[2001:db8::1]:443"); bare address
// when there is no port.
export function endpoint(ip: unknown, port: unknown): string | null {
  if (blank(ip)) return null;
  const a = String(ip).trim();
  if (!(Number(port) > 0)) return a;
  return (a.includes(':') && !a.startsWith('[') ? `[${a}]` : a) + ':' + Number(port);
}

// Accepts ["a.example", ...] or [{domain|name: "a.example"}, ...]; trimmed, deduped.
export function resolvedDomains(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const x of v) {
    let dn: unknown = '';
    if (typeof x === 'string') dn = x;
    else if (x && typeof x === 'object') {
      const o = x as Record<string, unknown>;
      dn = o.domain || o.name || '';
    }
    const t = String(dn).trim();
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}

export interface TIMatch { indicator: string; kind?: string; feed?: string }
export function parseTIMatches(raw: unknown): TIMatch[] {
  const v = tryParse<unknown>(raw);
  return Array.isArray(v) ? v.filter((m): m is TIMatch => !!m && typeof (m as TIMatch).indicator === 'string') : [];
}

// The server ignores a leading "SID:<n> " on signals; mirror it so the
// pre-filled prefix and the length check match what will be stored.
export const stripSIDPrefix = (v: unknown) => String(v || '').replace(/^\s*SID:\d+\s*/i, '').trim();

export function signalSID(s: ExternalSignal): number {
  const raw = tryParse<{ metadata?: { sid?: unknown } }>(s.raw_summary_json || '') || {};
  const fromMeta = parseInt(String((raw.metadata || {}).sid ?? ''), 10);
  if (fromMeta > 0) return fromMeta;
  const m = /^\s*SID:(\d+)/.exec(s.signature_or_scenario || '');
  return m ? parseInt(m[1], 10) : 0;
}

export interface SIDInfo { sid: number; source: string; ip: string; signature: string }
const isIP = (v: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (v.includes(':') && /^[0-9a-fA-F:.]+$/.test(v));

// Resolves the SID for this review in strict priority order: a signal for the
// same target, then the review's own evidence.signature. Never falls back to
// an unrelated host signal (that could pre-fill the wrong SID).
export function reviewSID(it: ReviewItem, signals: ExternalSignal[], evidence: Record<string, unknown> | null): SIDInfo | null {
  const hit = signals.map(s => ({ s, sid: signalSID(s) })).find(x => x.sid > 0 && (x.s.domain === it.target || x.s.indicator === it.target));
  if (hit) {
    const ind = hit.s.indicator || '';
    return { sid: hit.sid, source: hit.s.source || 'suricata', ip: isIP(ind) ? ind : '', signature: hit.s.signature_or_scenario || String((evidence && evidence.signature) || '') };
  }
  const sig = evidence && typeof evidence.signature === 'string' ? evidence.signature : '';
  const m = /^\s*SID:(\d+)/.exec(sig);
  if (!m || !evidence) return null;
  const ip = [evidence.indicator, evidence.dst_ip].find((v): v is string => typeof v === 'string' && !!v && isIP(v)) || '';
  return { sid: parseInt(m[1], 10), source: typeof evidence.source === 'string' && evidence.source ? evidence.source : 'suricata', ip, signature: sig };
}
