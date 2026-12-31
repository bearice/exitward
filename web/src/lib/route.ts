// Hash routing: "#/<route>?<params>". Kept byte-compatible with the
// previous vanilla console so bookmarked URLs (e.g. #/reviews?review=<id>,
// #/hosts?q=eth&host=<net>/<id>) keep working.
import type { Params } from '../types/api';

export const ROUTE_TITLES: Record<string, string> = {
  overview: 'Overview',
  reviews: 'Review Inbox',
  hosts: 'Hosts',
  flows: 'Flows',
  gateways: 'Gateways',
  acl: 'ACL',
  suppressions: 'Signal Suppressions',
  triage: 'Triage Rules',
  audit: 'Audit Log',
};

const ROUTE_ALIASES: Record<string, string> = {
  policies: 'acl',
};

export type ParamPatch = Record<string, string | number | null | undefined>;

const keep = (k: string, v: unknown) => v !== null && v !== undefined && (v !== '' || k === 'l4_proto');

export function parseHash(hash: string): { name: string; params: Params } {
  const raw = hash.replace(/^#\/?/, '');
  const i = raw.indexOf('?');
  const rawName = i >= 0 ? raw.slice(0, i) : raw;
  const name = ROUTE_ALIASES[rawName] || rawName;
  const qs = i >= 0 ? raw.slice(i + 1) : '';
  return { name: ROUTE_TITLES[name] ? name : 'overview', params: Object.fromEntries(new URLSearchParams(qs)) };
}

export function buildHash(name: string, params?: ParamPatch): string {
  const qs = new URLSearchParams(
    Object.entries(params || {}).filter(([k, v]) => keep(k, v)).map(([k, v]) => [k, String(v)]),
  ).toString();
  return '#/' + name + (qs ? '?' + qs : '');
}

export function mergeParams(cur: Params, patch: ParamPatch): Params {
  const out: Params = { ...cur };
  for (const [k, v] of Object.entries(patch)) {
    if (keep(k, v)) out[k] = String(v);
    else delete out[k];
  }
  return out;
}

export const hostHref = (netId: string, hostId: string) => buildHash('hosts', { host: netId + '/' + hostId });
