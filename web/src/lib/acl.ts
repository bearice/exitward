// Effective ACL helpers mirroring internal/eval/eval.go scope and lifecycle
// semantics so the Console displays what the gateway actually enforces.
import { parseTs } from './format';
import type { Host, PolicyRule } from '../types/api';

export type AclRuleFilter = 'active' | 'allow' | 'override_allow' | 'temp' | 'deny' | 'log_only' | 'inactive' | 'all';

export function isRuleActive(r: PolicyRule, now = Date.now()): boolean {
  if (r.revoked_at || r.expired_at || !r.enabled) return false;
  if (r.expires_at) {
    const exp = parseTs(r.expires_at);
    if (exp !== null && exp <= now) return false;
  }
  return true;
}

export function isTempRule(r: PolicyRule): boolean {
  return !!r.expires_at || r.kind === 'temporary';
}

// Mirrors eval.RuleScopeApplies: network matches (or rule network_id empty),
// then global | role == host.role | host == host.id.
export function ruleScopeAppliesToHost(r: PolicyRule, host: Pick<Host, 'id' | 'network_id' | 'role'>): boolean {
  if (r.network_id && r.network_id !== host.network_id) return false;
  switch (r.scope_type) {
    case 'global':
      return true;
    case 'role':
      return !!host.role && r.scope_id === host.role;
    case 'host':
      return r.scope_id === host.id;
    default:
      return false;
  }
}

export function hostModeRank(mode?: string): number {
  if (mode === 'enforce_whitelist') return 0;
  if (mode === 'warn') return 1;
  if (mode === 'observe') return 2;
  return 3;
}

export function hostModeBadgeClass(mode?: string): string {
  if (mode === 'enforce_whitelist') return 'b-high';
  if (mode === 'warn') return 'b-med';
  return 'b-mute';
}

export function l7InspectBadge(l7Inspect?: string): { text: string; short: string; cls: string } {
  if (l7Inspect === 'tls_sni') return { text: 'L1 DNS + L2 SNI', short: 'L1+L2 SNI', cls: 'b-info' };
  if (l7Inspect === 'none') return { text: 'L1: DNS/L4', short: 'L1 DNS/L4', cls: 'b-mute' };
  return { text: 'Default', short: 'Default', cls: 'b-mute' };
}

export function ruleLayerBadge(r: PolicyRule, host?: Pick<Host, 'l7_inspect'>): { text: string; cls: string } {
  if (r.match_type === 'ip_cidr') return { text: 'L4 CIDR', cls: 'b-mute' };
  if (host?.l7_inspect === 'tls_sni') return { text: 'DNS+SNI', cls: 'b-info' };
  return { text: 'DNS', cls: 'b-ok' };
}

export function scopeProvenance(r: PolicyRule): string {
  if (r.scope_type === 'global') return 'global';
  if (r.scope_type === 'role') return `role: ${r.scope_id || '—'}`;
  return 'host';
}

export interface HostRuleBuckets {
  allActive: PolicyRule[];
  l4Allows: PolicyRule[];
  domainAllows: PolicyRule[];
  tempGrants: PolicyRule[];
  denies: PolicyRule[];
  overrides: PolicyRule[];
  logOnly: PolicyRule[];
}

export function bucketHostRules(rules: PolicyRule[], host: Pick<Host, 'id' | 'network_id' | 'role'>, now = Date.now()): HostRuleBuckets {
  const allActive = rules.filter(r => isRuleActive(r, now) && ruleScopeAppliesToHost(r, host));
  const byPattern = (a: PolicyRule, b: PolicyRule) => a.pattern.localeCompare(b.pattern) || (a.dst_port || 0) - (b.dst_port || 0);
  const l4Allows: PolicyRule[] = [];
  const domainAllows: PolicyRule[] = [];
  const tempGrants: PolicyRule[] = [];
  const denies: PolicyRule[] = [];
  const overrides: PolicyRule[] = [];
  const logOnly: PolicyRule[] = [];
  for (const r of allActive) {
    if (r.action === 'deny') denies.push(r);
    else if (r.action === 'override_allow') overrides.push(r);
    else if (r.action === 'log_only') logOnly.push(r);
    else if (r.action === 'allow') {
      if (isTempRule(r)) tempGrants.push(r);
      else if (r.match_type === 'ip_cidr') l4Allows.push(r);
      else domainAllows.push(r);
    }
  }
  l4Allows.sort(byPattern);
  domainAllows.sort(byPattern);
  tempGrants.sort((a, b) => (parseTs(a.expires_at) || Infinity) - (parseTs(b.expires_at) || Infinity) || byPattern(a, b));
  denies.sort(byPattern);
  overrides.sort(byPattern);
  logOnly.sort(byPattern);
  return { allActive, l4Allows, domainAllows, tempGrants, denies, overrides, logOnly };
}

export interface AclSummary {
  enforcedHosts: number;
  warnHosts: number;
  observeHosts: number;
  activeAllows: number;
  activeTempGrants: number;
  soonestTempExpiry: string | null;
  activeDenies: number;
  activeOverrides: number;
  activeLogOnly: number;
  activeTotal: number;
  inactiveTotal: number;
}

export function summarizeAcl(hosts: Host[], rules: PolicyRule[], now = Date.now()): AclSummary {
  const enforcedHosts = hosts.filter(h => h.mode === 'enforce_whitelist').length;
  const warnHosts = hosts.filter(h => h.mode === 'warn').length;
  const observeHosts = hosts.filter(h => !h.mode || h.mode === 'observe').length;
  let activeAllows = 0;
  let activeTempGrants = 0;
  let soonestTs = Infinity;
  let soonestTempExpiry: string | null = null;
  let activeDenies = 0;
  let activeOverrides = 0;
  let activeLogOnly = 0;
  let activeTotal = 0;
  let inactiveTotal = 0;
  for (const r of rules) {
    if (!isRuleActive(r, now)) { inactiveTotal++; continue; }
    activeTotal++;
    if (r.action === 'allow' || r.action === 'override_allow') activeAllows++;
    if (r.action === 'override_allow') activeOverrides++;
    if (r.action === 'deny') activeDenies++;
    if (r.action === 'log_only') activeLogOnly++;
    if (isTempRule(r) && (r.action === 'allow' || r.action === 'override_allow')) {
      activeTempGrants++;
      const t = parseTs(r.expires_at);
      if (t !== null && t < soonestTs) { soonestTs = t; soonestTempExpiry = r.expires_at || null; }
    }
  }
  return {
    enforcedHosts, warnHosts, observeHosts,
    activeAllows, activeTempGrants, soonestTempExpiry,
    activeDenies, activeOverrides, activeLogOnly,
    activeTotal, inactiveTotal,
  };
}

export function filterAllRules(rules: PolicyRule[], filter: AclRuleFilter, now = Date.now()): PolicyRule[] {
  return rules.filter(r => {
    const active = isRuleActive(r, now);
    switch (filter) {
      case 'active': return active;
      case 'allow': return active && r.action === 'allow';
      case 'override_allow': return active && r.action === 'override_allow';
      case 'temp': return active && isTempRule(r);
      case 'deny': return active && r.action === 'deny';
      case 'log_only': return active && r.action === 'log_only';
      case 'inactive': return !active;
      case 'all': return true;
    }
  });
}

export function rulePortText(r: PolicyRule): string {
  const proto = r.l4_proto || 'any';
  if (r.dst_port) return `${proto}/${r.dst_port}`;
  return proto;
}
