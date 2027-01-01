// Lifecycle badges for rules / suppressions / exemptions / gateways.
import { ONLINE_MS, STALE_MS } from '../lib/constants';
import { fmtRel, parseTs } from '../lib/format';
import type { Gateway, PolicyRule } from '../types/api';
import { Badge } from './ui';

export function gwStatus(a: Gateway) {
  if (a.health_summary?.lost) return { key: 'lost', label: 'Lost', color: 'var(--crit)', cls: 'b-crit' };
  const t = parseTs(a.health_summary?.last_seen_at || a.last_heartbeat_at);
  const age = t ? Date.now() - t : Infinity;
  if (age < ONLINE_MS) return { key: 'online', label: 'Online', color: 'var(--ok)', cls: 'b-ok' };
  if (age < STALE_MS) return { key: 'stale', label: 'Stale', color: 'var(--med)', cls: 'b-med' };
  return { key: 'offline', label: 'Offline', color: 'var(--crit)', cls: 'b-crit' };
}

const expired = (ts?: string) => !!ts && (parseTs(ts) || 0) < Date.now();

export function RuleState({ r }: { r: PolicyRule }) {
  if (r.revoked_at) return <Badge text="revoked" />;
  if (r.expired_at) return <Badge text="expired" />;
  if (!r.enabled) return <Badge text="disabled" />;
  if (expired(r.expires_at)) return <Badge text="expired" />;
  if (r.expires_at) return <Badge text={'expires ' + fmtRel(r.expires_at)} cls="b-med" />;
  return <Badge text="active" cls="b-ok" />;
}
export const ruleActive = (r: PolicyRule) => !r.revoked_at && !r.expired_at && !!r.enabled && !expired(r.expires_at);

interface Lifecycle { revoked_at?: string; revoked_by?: string; expires_at?: string }
// permanentLabel: "permanent" for suppressions, "active" for triage rules.
export function LifecycleState({ r, permanentLabel = 'active' }: { r: Lifecycle; permanentLabel?: string }) {
  if (r.revoked_at) {
    return r.revoked_by === 'expiry-reaper' ? <Badge text="expired" /> : <Badge text="revoked" title={r.revoked_by ? 'by ' + r.revoked_by : undefined} />;
  }
  if (expired(r.expires_at)) return <Badge text="expired" />;
  if (r.expires_at) return <Badge text={'expires ' + fmtRel(r.expires_at)} cls="b-med" />;
  return <Badge text={permanentLabel} cls="b-ok" />;
}
