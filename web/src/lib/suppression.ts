// Pure builders for suppression / exemption / agent-filter request bodies.
import { SIG_PREFIX_MIN } from './constants';
import { cidrList, csvInts, csvList } from './lists';
import { stripSIDPrefix } from './review';

export interface SuppressionForm {
  network_id: string;
  source: string;
  match_kind: string; // sid | scenario_exact | signature_prefix
  match_value: string;
  scope_type: string;
  scope_id: string;
  target_type: string;
  target_value: string;
  ttl_sec: number;
  reason: string;
}

// Validates and normalizes a standalone Create Suppression form. Throws an
// Error with an operator-facing message on invalid input.
export function buildSuppressionBody(f: SuppressionForm): Record<string, unknown> {
  let value = f.match_value.trim();
  if (f.match_kind === 'sid') {
    const n = Number(value.replace(/^SID:/i, '').trim());
    if (!Number.isInteger(n) || n <= 0) throw new Error('SID must be a positive integer.');
    value = String(n);
  } else if (f.match_kind === 'signature_prefix') {
    value = stripSIDPrefix(value);
    if (value.length < SIG_PREFIX_MIN) throw new Error(`Signature prefix must be at least ${SIG_PREFIX_MIN} characters (excluding a leading SID:n).`);
  } else if (!value) {
    throw new Error('Scenario is required.');
  }
  if (value.length > 512) throw new Error('Match value is limited to 512 characters.');
  const scopeID = f.scope_type === 'network' ? f.network_id : f.scope_id.trim();
  if (f.scope_type !== 'network' && !scopeID) throw new Error(`${f.scope_type} scope requires a scope ID.`);
  if (f.target_type !== 'any' && !f.target_value.trim()) throw new Error('Target value is required unless the target is "any".');
  if (!f.reason.trim()) throw new Error('Reason is required.');
  return {
    network_id: f.network_id, source: f.source, match_kind: f.match_kind, match_value: value,
    scope_type: f.scope_type, scope_id: scopeID, target_type: f.target_type,
    target_value: f.target_type === 'any' ? '' : f.target_value.trim(), ttl_sec: f.ttl_sec, reason: f.reason.trim(),
  };
}

export function buildExemptionBody(v: Record<string, string | number | boolean>): Record<string, unknown> {
  const body: Record<string, unknown> = {
    network_id: v.network_id, scope_type: v.scope_type, scope_id: String(v.scope_id || '').trim(), proto: v.proto,
    src_ports: csvInts(v.src_ports), dst_ports: csvInts(v.dst_ports), src_port_ranges: csvList(v.src_port_ranges), dst_port_ranges: csvList(v.dst_port_ranges),
    skip_baseline: v.skip_baseline === 'true' || v.skip_baseline === true, ttl_sec: Number(v.ttl_sec), reason: String(v.reason || '').trim(),
  };
  // Sent only when non-empty so older servers keep accepting the body.
  const cidrs = cidrList(v.dst_cidrs);
  if (cidrs.length) body.dst_cidrs = cidrs;
  return body;
}

export function buildAgentFilterBody(v: Record<string, string | number | boolean>): Record<string, unknown> {
  const s = (k: string) => String(v[k] ?? '').trim();
  return {
    network_id: v.network_id, name: s('name'), action: v.action, sid: parseInt(s('sid'), 10) || 0,
    signature_exact: s('signature_exact'), domain_exact: s('domain_exact'), domain_suffix: s('domain_suffix'),
    src_cidrs: csvList(v.src_cidrs), dst_ports: csvInts(v.dst_ports), l4_proto: v.l4_proto,
    window_sec: v.action === 'coalesce' ? parseInt(s('window_sec'), 10) || 0 : 0, reason: s('reason'),
  };
}
