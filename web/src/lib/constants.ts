export const OPEN_STATUSES = ['new', 'enriching', 'agent_triaged', 'needs_human'];
export const ALL_STATUSES = [...OPEN_STATUSES, 'approved', 'denied', 'suppressed'];
export const KNOWN_REASONS = ['raw_ip', 'no_sni', 'first_seen', 'ids_alert', 'ti_hit', 'beacon_suspected', 'newly_registered_domain', 'sni_is_ip'];
export const TEMP_TTLS: [number, string][] = [[3600, '1 hour'], [4 * 3600, '4 hours'], [8 * 3600, '8 hours'], [24 * 3600, '24 hours']];
export const SUPPRESS_TTLS: [number, string][] = [[24 * 3600, '24 hours'], [7 * 24 * 3600, '7 days'], [30 * 24 * 3600, '30 days'], [0, 'Permanent']];
export const EXEMPT_TTLS: [number, string][] = [[0, 'Permanent'], [24 * 3600, '24 hours'], [7 * 24 * 3600, '7 days'], [30 * 24 * 3600, '30 days']];
export const NARROW_TARGETS = ['domain_exact', 'domain_suffix', 'ip'];
export const PROTOS: [string, string][] = [['any', 'any'], ['tcp', 'tcp'], ['udp', 'udp'], ['icmp', 'icmp'], ['icmpv6', 'icmpv6']];
export const HOST_ROLES = ['unknown', 'workstation', 'mobile', 'server', 'infra', 'iot', 'container', 'vpn_client'];
export const HOST_MODES = ['observe', 'warn', 'enforce_whitelist'];
export const HOST_AUTONOMY = ['none', 'suggest_only', 'auto_low_risk'];
// Phase 4 per-host optional TPROXY L7 inspection ('' inherits the gateway
// nft-helper proxy.default_inspect).
export const HOST_L7_INSPECT: [string, string][] = [['', 'Default'], ['none', 'None (DNS-only)'], ['tls_sni', 'TLS-SNI (TPROXY)']];
export const l7InspectLabel = (v?: string) => (HOST_L7_INSPECT.find(([k]) => k === (v || '')) || [v || '', v || 'Default'])[1];
export const ROLE_SECTIONS = ['server', 'infra', 'container', 'workstation', 'mobile', 'iot', 'vpn_client', 'unknown'];
export const POLICY_ACTIONS = ['allow', 'deny', 'override_allow', 'log_only'];
export const POLICY_MATCH_TYPES = ['exact_domain', 'suffix_domain', 'ip_cidr'];

export const SUPPRESS_NOTE = 'Suppression silences review/alert creation only. Egress policy is unchanged and suppressed signals are still recorded.';
export const DESIRED_NOTE = 'Desired policy (signed revisions enforced by gateway nft-helper; L7 TLS-SNI inspection is optional per host)';
export const TRIAGE_NOTE = 'Triage rules shape review / alert creation only. Egress policy is unchanged (no state version bump, no signed revision).';
export const HOST_CTX_NOTE = 'Advisory documentation only: host context never creates or changes egress policy, state_version, or signed revisions.';
export const BULK_NOTE = 'Bulk dismiss only closes review items as suppressed/dismissed. Egress policy, rules, and signed revisions are unchanged.';
export const DIRECTION_HINT = 'The IDS alert fired on the server→client response; source and destination were swapped so the remote (service) port is the destination port.';

export const PAGE_MAX = 200; // server-side NormalizeLimit cap
export const REFRESH_MS = 30000;
export const ONLINE_MS = 2 * 60 * 1000;
export const STALE_MS = 10 * 60 * 1000;
export const BULK_MAX_IDS = 200;
export const BULK_MAX_LIMIT = 500;
export const GROUP_PAGE = 50;
export const RESOLVED_MAX = 24;
export const SIG_PREFIX_MIN = 4;

export const REASON_STYLE: Record<string, string> = {
  ids_alert: 'b-crit', ti_hit: 'b-crit', raw_ip: 'b-high', newly_registered_domain: 'b-high', no_sni: 'b-med', first_seen: 'b-info',
};
export const STATUS_STYLE: Record<string, string> = {
  new: 'b-info', enriching: 'b-info', agent_triaged: 'b-med', needs_human: 'b-high', approved: 'b-ok', denied: 'b-crit', suppressed: 'b-mute',
};
export const REASON_TEXT: Record<string, string> = {
  raw_ip: 'Connection to a bare IP address (no DNS / SNI name).',
  no_sni: 'TLS / QUIC without SNI: the destination name is hidden.',
  ids_alert: 'An IDS signature fired for this traffic.',
  ti_hit: 'The destination matches a threat-intel indicator.',
  newly_registered_domain: 'The domain was registered recently.',
  first_seen: 'First time this host contacted this destination.',
  beacon_suspected: 'Periodic, beacon-like connection timing (or a long-lived tunnel).',
  long_tunnel: 'Unusually long-lived connection.',
  policy_denied: 'Traffic matches a deny rule (would be blocked when enforced).',
  cardinality_overflow: 'Too many distinct destinations to baseline individually.',
};

export const GROUP_BY_OPTIONS: [string, string][] = [['', 'None'], ['host', 'Host'], ['role', 'Role'], ['target', 'Target'], ['domain', 'Domain (eTLD+1)'],
  ['port', 'Proto / Port'], ['trigger_reason', 'Trigger Reason'], ['ids_sid', 'IDS SID'], ['host_port', 'Host × Port'], ['host_sid', 'Host × SID']];
export const GROUP_SORT_OPTIONS: [string, string][] = [['count', 'Count'], ['risk', 'Max Risk'], ['occurrences', 'Occurrences'], ['recent', 'Recent']];
// Group filter keys (GET /api/v1/reviews/groups filter object -> list query).
export const DRILL_KEYS = ['network_id', 'host_id', 'role', 'target_type', 'target', 'domain', 'l4_proto', 'dst_port', 'trigger_reason', 'ids_sid'];
// Drill-down route params the server-side bulk filter cannot express.
export const DRILL_ONLY = ['network_id', 'role', 'target', 'domain', 'l4_proto', 'dst_port', 'ids_sid'];

export const RISK_OPTIONS: [string, string][] = [['', 'Any risk'], ['25', 'Risk ≥ 25'], ['45', 'Risk ≥ 45'], ['75', 'Risk ≥ 75']];
export const TARGET_TYPE_OPTIONS: [string, string][] = [['', 'Any target'], ['domain', 'Domain'], ['raw_ip', 'Raw IP']];
