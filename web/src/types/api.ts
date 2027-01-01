// Wire types for the Exitward REST API (internal/api). Fields are optional
// where older servers may omit them; the console must degrade gracefully.

export type Params = Record<string, string>;

export interface Me {
  principal?: string;
  token_id?: string;
  capabilities?: string[];
  networks?: string[];
  features?: Record<string, boolean | undefined>;
}

export interface Health {
  status?: string;
  driver?: string;
  version?: string;
}

export interface HostService { name: string; ports?: number[]; description?: string }
export interface HostEgress { target: string; target_type?: string; proto?: string; ports?: number[]; purpose?: string }
export interface HostContext {
  summary?: string;
  os?: string;
  owner?: string;
  tags?: string[];
  services?: HostService[];
  expected_egress?: HostEgress[];
  triage_guidance?: string;
}

export interface Host {
  id: string;
  network_id: string;
  display_name?: string;
  role?: string;
  mode?: string;
  protected?: boolean;
  agent_autonomy?: string;
  /** '' / absent = inherit gateway default; 'none' = DNS-only; 'tls_sni' = TPROXY TLS-SNI. */
  l7_inspect?: string;
  active_ips?: string[];
  active_macs?: string[];
  static_ips?: string[];
  macs?: string[];
  cidrs?: string[];
  baseline_count?: number;
  pending_reviews?: number;
  notes?: string;
  context?: HostContext | null;
  context_version?: number;
  context_updated_by?: string;
  context_updated_at?: string;
  created_at?: string;
  updated_at?: string;
}

export interface ReviewItem {
  id: string;
  network_id: string;
  host_id: string;
  target: string;
  target_type: string;
  l4_proto: string;
  dst_port: number;
  status: string;
  risk_score: number;
  trigger_reasons?: string[];
  occurrence_count?: number;
  created_at?: string;
  updated_at?: string;
  last_occurrence_at?: string;
  resolved_domains?: unknown;
  resolution?: string;
  resolution_note?: string;
  resolved_at?: string;
  resolved_by?: string;
  version: number;
  evidence_digest: string;
  evidence_json?: string;
}

export interface Enrichment {
  status: string;
  target?: string;
  target_type?: string;
  org?: string;
  asn?: string;
  registered_at?: string;
  domain_age_days?: number | null;
  registrar?: string;
  rdap_server?: string;
  last_error?: string;
  fetched_at?: string;
  expires_at?: string;
  ti_matches_json?: string;
}

export interface ExternalSignal {
  id?: string;
  signal_type: string;
  severity: string | number;
  source: string;
  observed_at?: string;
  signature_or_scenario?: string;
  domain?: string;
  domain_source?: string;
  indicator?: string;
  raw_summary_json?: string;
  suppressed_by?: string;
}

export interface Assessment {
  recommended_action: string;
  risk_score: number;
  confidence?: number;
  actor_type?: string;
  actor_id?: string;
  created_at?: string;
  provider?: string;
  model_name?: string;
  prompt_version?: string;
  reasoning?: string;
  evidence_digest?: string;
}

export interface ReviewDetail {
  item: ReviewItem;
  host?: Host | null;
  enrichment?: Enrichment | null;
  external_signals?: ExternalSignal[];
  external_signals_match?: string;
  assessments?: Assessment[];
  last_occurrence_at?: string;
  resolved_domains?: unknown;
}

export interface ReviewGroup {
  key: string;
  label: string;
  subtitle?: string;
  review_count: number;
  total_occurrences: number;
  host_count: number;
  max_risk: number;
  newest_updated_at?: string;
  sample_targets?: string[];
  filter?: Record<string, unknown> | null;
}

export interface Flow {
  id: string;
  network_id: string;
  host_id?: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  l4_proto?: string;
  app_proto?: string;
  matched_domain?: string;
  sni?: string;
  http_host?: string;
  bytes_out?: number;
  bytes_in?: number;
  packets_out?: number;
  packets_in?: number;
  duration_sec?: number;
  state?: string;
  started_at?: string;
  ended_at?: string;
  capture_point?: string;
  agent_id?: string;
  sensor_instance_id?: string;
  sensor_run_id?: string;
  sensor_flow_id?: string;
}

export interface Baseline {
  id: string;
  network_id?: string;
  host_id?: string;
  target: string;
  target_type?: string;
  etld_plus_one?: string;
  l4_proto?: string;
  dst_port: number;
  signal_sources?: string;
  hit_count?: number;
  bytes_out_total?: number;
  bytes_in_total?: number;
  max_flow_duration_sec?: number | null;
  beacon_score?: number;
  exempt_only?: boolean | null;
  first_seen?: string;
  last_seen?: string;
  asn?: unknown;
  rdap?: unknown;
  enrichment?: unknown;
}

export interface Gateway {
  id: string;
  name?: string;
  network_id: string;
  role?: string;
  last_heartbeat_at?: string;
  desired_revision?: number;
  installed_revision?: number;
  acked_revision?: number;
  health_json?: string;
  /** When the server's liveness monitor declared this gateway lost (absent when not lost). */
  lost_at?: string;
  /** Last heartbeat received before that outage. */
  lost_last_heartbeat_at?: string;
  /** Derived by the server (absent from servers before this field existed). */
  health_summary?: GatewaySummary;
}

export interface GatewayAdapter {
  name: string;
  /** "unknown" in health_summary when the report is too old to be current. */
  status?: string;
  /** The status the agent last reported, set when status is "unknown". */
  reported_status?: string;
  events_read?: number;
  last_error?: string;
  reason?: string;
  last_event_at?: string;
  clients?: number;
  drops?: number;
  counters?: Record<string, number>;
}

export interface CaptureHealth {
  known?: boolean;
  window_sec?: number;
  window_packets?: number;
  window_drops?: number;
  window_drop_ratio?: number;
  drop_threshold?: number;
  drop_min_packets?: number;
  kernel_packets?: number;
  kernel_drops?: number;
  sensor_restarts?: number;
  last_sample_at?: string;
}

export interface GatewaySummary {
  status: string;
  reasons?: string[];
  heartbeat_age_sec?: number;
  /** Server receive time of the latest heartbeat. */
  last_seen_at?: string;
  /** True while the server has declared the gateway lost and nothing was received since. */
  lost?: boolean;
  lost_since?: string;
  lost_declared_at?: string;
  capture?: CaptureHealth;
  adapters?: GatewayAdapter[];
}

export interface GatewayHealth {
  agent_version?: string;
  policy_status?: string;
  policy_revision?: number;
  policy_bundle_sha256?: string;
  policy_valid_until?: string;
  spool_bytes?: number;
  spool_evictions?: number;
  quarantined_batches?: number;
  parse_errors?: number;
  capture_drops?: number;
  collector_lag_ms?: number;
  capture?: CaptureHealth;
  adapters?: GatewayAdapter[];
}

export interface ScopedRecord {
  id: string;
  network_id: string;
  scope_type: string;
  scope_id?: string;
}

export interface PolicyRule extends ScopedRecord {
  action: string;
  pattern: string;
  match_type: string;
  l4_proto?: string;
  dst_port?: number;
  kind?: string;
  enabled?: boolean;
  expires_at?: string;
  expired_at?: string;
  revoked_at?: string;
  reason?: string;
  created_by?: string;
  created_at?: string;
  review_item_id?: string;
}

export interface Suppression extends ScopedRecord {
  source: string;
  match_kind: string;
  match_value: string;
  target_type: string;
  target_value?: string;
  l4_proto?: string;
  dst_port?: number;
  expires_at?: string;
  revoked_at?: string;
  revoked_by?: string;
  hit_count?: number;
  last_hit_at?: string;
  reason?: string;
  created_by?: string;
  created_at?: string;
}

export interface Exemption extends ScopedRecord {
  proto: string;
  src_ports?: number[];
  dst_ports?: number[];
  src_port_ranges?: string[];
  dst_port_ranges?: string[];
  dst_cidrs?: string[];
  skip_baseline?: boolean;
  expires_at?: string;
  revoked_at?: string;
  revoked_by?: string;
  reason?: string;
  created_by?: string;
  created_at?: string;
}

export interface AgentFilter {
  id: string;
  network_id: string;
  name?: string;
  action: string;
  sid?: number;
  signature_exact?: string;
  domain_exact?: string;
  domain_suffix?: string;
  src_cidrs?: string[];
  dst_ports?: number[];
  l4_proto?: string;
  window_sec?: number;
  expires_at?: string;
  revoked_at?: string;
  revoked_by?: string;
  reason?: string;
  created_by?: string;
  created_at?: string;
}

export interface AuditEntry {
  id: string;
  created_at?: string;
  actor_type?: string;
  actor_id?: string;
  principal?: string;
  action?: string;
  network_id?: string;
  revision?: number;
  target_ref?: string;
  operation_digest?: string;
  proposal_hash?: string;
  assessment_id?: string;
  reason?: string;
  token_id?: string;
  request_id?: string;
  idempotency_key?: string;
  old_value_json?: string;
  new_value_json?: string;
}

export interface SystemStats {
  server?: {
    go_version?: string;
    heap_alloc_bytes?: number;
    sys_bytes?: number;
    goroutines?: number;
    uptime_sec?: number;
    started_at?: string;
  };
  database?: {
    driver?: string;
    size_bytes?: number;
    wal_bytes?: number;
    counts?: { hosts?: number; baselines?: number; flows?: number; open_reviews?: number };
  };
  egress_24h?: { hour: string; bytes_out?: number; flow_count?: number }[];
}

export interface AffectedHost {
  host_id: string;
  protected?: boolean;
  indirect?: boolean;
  mode_before?: string;
  mode_after?: string;
  probe_target?: string;
  verdict_before?: string;
  verdict_after?: string;
}

export interface PolicyPreview {
  operation?: string;
  network_id?: string;
  summary?: string;
  state_version?: number;
  confirmation_token?: string;
  confirmation_expires_at?: string;
  protected_hosts?: string[];
  affected_hosts?: AffectedHost[];
  moved_rules?: number;
  delete_impact?: Record<string, number>;
  candidates?: BootstrapCandidate[];
}

export interface BootstrapCandidate {
  key: string;
  rule: { match_type?: string; pattern?: string; l4_proto?: string; dst_port?: number };
}

export interface BootstrapResult {
  candidates?: BootstrapCandidate[];
  skipped?: Record<string, number>;
  candidate_digest?: string;
  state_version?: number;
  summary?: string;
}

export interface BulkPreview {
  selected_count: number;
  matched_count?: number;
  has_more?: boolean;
  skipped_ids?: string[];
  sample_ids?: string[];
  protected_hosts?: string[];
  confirmation_token?: string;
  selection_digest?: string;
}

export interface WriteResult {
  summary?: string;
  [k: string]: unknown;
}

export interface Revision {
  revision: number;
  issued_at?: string;
  valid_until?: string;
  content_sha256?: string;
}

export interface TriageSettingsView {
  source?: string;
  updated_at?: string;
  updated_by?: string;
  effective?: TriageSettings;
  defaults?: TriageSettings;
  overrides?: TriageSettings;
}
export interface PortRule { proto?: string; dst_port: number }
export interface TriageSettings {
  raw_ip_low_risk_ports?: PortRule[];
  suppress_zero_reply_raw_ip?: boolean;
  suppress_quic_no_sni?: boolean;
  review_first_seen_in_observe?: boolean;
  beacon?: Record<string, number | boolean | undefined>;
}
