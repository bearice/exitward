// Read-only record detail drawers (flows, baselines, policies,
// suppressions, exemptions, gateways, audit entries).
import { RecordDrawer, BackButton, type BackAction } from '../../components/Drawer';
import { adapterStatusText, captureText, gatewayAdapters, gatewayHealth, HealthReasons, lastSeen, LostNotice } from '../../components/gatewayHealth';
import { HostCell, ScopeDetail, useScopeText } from '../../components/HostCells';
import { gwStatus, LifecycleState, RuleState } from '../../components/states';
import { ActionBadge, Badge, DCopy, DMono, DTime, JsonView, KV, Section, Tag, Tags, dText } from '../../components/ui';
import { useConsole } from '../../hooks/useConsole';
import { fmtBytes, fmtDur, fmtNum, lagText, tryParse } from '../../lib/format';
import { buildHash, hostHref } from '../../lib/route';
import type { AgentFilter, AuditEntry, Baseline, Exemption, Flow, Gateway, GatewayHealth, PolicyRule, Suppression } from '../../types/api';

export const flowDest = (f: Flow) => f.matched_domain || f.sni || f.http_host || f.dst_ip;
const bytes = (n?: number | null) => (n !== null && n !== undefined ? `${fmtBytes(n)} (${fmtNum(n)} B)` : '—');
const splitSignals = (v?: string) => String(v || '').split(/[,\s]+/).filter(Boolean);

export function FlowDetail({ f, back }: { f: Flow; back?: BackAction }) {
  const { hostText } = useConsole();
  const name = f.matched_domain || f.sni || f.http_host;
  return (
    <RecordDrawer
      title={flowDest(f) || 'Flow'}
      subtitle={`${f.l4_proto || ''}/${f.dst_port} · ${hostText(f.network_id, f.host_id || '')}`}
      raw={f}
      actions={[
        <BackButton key="back" back={back} />,
        f.host_id ? <a key="host" className="btn btn-sm" href={hostHref(f.network_id, f.host_id)}>Host details</a> : null,
        name ? <a key="flows" className="btn btn-sm" href={buildHash('flows', { target: name, net: f.network_id })}>Flows to target</a> : null,
      ]}
      rows={[
        ['Host', f.host_id ? <HostCell netId={f.network_id} hostId={f.host_id} href={hostHref(f.network_id, f.host_id)} extra={'@ ' + f.network_id} /> : '—'],
        ['Network', dText(f.network_id)],
        ['Source', <DMono v={`${f.src_ip}:${f.src_port}`} />],
        ['Destination', <DMono v={`${f.dst_ip}:${f.dst_port}`} />],
        ['5-tuple', <DMono v={`${f.l4_proto || '?'} ${f.src_ip}:${f.src_port} → ${f.dst_ip}:${f.dst_port}`} />],
        ['Protocol', <span><Tag>{f.l4_proto || '—'}</Tag>{f.app_proto ? <Tag>{f.app_proto}</Tag> : null}</span>],
        ['Matched domain', <DMono v={f.matched_domain} />],
        ['SNI', <DMono v={f.sni} />],
        ['HTTP host', <DMono v={f.http_host} />],
        !name && ['Destination type', <Badge text="raw IP" cls="b-high" />],
        ['Bytes out', bytes(f.bytes_out)],
        ['Bytes in', bytes(f.bytes_in)],
        (f.packets_out != null || f.packets_in != null) && ['Packets', `${fmtNum(f.packets_out || 0)} out / ${fmtNum(f.packets_in || 0)} in`],
        ['Duration', f.duration_sec != null ? fmtDur(f.duration_sec) : '—'],
        ['State', f.state ? <Badge text={f.state} /> : '—'],
        ['Started', <DTime ts={f.started_at} />],
        ['Ended', <DTime ts={f.ended_at} />],
        ['Capture point', dText(f.capture_point)],
        ['Agent', <DMono v={f.agent_id} />],
        !!(f.sensor_instance_id || f.sensor_run_id || f.sensor_flow_id) && ['Sensor', <DMono v={[f.sensor_instance_id, f.sensor_run_id, f.sensor_flow_id].filter(Boolean).join(' / ')} />],
        ['Flow ID', <DCopy v={f.id} />],
      ]}
    />
  );
}

export function BaselineDetail({ b, back }: { b: Baseline; back?: BackAction }) {
  const sig = splitSignals(b.signal_sources);
  const obj = (v: unknown) => (typeof v === 'object' && v !== null ? <JsonView value={v} /> : dText(v));
  return (
    <RecordDrawer
      title={b.target || 'Baseline'}
      subtitle={b.target_type}
      raw={b}
      actions={[<BackButton key="back" back={back} />]}
      rows={[
        ['Target', <DMono v={b.target} />],
        ['Target type', dText(b.target_type)],
        ['eTLD+1', <DMono v={b.etld_plus_one} />],
        ['Proto / port', <DMono v={`${b.l4_proto || 'any'}/${b.dst_port}`} />],
        ['Signal sources', sig.length ? <span><Tags items={sig} /></span> : '—'],
        ['Hits', fmtNum(b.hit_count || 0)],
        ['Bytes out', bytes(b.bytes_out_total)],
        ['Bytes in', bytes(b.bytes_in_total)],
        b.max_flow_duration_sec != null && ['Longest flow', fmtDur(b.max_flow_duration_sec)],
        ['Beacon score', b.beacon_score ? Number(b.beacon_score).toFixed(3) : '—'],
        b.exempt_only != null && ['Exempt only', b.exempt_only ? 'yes' : 'no'],
        ['First seen', <DTime ts={b.first_seen} />],
        ['Last seen', <DTime ts={b.last_seen} />],
        !!b.host_id && ['Host', <HostCell netId={b.network_id || ''} hostId={b.host_id} extra={'@ ' + b.network_id} />],
        !!b.asn && ['ASN', <DMono v={typeof b.asn === 'object' ? JSON.stringify(b.asn) : b.asn} />],
        !!b.rdap && ['RDAP', obj(b.rdap)],
        !!b.enrichment && ['Enrichment', obj(b.enrichment)],
        ['Baseline ID', <DCopy v={b.id} />],
      ]}
    />
  );
}

export function PolicyDetail({ r }: { r: PolicyRule }) {
  const scopeText = useScopeText();
  return (
    <RecordDrawer
      title={r.pattern || 'Policy rule'}
      subtitle={`${r.action} · ${r.scope_type} ${scopeText(r)}`}
      raw={r}
      rows={[
        ['Action', <ActionBadge action={r.action} />],
        ['Pattern', <DMono v={r.pattern} />],
        ['Match type', dText(r.match_type)],
        ['Proto / port', r.l4_proto || r.dst_port ? <DMono v={`${r.l4_proto || 'any'}/${r.dst_port || '*'}`} /> : 'any'],
        ['Scope', <ScopeDetail r={r} />],
        ['Network', dText(r.network_id)],
        ['Kind', dText(r.kind)],
        ['State', <RuleState r={r} />],
        ['Enabled', r.enabled ? 'yes' : 'no'],
        ['Expires', r.expires_at ? <DTime ts={r.expires_at} /> : 'never'],
        !!r.expired_at && ['Expired', <DTime ts={r.expired_at} />],
        !!r.revoked_at && ['Revoked', <DTime ts={r.revoked_at} />],
        ['Reason', dText(r.reason)],
        ['Created by', dText(r.created_by)],
        ['Created', <DTime ts={r.created_at} />],
        !!r.review_item_id && ['Review item', <a href={buildHash('reviews', { review: r.review_item_id, status: 'all' })}>{r.review_item_id}</a>],
        ['Rule ID', <DCopy v={r.id} />],
      ]}
    />
  );
}

export function SuppressionDetail({ r }: { r: Suppression }) {
  const scopeText = useScopeText();
  return (
    <RecordDrawer
      title={(r.match_kind === 'sid' ? 'SID ' : '') + r.match_value}
      subtitle={`${r.source} · ${r.scope_type} ${scopeText(r)}`}
      raw={r}
      rows={[
        ['Source', dText(r.source)],
        ['Match kind', dText(r.match_kind)],
        ['Match value', <DMono v={r.match_value} />],
        ['Scope', <ScopeDetail r={r} />],
        ['Network', dText(r.network_id)],
        ['Target type', dText(r.target_type)],
        ['Target value', r.target_value ? <DMono v={r.target_value} /> : 'any'],
        !!(r.l4_proto || r.dst_port) && ['Proto / port', <DMono v={`${r.l4_proto || 'any'}/${r.dst_port || '*'}`} />],
        ['State', <LifecycleState r={r} permanentLabel="permanent" />],
        ['Expires', r.expires_at ? <DTime ts={r.expires_at} /> : 'never (permanent)'],
        !!r.revoked_at && ['Revoked', <span><DTime ts={r.revoked_at} />{r.revoked_by ? ' by ' + r.revoked_by : ''}</span>],
        ['Hits', fmtNum(r.hit_count || 0)],
        ['Last hit', <DTime ts={r.last_hit_at} />],
        ['Reason', dText(r.reason)],
        ['Created by', dText(r.created_by)],
        ['Created', <DTime ts={r.created_at} />],
        ['Suppression ID', <DCopy v={r.id} />],
      ]}
    />
  );
}

export function ExemptionDetail({ r }: { r: Exemption }) {
  const scopeText = useScopeText();
  const list = (v?: (string | number)[]) => ((v || []).length ? <DMono v={(v || []).join(', ')} /> : '—');
  return (
    <RecordDrawer
      title={`Flow exemption · ${r.proto}`}
      subtitle={`${r.scope_type} ${scopeText(r)}`}
      raw={r}
      rows={[
        ['Scope', <ScopeDetail r={r} />],
        ['Network', dText(r.network_id)],
        ['Protocol', <DMono v={r.proto} />],
        ['Source ports', list(r.src_ports)],
        ['Source port ranges', list(r.src_port_ranges)],
        (r.dst_cidrs || []).length > 0 && ['Destination CIDRs', list(r.dst_cidrs)],
        ['Destination ports', list(r.dst_ports)],
        ['Destination port ranges', list(r.dst_port_ranges)],
        ['Baseline', r.skip_baseline ? 'skipped entirely' : 'recorded, never raises reviews'],
        ['State', <LifecycleState r={r} />],
        ['Expires', r.expires_at ? <DTime ts={r.expires_at} /> : 'never (permanent)'],
        !!r.revoked_at && ['Revoked', <span><DTime ts={r.revoked_at} />{r.revoked_by ? ' by ' + r.revoked_by : ''}</span>],
        ['Reason', dText(r.reason)],
        ['Created by', dText(r.created_by)],
        ['Created', <DTime ts={r.created_at} />],
        ['Exemption ID', <DCopy v={r.id} />],
      ]}
    />
  );
}

export function GatewayDetail({ a }: { a: Gateway }) {
  const st = gwStatus(a);
  const hl = tryParse<GatewayHealth>(a.health_json) || {};
  const synced = a.desired_revision === a.installed_revision && a.installed_revision === a.acked_revision;
  const adapters = gatewayAdapters(a, hl);
  const health = gatewayHealth(a, hl);
  const capture = captureText(hl.capture, hl.capture_drops);
  return (
    <RecordDrawer
      title={a.name || a.id}
      subtitle={a.id}
      raw={{ ...a, health_json: tryParse(a.health_json) ?? a.health_json ?? null }}
      sections={[adapters.length ? (
        <Section key="adapters" title={`Adapters (${adapters.length})`}>
          <div className="adapters">{adapters.map((ad, i) => (
            <div className="adapter-detail" key={ad.name + i}>
              <KV rows={[['Name', dText(ad.name)], ['Status', dText(adapterStatusText(ad))], ['Events read', fmtNum(ad.events_read || 0)],
                !!ad.reason && ['Reason', <span className={ad.status && ad.status !== 'ok' ? 'err' : ''}>{String(ad.reason)}</span>],
                !!ad.last_event_at && ['Last event', <DTime ts={ad.last_event_at} />],
                ad.clients != null && ['Connected clients', fmtNum(ad.clients)],
                !!ad.last_error && ['Last error', <span className="err">{String(ad.last_error)}</span>]]} />
            </div>
          ))}</div>
        </Section>
      ) : null]}
      rows={[
        ['Gateway ID', <DCopy v={a.id} />],
        ['Name', dText(a.name)],
        ['Network', dText(a.network_id)],
        ['Role', dText(a.role)],
        ['Status', <Badge text={st.label} cls={st.cls} />],
        ['Health', <HealthReasons status={health.status} reasons={health.reasons} />],
        ['Last heartbeat', <DTime ts={lastSeen(a)} />],
        !!a.health_summary?.lost && ['Lost', <LostNotice a={a} />],
        ['Revisions', <span><DMono v={`desired ${a.desired_revision} / installed ${a.installed_revision} / acked ${a.acked_revision}`} /> <Badge text={synced ? 'in sync' : 'drift'} cls={synced ? 'b-ok' : 'b-med'} /></span>],
        ['Agent version', dText(hl.agent_version)],
        ['Policy status', dText(hl.policy_status || 'disabled')],
        hl.policy_revision != null && ['Policy revision', <DMono v={hl.policy_revision} />],
        !!hl.policy_bundle_sha256 && ['Policy bundle', <DCopy v={hl.policy_bundle_sha256} />],
        !!hl.policy_valid_until && ['Policy valid until', <DTime ts={hl.policy_valid_until} />],
        ['Spool', hl.spool_bytes != null ? fmtBytes(hl.spool_bytes) : '—'],
        ['Spool evictions', fmtNum(hl.spool_evictions || 0)],
        ['Quarantined batches', fmtNum(hl.quarantined_batches || 0)],
        ['Parse errors', fmtNum(hl.parse_errors || 0)],
        ['Capture drops', <span title={capture.title}>{capture.text}</span>],
        ['Collector lag', lagText(hl.collector_lag_ms)],
      ]}
    />
  );
}

export function AuditDetail({ e }: { e: AuditEntry }) {
  const nv = tryParse<{ operation_digest?: string }>(e.new_value_json), ov = tryParse<{ operation_digest?: string }>(e.old_value_json);
  const digest = e.operation_digest || (nv && nv.operation_digest) || (ov && ov.operation_digest) || '';
  return (
    <RecordDrawer
      title={e.action || 'Audit entry'}
      subtitle={<div className="chips"><Badge text={`${e.actor_type}:${e.actor_id}`} cls="b-info" /><Badge text={'rev ' + e.revision} /><Badge text={e.network_id} /></div>}
      raw={e}
      sections={[
        <div key="diff" className="grid cols-2" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))' }}>
          <Section title="Before"><JsonView value={e.old_value_json || 'null'} /></Section>
          <Section title="After"><JsonView value={e.new_value_json || 'null'} /></Section>
        </div>,
      ]}
      rows={[
        ['Time', <DTime ts={e.created_at} />],
        ['Actor', <DMono v={`${e.actor_type}:${e.actor_id}`} />],
        ['Principal', dText(e.principal)],
        ['Action', <ActionBadge action={e.action} />],
        ['Network', dText(e.network_id)],
        ['Revision', dText(e.revision)],
        ['Target', <DMono v={e.target_ref} />],
        ['Operation digest', <DCopy v={digest} />],
        !!e.proposal_hash && ['Proposal hash', <DCopy v={e.proposal_hash} />],
        !!e.assessment_id && ['Assessment ID', <DCopy v={e.assessment_id} />],
        ['Reason', dText(e.reason)],
        ['Token ID', <DCopy v={e.token_id} />],
        ['Request ID', <DCopy v={e.request_id} />],
        ['Idempotency key', <DCopy v={e.idempotency_key} />],
        ['Entry ID', <DCopy v={e.id} />],
      ]}
    />
  );
}

export function AgentFilterDetail({ r }: { r: AgentFilter }) {
  return (
    <RecordDrawer
      title={r.name || 'Agent alert filter'}
      subtitle={`${r.action} · ${r.network_id}`}
      raw={r}
      rows={[
        ['Action', <Badge text={r.action} cls={r.action === 'drop' ? 'b-high' : 'b-info'} />],
        ['Network', dText(r.network_id)],
        !!r.sid && ['SID', <DMono v={r.sid} />],
        !!r.signature_exact && ['Exact signature', <DMono v={r.signature_exact} />],
        !!r.domain_exact && ['Exact domain', <DMono v={r.domain_exact} />],
        !!r.domain_suffix && ['Domain suffix', <DMono v={r.domain_suffix} />],
        ['Source CIDRs', (r.src_cidrs || []).length ? <DMono v={(r.src_cidrs || []).join(', ')} /> : 'any'],
        ['Destination', <DMono v={`${r.l4_proto || 'any'}/${(r.dst_ports || []).join(',') || '*'}`} />],
        r.action === 'coalesce' && ['Coalesce window', r.window_sec ? `${r.window_sec}s` : 'default'],
        ['State', <LifecycleState r={r} />],
        ['Expires', r.expires_at ? <DTime ts={r.expires_at} /> : 'never (permanent)'],
        !!r.revoked_at && ['Revoked', <span><DTime ts={r.revoked_at} />{r.revoked_by ? ' by ' + r.revoked_by : ''}</span>],
        ['Reason', dText(r.reason)],
        ['Created by', dText(r.created_by)],
        ['Created', <DTime ts={r.created_at} />],
        ['Filter ID', <DCopy v={r.id} />],
      ]}
    />
  );
}
