// Triage rules (migration 0007): flow exemptions and per-network triage
// settings. Agent alert filters (L2) live on the Signal Suppressions page.
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { ScopeCell, useScopeText } from '../components/HostCells';
import { LifecycleState } from '../components/states';
import { Badge, Card, EmptyState, ErrorBox, Skeleton, TimeAgo } from '../components/ui';
import { useConsole, type ConsoleApi } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { useLoad } from '../hooks/useLoad';
import { EXEMPT_TTLS, PROTOS, TRIAGE_NOTE } from '../lib/constants';
import { fmtRel } from '../lib/format';
import { csvList, portsText } from '../lib/lists';
import { buildExemptionBody } from '../lib/suppression';
import type { Exemption, PortRule, TriageSettingsView } from '../types/api';
import { RevokeButton, scopeNets } from './Suppressions';

const canTriageAdmin = (c: ConsoleApi) => c.canWrite() && c.feature('dynamic_triage') && c.can('policy_admin');

export async function createExemptionDialog(c: ConsoleApi): Promise<boolean> {
  const nets = scopeNets(c);
  if (!nets.length) { c.toast('No network in scope', true); return false; }
  const v = await c.prompt({
    title: 'New flow exemption', submit: 'Create',
    note: 'At least one port or port range is required. Protected hosts, network scope and infra / iot / server roles require two-step confirmation. ' + TRIAGE_NOTE,
    fields: [
      { key: 'network_id', label: 'Network', type: 'select', options: nets.map(n => [n, n]), value: nets[0] },
      { key: 'scope_type', label: 'Scope', type: 'select', options: [['host', 'Host'], ['role', 'Role'], ['network', 'Whole network']], value: 'host' },
      { key: 'scope_id', label: 'Scope ID (host id / role; empty for network)' },
      { key: 'proto', label: 'Protocol', type: 'select', options: PROTOS, value: 'udp' },
      { key: 'src_ports', label: 'Source ports (comma separated)' },
      { key: 'dst_ports', label: 'Destination ports (comma separated)' },
      { key: 'src_port_ranges', label: 'Source port ranges (e.g. 30300-30599)' },
      { key: 'dst_port_ranges', label: 'Destination port ranges' },
      { key: 'dst_cidrs', label: 'Destination CIDRs (optional; comma or newline separated)', type: 'textarea', rows: 2, max: 4000,
        placeholder: 'e.g. 192.0.2.0/24, 2001:db8::/32 — empty matches any destination' },
      { key: 'skip_baseline', label: 'Baseline', type: 'select', options: [['true', 'Skip baseline entirely (P2P / high cardinality)'], ['false', 'Record baseline, never raise reviews']], value: 'true' },
      { key: 'ttl_sec', label: 'Duration', type: 'select', options: EXEMPT_TTLS.map(([s, l]) => [String(s), l]), value: '0' },
      { key: 'reason', label: 'Reason', type: 'textarea', required: true },
    ],
  });
  if (!v) return false;
  return !!(await c.policyWrite('POST', '/api/v1/exemptions', buildExemptionBody(v), { success: 'Exemption created' }));
}

function ExemptionsCard({ inactive }: { inactive: boolean }) {
  const c = useConsole();
  const { net } = c;
  const { showExemption } = useDrawers();
  const scopeText = useScopeText();
  const { data, error } = useLoad(async signal => {
    const [d] = await Promise.all([api<{ exemptions?: Exemption[]; static_exempt_flows?: number }>('/api/v1/exemptions', { ...(net ? { network_id: net } : {}), include_inactive: inactive ? 'true' : '' }, signal), c.ensureHostNames(signal)]);
    return d;
  }, [net, inactive]);
  const admin = canTriageAdmin(c);
  const rows = ((data && data.exemptions) || []).filter(r => !net || r.network_id === net);
  return (
    <Card title="Flow exemptions" flush actions={admin ? <button className="btn btn-sm btn-primary" onClick={async () => { if (await createExemptionDialog(c)) c.refresh(); }}>New exemption</button> : null}>
      {error ? <ErrorBox>{error}</ErrorBox> : !data ? <Skeleton rows={3} /> : (
        <DataTable<Exemption>
          id="exemptions" rows={rows} onRow={showExemption}
          empty={inactive ? 'No flow exemptions.' : 'No active DB flow exemptions.' + (data.static_exempt_flows ? ` ${data.static_exempt_flows} static YAML exempt_flows also apply.` : '')}
          columns={[
            { key: 'scope', label: 'Scope', sort: r => r.scope_type + scopeText(r), render: r => <ScopeCell r={r} /> },
            { key: 'proto', label: 'Proto', sort: r => r.proto, render: r => <span className="mono">{r.proto}</span> },
            { key: 'src', label: 'Src ports', render: r => <span className="mono">{portsText(r.src_ports, r.src_port_ranges)}</span> },
            { key: 'dst', label: 'Dst ports', render: r => (
              <span className="mono">{portsText(r.dst_ports, r.dst_port_ranges)}{(r.dst_cidrs || []).length ? <span className="secondary trunc" title={(r.dst_cidrs || []).join(', ')}>{' → ' + (r.dst_cidrs || []).join(', ')}</span> : null}</span>
            ) },
            { key: 'base', label: 'Baseline', render: r => (r.skip_baseline ? <Badge text="skipped" /> : <Badge text="recorded" cls="b-info" />) },
            { key: 'state', label: 'State', render: r => <LifecycleState r={r} /> },
            { key: 'reason', label: 'Reason', render: r => <div className="trunc" title={r.reason}>{r.reason || '—'}</div> },
            { key: 'by', label: 'Created', sort: r => r.created_at, render: r => <div><TimeAgo ts={r.created_at} /><div className="secondary">{r.created_by}</div></div> },
            { key: 'ops', label: '', render: r => !r.revoked_at && admin ? (
              <RevokeButton label="Revoke flow exemption" path={`/api/v1/exemptions/${encodeURIComponent(r.id)}/revoke`} networkId={r.network_id}
                note={`${r.scope_type} ${scopeText(r)} · ${r.proto} src ${portsText(r.src_ports, r.src_port_ranges)} dst ${portsText(r.dst_ports, r.dst_port_ranges)}. Matching flows will raise reviews again.`} />
            ) : null },
          ]}
        />
      )}
    </Card>
  );
}

const BEACON_KEYS = ['enabled', 'min_samples', 'min_interval_sec', 'max_cv', 'score_threshold', 'long_tunnel_sec'];
const BOOL_KEYS = ['suppress_zero_reply_raw_ip', 'suppress_quic_no_sni', 'review_first_seen_in_observe'] as const;

function TriageSettingsCard({ netId }: { netId: string }) {
  const c = useConsole();
  const { data, error } = useLoad(signal => (netId
    ? api<{ triage_settings?: TriageSettingsView }>(`/api/v1/networks/${encodeURIComponent(netId)}/triage-settings`, null, signal)
    : Promise.resolve(null)), [netId]);
  if (!netId) return <Card title="Triage settings"><EmptyState message="Select a network to view its triage settings." /></Card>;
  if (error) return <Card title={`Triage settings · ${netId}`}><ErrorBox>{error}</ErrorBox></Card>;
  if (!data) return <Card title={`Triage settings · ${netId}`}><Skeleton rows={4} /></Card>;
  const v = data.triage_settings || {};
  const eff = v.effective || {}, def = v.defaults || {}, ov = v.overrides || {};
  const eb = eff.beacon || {}, db = def.beacon || {}, ob = ov.beacon || {};
  const boolText = (b?: boolean) => (b ? 'yes' : 'no');
  const portRules = (list?: PortRule[]) => (list || []).map(r => `${r.proto || 'any'}/${r.dst_port}`).join(', ') || '—';
  const row = (label: string, effVal: string, defVal: string, overridden: boolean) => (
    <tr key={label}><td>{label}</td><td className="mono">{effVal}</td><td className="mono muted">{defVal}</td>
      <td>{overridden ? <Badge text="db override" cls="b-info" /> : <Badge text="yaml" />}</td></tr>
  );
  const triBool = (key: string, cur: unknown) => ({ key, label: key, type: 'select' as const, value: cur === undefined ? '' : String(cur),
    options: [['', 'Inherit YAML default'], ['true', 'Enabled'], ['false', 'Disabled']] as [string, string][] });
  const edit = async () => {
    const r = await c.prompt({
      title: `Triage settings · ${netId}`, submit: 'Save', note: 'Empty / “Inherit” fields fall back to the YAML triage defaults. ' + TRIAGE_NOTE,
      fields: [
        { key: 'raw_ip_low_risk_ports', label: 'raw_ip_low_risk_ports (proto/port, comma separated; empty = inherit; "none" = empty list)',
          value: ov.raw_ip_low_risk_ports === undefined ? '' : ov.raw_ip_low_risk_ports.length ? portRules(ov.raw_ip_low_risk_ports) : 'none' },
        ...BOOL_KEYS.map(k => triBool(k, ov[k])),
        triBool('beacon.enabled', ob.enabled),
        ...BEACON_KEYS.slice(1).map(k => ({ key: 'beacon.' + k, label: `beacon.${k} (empty = inherit ${String(db[k])})`, value: ob[k] === undefined ? '' : String(ob[k]) })),
        { key: 'reason', label: 'Reason', type: 'textarea', required: true },
      ],
    });
    if (!r) return;
    const settings: Record<string, unknown> = {};
    const lr = String(r.raw_ip_low_risk_ports).trim();
    if (lr === 'none') settings.raw_ip_low_risk_ports = [];
    else if (lr) settings.raw_ip_low_risk_ports = csvList(lr).map(x => { const [p, port] = x.includes('/') ? x.split('/') : ['any', x]; return { proto: p.trim(), dst_port: parseInt(port, 10) }; });
    for (const k of BOOL_KEYS) if (r[k] !== '') settings[k] = r[k] === 'true';
    const beacon: Record<string, unknown> = {};
    if (r['beacon.enabled'] !== '') beacon.enabled = r['beacon.enabled'] === 'true';
    for (const k of ['min_samples', 'min_interval_sec', 'long_tunnel_sec']) if (String(r['beacon.' + k]).trim() !== '') beacon[k] = parseInt(String(r['beacon.' + k]), 10);
    for (const k of ['max_cv', 'score_threshold']) if (String(r['beacon.' + k]).trim() !== '') beacon[k] = parseFloat(String(r['beacon.' + k]));
    if (Object.keys(beacon).length) settings.beacon = beacon;
    if (await c.policyWrite('PUT', `/api/v1/networks/${encodeURIComponent(netId)}/triage-settings`, { settings, reason: String(r.reason).trim() }, { success: 'Triage settings saved' })) c.refresh();
  };
  return (
    <Card title={`Triage settings · ${netId}`} actions={canTriageAdmin(c) ? <button className="btn btn-sm btn-primary" onClick={() => void edit()}>Edit</button> : null}>
      <div style={{ display: 'grid', gap: '10px' }}>
        <div className="muted small">{v.source === 'db' ? `DB overrides · updated ${v.updated_at ? fmtRel(v.updated_at) : ''} by ${v.updated_by || '—'}` : 'No DB overrides: YAML defaults apply.'}</div>
        <div className="table-wrap" tabIndex={0} role="region" aria-label="triage settings table">
          <table>
            <thead><tr><th>Setting</th><th>Effective</th><th>YAML default</th><th>Source</th></tr></thead>
            <tbody>
              {row('raw_ip_low_risk_ports', portRules(eff.raw_ip_low_risk_ports), portRules(def.raw_ip_low_risk_ports), ov.raw_ip_low_risk_ports !== undefined)}
              {BOOL_KEYS.map(k => row(k, boolText(eff[k]), boolText(def[k]), ov[k] !== undefined))}
              {BEACON_KEYS.map(k => row('beacon.' + k, String(eb[k]), String(db[k]), ob[k] !== undefined))}
            </tbody>
          </table>
        </div>
      </div>
    </Card>
  );
}

export function TriagePage() {
  const c = useConsole();
  const { params, setParams } = c;
  const inactive = params.inactive === '1';
  const nets = scopeNets(c);
  const netId = params.tnet && nets.includes(params.tnet) ? params.tnet : nets[0] || '';
  return (
    <div style={{ display: 'grid', gap: '14px' }}>
      <div className="card"><div className="card-body rev-card"><Badge text={TRIAGE_NOTE} cls="b-info" /></div></div>
      <div className="toolbar">
        <label className="check"><input type="checkbox" checked={inactive} onChange={e => setParams({ inactive: e.target.checked ? '1' : '' })} /> Show inactive / revoked</label>
        <span className="spacer" />
        {nets.length > 1 ? (
          <label className="check">Settings network{' '}
            <select aria-label="Settings network" value={netId} onChange={e => setParams({ tnet: e.target.value })}>{nets.map(n => <option key={n} value={n}>{n}</option>)}</select>
          </label>
        ) : null}
      </div>
      <ExemptionsCard inactive={inactive} />
      <TriageSettingsCard netId={netId} />
      <div className="muted small">Agent alert filters (L2) are managed on <a href="#/suppressions">Signal Suppressions</a>.</div>
    </div>
  );
}
