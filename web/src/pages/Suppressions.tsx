// Signal suppressions (L1, server side) + agent alert filters (L2, edge).
import { useState, type FormEvent } from 'react';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { ScopeCell, useScopeText } from '../components/HostCells';
import { LifecycleState } from '../components/states';
import { Badge, Card, ErrorBox, Skeleton, TimeAgo } from '../components/ui';
import { useConsole, type ConsoleApi } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { useLoad } from '../hooks/useLoad';
import { HOST_ROLES, NARROW_TARGETS, PROTOS, SIG_PREFIX_MIN, SUPPRESS_NOTE, SUPPRESS_TTLS } from '../lib/constants';
import { fmtNum } from '../lib/format';
import { buildAgentFilterBody, buildSuppressionBody, type SuppressionForm } from '../lib/suppression';
import type { AgentFilter, Suppression } from '../types/api';

export const scopeNets = (c: ConsoleApi) => (c.net ? [c.net] : ((c.me && c.me.networks) || c.networks).slice());
const canSuppress = (c: ConsoleApi) => c.canWrite() && c.feature('signal_suppressions') && (c.can('triage') || c.can('policy_admin'));
const canTriageAdmin = (c: ConsoleApi) => c.canWrite() && c.feature('dynamic_triage') && c.can('policy_admin');

export function RevokeButton({ label, path, networkId, note }: { label: string; path: string; networkId: string; note: string }) {
  const c = useConsole();
  return (
    <button className="btn btn-sm btn-danger" onClick={async e => {
      e.stopPropagation();
      const v = await c.prompt({ title: label, submit: 'Revoke', fields: [{ key: 'reason', label: 'Reason', type: 'textarea' }], note });
      if (!v) return;
      const res = await c.policyWrite('POST', path, { network_id: networkId, reason: v.reason }, { success: 'Revoked' });
      if (res) c.refresh();
    }}>Revoke</button>
  );
}

// Standalone Create Suppression form (the review drawer's "Suppress SID"
// pre-fills the same fields from an IDS alert).
export function CreateSuppressionModal({ nets, done }: { nets: string[]; done: (v: Record<string, unknown> | null) => void }) {
  const { can } = useConsole();
  const admin = can('policy_admin');
  const [f, setF] = useState<SuppressionForm>({
    network_id: nets[0] || '', source: 'suricata', match_kind: 'sid', match_value: '', scope_type: 'host', scope_id: '',
    target_type: 'domain_exact', target_value: '', ttl_sec: 24 * 3600, reason: '',
  });
  const [err, setErr] = useState('');
  const set = <K extends keyof SuppressionForm>(k: K, v: SuppressionForm[K]) => setF(s => ({ ...s, [k]: v }));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    try { done(buildSuppressionBody(f)); } catch (ex) { setErr(ex instanceof Error ? ex.message : String(ex)); }
  };
  const matchLabel = f.match_kind === 'sid' ? 'SID' : f.match_kind === 'signature_prefix' ? 'Signature prefix' : 'Scenario (exact)';
  return (
    <>
      <h3>New signal suppression</h3>
      <form style={{ display: 'grid', gap: '12px' }} onSubmit={submit} data-testid="create-suppression">
        <label className="field"><span>Network</span>
          <select aria-label="Network" value={f.network_id} onChange={e => set('network_id', e.target.value)}>{nets.map(n => <option key={n} value={n}>{n}</option>)}</select>
        </label>
        <label className="field"><span>Source</span>
          <select aria-label="Source" value={f.source} onChange={e => set('source', e.target.value)}>{['suricata', 'crowdsec', 'generic'].map(s => <option key={s} value={s}>{s}</option>)}</select>
        </label>
        <label className="field"><span>Match kind</span>
          <select aria-label="Match kind" value={f.match_kind} onChange={e => set('match_kind', e.target.value)}>
            <option value="sid">SID (exact)</option>
            <option value="scenario_exact">Scenario (exact)</option>
            <option value="signature_prefix">Signature prefix (case-insensitive)</option>
          </select>
        </label>
        <label className="field"><span>{matchLabel}</span>
          <input type="text" aria-label="Match value" maxLength={512} required value={f.match_value} onChange={e => set('match_value', e.target.value)}
            placeholder={f.match_kind === 'sid' ? '2027865' : f.match_kind === 'signature_prefix' ? 'e.g. ET POLICY Example Family (min 4 chars)' : 'crowdsecurity/ssh-bf'} />
          {f.match_kind === 'signature_prefix' ? <span className="muted small">{`Literal prefix, at least ${SIG_PREFIX_MIN} characters; a leading "SID:n " is ignored. No regex.`}</span> : null}
        </label>
        <label className="field"><span>Scope</span>
          <select aria-label="Scope" value={f.scope_type} onChange={e => set('scope_type', e.target.value)}>
            <option value="host">Host</option>{admin ? <option value="role">Role</option> : null}{admin ? <option value="network">Whole network</option> : null}
          </select>
        </label>
        {f.scope_type !== 'network' ? (
          <label className="field"><span>{f.scope_type === 'role' ? `Role (${HOST_ROLES.join(', ')})` : 'Host ID'}</span>
            <input type="text" aria-label="Scope ID" required value={f.scope_id} onChange={e => set('scope_id', e.target.value)} />
          </label>
        ) : null}
        <label className="field"><span>Target</span>
          <select aria-label="Target" value={f.target_type} onChange={e => set('target_type', e.target.value)}>
            <option value="domain_exact">Exact domain</option><option value="domain_suffix">Domain suffix (whole DNS labels)</option><option value="ip">IP address</option>
            {admin ? <option value="any">Any destination</option> : null}
          </select>
        </label>
        {f.target_type !== 'any' ? (
          <label className="field"><span>Target value</span><input type="text" aria-label="Target value" required value={f.target_value} onChange={e => set('target_value', e.target.value)} /></label>
        ) : null}
        <label className="field"><span>Duration</span>
          <select aria-label="Duration" value={String(f.ttl_sec)} onChange={e => set('ttl_sec', Number(e.target.value))}>{SUPPRESS_TTLS.map(([v, l]) => <option key={v} value={String(v)}>{l}</option>)}</select>
        </label>
        <label className="field"><span>Reason</span><textarea aria-label="Reason" maxLength={1000} required value={f.reason} onChange={e => set('reason', e.target.value)} /></label>
        {err ? <div className="error-box" role="alert">{err}</div> : null}
        <div className="muted small">{(admin ? '' : 'Triage tokens may only create host-scoped domain / IP suppressions. ') + 'Protected hosts, network scope and infra/iot/server roles require two-step confirmation. ' + SUPPRESS_NOTE}</div>
        <div className="actions">
          <button className="btn" type="button" onClick={() => done(null)}>Cancel</button>
          <button className="btn btn-primary" type="submit">Create suppression</button>
        </div>
      </form>
    </>
  );
}

export function SuppressionsPage() {
  const c = useConsole();
  const { net, params, setParams, canWrite, can } = c;
  const { showSuppression } = useDrawers();
  const scopeText = useScopeText();
  const inactive = params.inactive === '1';
  const { data, error } = useLoad(async signal => {
    const [d] = await Promise.all([api<{ suppressions?: Suppression[] }>('/api/v1/suppressions', { ...(net ? { network_id: net } : {}), include_inactive: inactive ? 'true' : '' }, signal), c.ensureHostNames(signal)]);
    return (d.suppressions || []).filter(r => !net || r.network_id === net);
  }, [net, inactive]);
  const [q, setQ] = useState(params.q || '');
  const canRevoke = (r: Suppression) => canWrite() && (can('policy_admin') || (can('triage') && r.scope_type === 'host' && NARROW_TARGETS.includes(r.target_type)));
  const create = async () => {
    const nets = scopeNets(c);
    if (!nets.length) { c.toast('No network in scope', true); return; }
    const body = await c.openModal<Record<string, unknown>>(done => <CreateSuppressionModal nets={nets} done={done} />);
    if (body && (await c.policyWrite('POST', '/api/v1/suppressions', body, { success: 'Suppression created' }))) c.refresh();
  };
  const needle = q.trim().toLowerCase();
  const rows = (data || []).filter(r => !needle || [r.source, r.match_kind, r.match_value, r.scope_type, r.scope_id, scopeText(r), r.target_type, r.target_value, r.reason, r.created_by, r.network_id].join(' ').toLowerCase().includes(needle));
  return (
    <div style={{ display: 'grid', gap: '14px' }}>
      <div className="card"><div className="card-body rev-card"><Badge text={SUPPRESS_NOTE} cls="b-info" /></div></div>
      <div>
        <div className="toolbar">
          <label className="check"><input type="checkbox" checked={inactive} onChange={e => setParams({ inactive: e.target.checked ? '1' : '' })} /> Show inactive / revoked</label>
          <span className="spacer" />
          {canSuppress(c) ? <button className="btn btn-sm btn-primary" onClick={() => void create()}>New suppression…</button> : null}
          <input type="search" className="search" id="viewSearch" aria-label="Search suppressions" placeholder="Search SID, scope, target, reason…  ( / )" value={q}
            onChange={e => { setQ(e.target.value); setParams({ q: e.target.value.trim() }); }} />
        </div>
        {error ? <ErrorBox>{'Failed to load: ' + error}</ErrorBox> : !data ? <Skeleton /> : (
          <div className="card">
            <DataTable<Suppression>
              id="suppressions" rows={rows} onRow={showSuppression}
              empty={inactive ? 'No signal suppressions.' : 'No active signal suppressions. Use “Suppress SID” on an IDS review to create one.'}
              columns={[
                { key: 'match', label: 'Match', sort: r => r.match_value, render: r => (
                  <div><div className="primary mono trunc" title={r.match_value}>{(r.match_kind === 'sid' ? 'SID ' : '') + r.match_value}</div><div className="secondary">{r.source + ' · ' + r.match_kind}</div></div>
                ) },
                { key: 'scope', label: 'Scope', sort: r => r.scope_type + scopeText(r), render: r => <ScopeCell r={r} /> },
                { key: 'target', label: 'Target', sort: r => r.target_value, render: r => (
                  <div><div className="primary mono trunc" title={r.target_value}>{r.target_value || 'any'}</div>
                    <div className="secondary">{r.target_type + (r.l4_proto || r.dst_port ? ` · ${r.l4_proto || 'any'}/${r.dst_port || '*'}` : '')}</div></div>
                ) },
                { key: 'state', label: 'State', render: r => <LifecycleState r={r} permanentLabel="permanent" /> },
                { key: 'hits', label: 'Hits', num: true, sort: r => r.hit_count, render: r => fmtNum(r.hit_count) },
                { key: 'last', label: 'Last hit', sort: r => r.last_hit_at || '', render: r => (r.last_hit_at ? <TimeAgo ts={r.last_hit_at} /> : '—') },
                { key: 'reason', label: 'Reason', render: r => <div className="trunc" title={r.reason}>{r.reason || '—'}</div> },
                { key: 'by', label: 'Created', sort: r => r.created_at, render: r => <div><TimeAgo ts={r.created_at} /><div className="secondary">{r.created_by}</div></div> },
                { key: 'ops', label: '', render: r => !r.revoked_at && canRevoke(r) ? (
                  <RevokeButton label="Revoke signal suppression" path={`/api/v1/suppressions/${encodeURIComponent(r.id)}/revoke`} networkId={r.network_id}
                    note={`${r.source} ${r.match_kind} ${r.match_value} · ${r.scope_type} ${scopeText(r)} · ${r.target_type} ${r.target_value || ''}. Matching signals will raise reviews again.`} />
                ) : null },
              ]}
            />
          </div>
        )}
      </div>
      <AgentFiltersCard inactive={inactive} />
    </div>
  );
}

// L2: server-managed agent alert filters (applied at the edge by agents).
export function AgentFiltersCard({ inactive }: { inactive: boolean }) {
  const c = useConsole();
  const { net } = c;
  const { showAgentFilter } = useDrawers();
  const { data, error } = useLoad(signal => api<{ filters?: AgentFilter[] }>('/api/v1/agent-filters', { ...(net ? { network_id: net } : {}), include_inactive: inactive ? 'true' : '' }, signal), [net, inactive]);
  const rows = ((data && data.filters) || []).filter(r => !net || r.network_id === net);
  const matchText = (r: AgentFilter) => [r.sid ? 'SID ' + r.sid : '', r.signature_exact, r.domain_exact, r.domain_suffix ? '*.' + r.domain_suffix : ''].filter(Boolean).join(' · ');
  const admin = canTriageAdmin(c);
  const create = async () => {
    const nets = scopeNets(c);
    if (!nets.length) { c.toast('No network in scope', true); return; }
    const v = await c.prompt({
      title: 'New agent alert filter', submit: 'Create',
      note: 'Needs a SID, exact signature, or domain. Filters without narrow source CIDRs (≤ /24 IPv4, ≤ /64 IPv6) require two-step confirmation. Agents apply these after their static alert_control.filters when alert_control.sync_from_server is enabled.',
      fields: [
        { key: 'network_id', label: 'Network', type: 'select', options: nets.map(n => [n, n]), value: nets[0] },
        { key: 'name', label: 'Name' },
        { key: 'action', label: 'Action', type: 'select', options: [['coalesce', 'Coalesce bursts'], ['drop', 'Drop at the edge']], value: 'coalesce' },
        { key: 'sid', label: 'SID' },
        { key: 'signature_exact', label: 'Exact signature' },
        { key: 'domain_exact', label: 'Exact domain' },
        { key: 'domain_suffix', label: 'Domain suffix (whole DNS labels)' },
        { key: 'src_cidrs', label: 'Source CIDRs (comma separated)' },
        { key: 'dst_ports', label: 'Destination ports (comma separated)' },
        { key: 'l4_proto', label: 'Protocol', type: 'select', options: [['', 'any'], ...PROTOS.slice(1)], value: '' },
        { key: 'window_sec', label: 'Coalesce window seconds (coalesce only; empty = default)' },
        { key: 'reason', label: 'Reason', type: 'textarea', required: true },
      ],
    });
    if (v && (await c.policyWrite('POST', '/api/v1/agent-filters', buildAgentFilterBody(v), { success: 'Agent filter created' }))) c.refresh();
  };
  return (
    <Card title="Agent alert filters (L2)" flush actions={admin ? <button className="btn btn-sm btn-primary" onClick={() => void create()}>New filter</button> : null}>
      {error ? <ErrorBox>{error}</ErrorBox> : !data ? <Skeleton rows={3} /> : (
        <DataTable<AgentFilter>
          id="agentFilters" rows={rows} onRow={showAgentFilter} empty={inactive ? 'No agent alert filters.' : 'No active server-managed agent alert filters.'}
          columns={[
            { key: 'name', label: 'Name', sort: r => r.name, render: r => <div><div className="primary">{r.name || '—'}</div><div className="secondary">{r.network_id}</div></div> },
            { key: 'action', label: 'Action', sort: r => r.action, render: r => <Badge text={r.action} cls={r.action === 'drop' ? 'b-high' : 'b-info'} /> },
            { key: 'match', label: 'Match', render: r => <div className="mono trunc" title={matchText(r)}>{matchText(r) || '—'}</div> },
            { key: 'src', label: 'Source', render: r => <span className="mono">{(r.src_cidrs || []).join(', ') || 'any'}</span> },
            { key: 'dst', label: 'Dst', render: r => <span className="mono">{`${r.l4_proto || 'any'}/${(r.dst_ports || []).join(',') || '*'}`}</span> },
            { key: 'state', label: 'State', render: r => <LifecycleState r={r} /> },
            { key: 'reason', label: 'Reason', render: r => <div className="trunc" title={r.reason}>{r.reason || '—'}</div> },
            { key: 'by', label: 'Created', sort: r => r.created_at, render: r => <div><TimeAgo ts={r.created_at} /><div className="secondary">{r.created_by}</div></div> },
            { key: 'ops', label: '', render: r => !r.revoked_at && admin ? (
              <RevokeButton label="Revoke agent alert filter" path={`/api/v1/agent-filters/${encodeURIComponent(r.id)}/revoke`} networkId={r.network_id}
                note={`${r.action} ${matchText(r)}. Agents stop applying it on their next sync.`} />
            ) : null },
          ]}
        />
      )}
    </Card>
  );
}
