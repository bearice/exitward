// Hosts inventory: search / role / pending filters, Group by Role sections,
// New host modal and the Host Detail drawer (#/hosts?host=<net>/<id>).
import { useEffect, useState, type ReactNode } from 'react';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { Badge, ErrorBox, Skeleton, Tag, TimeAgo } from '../components/ui';
import { useConsole, type ConsoleApi } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { useLoad } from '../hooks/useLoad';
import { HOST_MODES, HOST_ROLES, PAGE_MAX, ROLE_SECTIONS } from '../lib/constants';
import { hostModeBadgeClass } from '../lib/acl';
import { fmtNum } from '../lib/format';
import { splitList } from '../lib/lists';
import { buildHash } from '../lib/route';
import type { Host } from '../types/api';

// Collapse state of role sections survives redraws / refreshes.
const roleCollapsed = new Set<string>();

// New Host: create a DB-managed host (optionally CIDR-mapped, e.g. a pod network).
export async function newHostDialog(c: ConsoleApi, networks: string[]) {
  if (!networks.length) { c.toast('No network in scope', true); return; }
  const v = await c.prompt({
    title: 'New host', submit: 'Create', fields: [
      { key: 'network_id', label: 'Network', type: 'select', value: c.net || networks[0], options: networks.map(n => [n, n]) },
      { key: 'host_id', label: 'Host ID (letters, digits, . _ -)', value: '', required: true, max: 64 },
      { key: 'display_name', label: 'Display name', value: '', max: 128 },
      { key: 'role', label: 'Role', type: 'select', value: 'unknown', options: HOST_ROLES.map(r => [r, r]) },
      { key: 'mode', label: 'Mode', type: 'select', value: 'observe', options: HOST_MODES.map(m => [m, m]) },
      { key: 'protected', label: 'Protected (requires two-step confirmation)', type: 'checkbox', value: false },
      { key: 'ips', label: 'Static IPs', type: 'textarea', rows: 2, value: '', max: 20000 },
      { key: 'macs', label: 'MACs', type: 'textarea', rows: 2, value: '', max: 20000 },
      { key: 'cidrs', label: 'CIDR-mapped prefixes', type: 'textarea', rows: 2, value: '', max: 20000, placeholder: '198.51.100.0/24' },
      { key: 'notes', label: 'Notes', value: '' },
      { key: 'reason', label: 'Reason', value: 'console host create' },
    ], note: 'The database is the source of truth for hosts; static_hosts in server.yaml is only an optional bootstrap seed.',
  });
  if (!v) return;
  const body: Record<string, unknown> = { network_id: v.network_id, host_id: String(v.host_id).trim(), role: v.role, mode: v.mode, reason: v.reason };
  if (String(v.display_name).trim()) body.display_name = String(v.display_name).trim();
  if (v.protected) body.protected = true;
  if (String(v.notes).trim()) body.notes = String(v.notes).trim();
  for (const k of ['ips', 'macs', 'cidrs']) { const list = splitList(v[k]); if (list.length) body[k] = list; }
  const res = await c.policyWrite('POST', '/api/v1/hosts', body, { success: 'Host created' });
  if (res) { c.refreshMeta(); c.refresh(); }
}

export function HostsPage() {
  const c = useConsole();
  const { net, params, setParams, recordHosts, updateNetworks, drawerOpen, can, canWrite, me, networks } = c;
  const { showHost } = useDrawers();
  const { data, error } = useLoad(async signal => {
    const d = await api<{ hosts?: Host[] }>('/api/v1/hosts', { ...(net ? { network_id: net } : {}), limit: PAGE_MAX }, signal);
    recordHosts(d.hosts, { complete: !net });
    updateNetworks(d.hosts || []);
    return d.hosts || [];
  }, [net]);
  const [q, setQ] = useState(params.q || '');
  const role = params.role || '';
  const pendingOnly = params.pending === '1';
  const byRole = params.group === 'role';
  useEffect(() => {
    const t = window.setTimeout(() => { if ((params.q || '') !== q.trim()) setParams({ q: q.trim() }); }, 150);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);
  // Bookmarked host drawer (#/hosts?host=<net>/<id>).
  useEffect(() => {
    if (!data || !params.host || drawerOpen) return;
    const [n, ...rest] = params.host.split('/');
    const id = rest.join('/');
    showHost(n, id, data.find(x => x.network_id === n && x.id === id));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data ? 1 : 0, params.host]);

  if (error) return <ErrorBox>{'Failed to load: ' + error}</ErrorBox>;
  if (!data) return <Skeleton />;
  const all = data.filter(x => !net || x.network_id === net);
  // The hosts endpoint returns at most PAGE_MAX rows: never present a capped
  // list (or its role counts) as totals.
  const capped = data.length >= PAGE_MAX;
  const roles = [...new Set(all.map(x => x.role).filter((r): r is string => !!r))].sort();
  const needle = q.trim().toLowerCase();
  const rows = all.filter(x => (!role || x.role === role)
    && (!pendingOnly || (x.pending_reviews || 0) > 0)
    && (!needle || [x.id, x.display_name, x.network_id, x.role, x.mode, ...(x.active_ips || [])].join(' ').toLowerCase().includes(needle)));
  const writableNets = ((me && me.networks) || networks).filter(Boolean);

  const table = (id: string, list: Host[]) => (
    <DataTable<Host>
      id={id} rows={list} empty="No hosts match"
      rowKey={x => x.network_id + '/' + x.id}
      onRow={x => showHost(x.network_id, x.id, x)}
      selected={x => params.host === x.network_id + '/' + x.id}
      columns={[
        { key: 'host', label: 'Host', sort: x => x.display_name || x.id, render: x => (
          <div><div className="primary trunc" title={x.display_name || x.id}>{x.display_name || x.id}</div><div className="secondary mono trunc" title={x.id}>{x.id}</div></div>
        ) },
        { key: 'net', label: 'Network', sort: x => x.network_id, render: x => <Badge text={x.network_id} cls="b-info" /> },
        { key: 'role', label: 'Role / mode', sort: x => x.role, render: x => (
          <span className="chips"><Badge text={x.role || '—'} /><Badge text={x.mode || '—'} cls={hostModeBadgeClass(x.mode)} />
            {x.protected ? <Badge text="protected" cls="b-high" /> : null}</span>
        ) },
        { key: 'ips', label: 'Active IPs', render: x => (x.active_ips || []).length ? (
          <div>{(x.active_ips || []).slice(0, 3).map(ip => <Tag key={ip}>{ip}</Tag>)}{(x.active_ips || []).length > 3 ? <span className="muted small">{`+${(x.active_ips || []).length - 3}`}</span> : null}</div>
        ) : <span className="muted">—</span> },
        { key: 'baselines', label: 'Baselines', num: true, sort: x => x.baseline_count, render: x => fmtNum(x.baseline_count) },
        { key: 'pending', label: 'Pending', num: true, sort: x => x.pending_reviews, render: x => x.pending_reviews
          ? <a href={buildHash('reviews', { host_id: x.id })} onClick={e => e.stopPropagation()}><Badge text={String(x.pending_reviews)} cls="b-high" /></a>
          : <span className="muted">0</span> },
        { key: 'updated', label: 'Updated', sort: x => x.updated_at, render: x => <TimeAgo ts={x.updated_at} /> },
      ]}
    />
  );

  return (
    <div>
      <div className="toolbar">
        <input type="search" className="search" id="viewSearch" aria-label="Search hosts" placeholder="Search host, name, IP…  ( / )" value={q} onChange={e => setQ(e.target.value)} />
        <select aria-label="Role" value={role} onChange={e => setParams({ role: e.target.value })}>
          <option value="">All roles</option>{roles.map(r => <option key={r} value={r}>{r}</option>)}
        </select>
        <label className="toggle"><input type="checkbox" checked={pendingOnly} onChange={e => setParams({ pending: e.target.checked ? '1' : '' })} />Pending only</label>
        <label className="toggle"><input type="checkbox" id="hostsGroupRole" checked={byRole} onChange={e => setParams({ group: e.target.checked ? 'role' : '' })} />Group by Role</label>
        <span className="spacer" />
        {can('mode_admin') && canWrite() ? <button className="btn btn-sm btn-primary" onClick={() => void newHostDialog(c, writableNets)}>New host…</button> : null}
        {capped ? <span className="warn-text small" id="hostsCapNote" title="Counts cover only the hosts loaded">{`showing first ${PAGE_MAX} hosts — counts are partial`}</span> : null}
        <span className="muted small">{capped ? `${all.length}+ hosts` : `${all.length} hosts`}</span>
      </div>
      <div className="card">{byRole ? <RoleSections rows={rows} capped={capped} table={table} /> : table('hosts', rows)}</div>
    </div>
  );
}

// Collapsible per-role sections (Group by Role).
function RoleSections({ rows, capped, table }: { rows: Host[]; capped: boolean; table: (id: string, list: Host[]) => ReactNode }) {
  const [, force] = useState(0);
  const roleOf = (x: Host) => x.role || 'unknown';
  const order = [...ROLE_SECTIONS, ...[...new Set(rows.map(roleOf))].filter(r => !ROLE_SECTIONS.includes(r)).sort()];
  return (
    <div className="role-sections" id="hostRoleSections">
      {order.map(role => {
        const rr = rows.filter(x => roleOf(x) === role);
        const collapsed = !rr.length || roleCollapsed.has(role);
        const pending = rr.reduce((a, x) => a + (x.pending_reviews || 0), 0);
        return (
          <section className="role-section" data-role={role} key={role}>
            <button className={'role-head' + (rr.length ? '' : ' empty')} type="button" aria-expanded={!collapsed} data-role={role} disabled={!rr.length}
              onClick={() => { if (roleCollapsed.has(role)) roleCollapsed.delete(role); else roleCollapsed.add(role); force(n => n + 1); }}>
              <span className="caret">{collapsed ? '▸' : '▾'}</span>
              <span className="role-name">{role}</span>
              <span className="count-pill" title={capped ? 'partial: first ' + PAGE_MAX + ' hosts' : ''}>{capped && rr.length ? rr.length + '+' : String(rr.length)}</span>
              {pending > 0 ? <Badge text={`${fmtNum(pending)} pending`} cls="b-high" /> : null}
            </button>
            {!collapsed ? <div className="role-body">{table('hosts-' + role, rr)}</div> : null}
          </section>
        );
      })}
    </div>
  );
}
