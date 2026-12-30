// Audit log (latest entries) with click-to-view before/after drawer.
import { useState } from 'react';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { ActionBadge, ErrorBox, Skeleton, TimeAgo } from '../components/ui';
import { useConsole } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { useLoad } from '../hooks/useLoad';
import { PAGE_MAX } from '../lib/constants';
import type { AuditEntry } from '../types/api';

export function AuditPage() {
  const { net, params, setParams } = useConsole();
  const { showAudit } = useDrawers();
  const { data, error } = useLoad(signal => api<{ audit?: AuditEntry[] }>('/api/v1/audit', { limit: PAGE_MAX }, signal), []);
  const [q, setQ] = useState(params.q || '');
  if (error) return <ErrorBox>{'Failed to load: ' + error}</ErrorBox>;
  if (!data) return <Skeleton />;
  const all = (data.audit || []).filter(e => !net || e.network_id === net);
  const needle = q.trim().toLowerCase();
  const rows = all.filter(e => !needle || [e.actor_type, e.actor_id, e.action, e.target_ref, e.reason, e.network_id].join(' ').toLowerCase().includes(needle));
  return (
    <div>
      <div className="toolbar">
        <input type="search" className="search" id="viewSearch" aria-label="Search audit log" placeholder="Search actor, action, target…  ( / )" value={q}
          onChange={e => { setQ(e.target.value); setParams({ q: e.target.value.trim() }); }} />
        <span className="spacer" />
        <span className="muted small">{`${all.length} entries (latest ${PAGE_MAX})`}</span>
      </div>
      <div className="card">
        <DataTable<AuditEntry>
          id="audit" rows={rows} onRow={showAudit} empty="Audit log is empty. Policy writes are recorded here once enabled."
          columns={[
            { key: 'time', label: 'Time', sort: e => e.created_at, render: e => <TimeAgo ts={e.created_at} /> },
            { key: 'actor', label: 'Actor', sort: e => e.actor_id, render: e => <div><div className="primary trunc" title={e.actor_id}>{e.actor_id}</div><div className="secondary">{e.actor_type}</div></div> },
            { key: 'action', label: 'Action', sort: e => e.action, render: e => <ActionBadge action={e.action} /> },
            { key: 'target', label: 'Target', render: e => <div className="mono trunc" title={e.target_ref || undefined}>{e.target_ref || '—'}</div> },
            { key: 'net', label: 'Network', sort: e => e.network_id, render: e => e.network_id },
            { key: 'rev', label: 'Rev', num: true, sort: e => e.revision, render: e => String(e.revision ?? '') },
            { key: 'reason', label: 'Reason', render: e => <div className="trunc" title={e.reason}>{e.reason || '—'}</div> },
          ]}
        />
      </div>
    </div>
  );
}
