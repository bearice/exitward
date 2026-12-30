// Host-aware cells: display_name first, raw host_id as monospace secondary.
import type { ReactNode } from 'react';
import { useConsole } from '../hooks/useConsole';
import { hostHref } from '../lib/route';
import type { ScopedRecord } from '../types/api';

export function HostCell({ netId, hostId, href, extra }: { netId: string; hostId: string; href?: string; extra?: ReactNode }) {
  const { hostLabel } = useConsole();
  const label = hostLabel(netId, hostId) || '—';
  return (
    <div className="host-cell">
      <div className="primary trunc" title={hostId || undefined}>
        {href ? <a href={href} onClick={e => e.stopPropagation()}>{label}</a> : label}
      </div>
      {hostId && label !== hostId ? <div className="secondary mono host-id trunc" title={hostId}>{hostId}</div> : null}
      {extra ? <div className="secondary trunc" title={String(extra)}>{extra}</div> : null}
    </div>
  );
}

// Scope cell for policies / suppressions / exemptions.
export function ScopeCell({ r }: { r: ScopedRecord }) {
  const { hostLabel } = useConsole();
  const id = r.scope_id || '';
  if (r.scope_type === 'host' && id) {
    const label = hostLabel(r.network_id, id);
    return (
      <div>
        <div>{r.scope_type}</div>
        <div className="secondary trunc" title={id}>{label + ' @ ' + r.network_id}</div>
        {label !== id ? <div className="secondary mono host-id trunc" title={id}>{id}</div> : null}
      </div>
    );
  }
  const t = (id || '—') + ' @ ' + r.network_id;
  return <div><div>{r.scope_type}</div><div className="secondary trunc" title={t}>{t}</div></div>;
}

// Full scope value in detail drawers; host scopes link to the host.
export function ScopeDetail({ r }: { r: ScopedRecord }) {
  if (r.scope_type === 'host' && r.scope_id) {
    return (
      <div>
        <div className="muted small">host</div>
        <HostCell netId={r.network_id} hostId={r.scope_id} href={hostHref(r.network_id, r.scope_id)} />
      </div>
    );
  }
  return <span>{r.scope_type || '—'} {r.scope_id ? <span className="mono">{r.scope_id}</span> : null}</span>;
}

export function useScopeText() {
  const { hostText } = useConsole();
  return (r: ScopedRecord) => (r.scope_type === 'host' && r.scope_id ? hostText(r.network_id, r.scope_id) : r.scope_id || '');
}
