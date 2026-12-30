// Flow explorer: host / target filters (exact-value, server side), proto /
// port filters (applied to the loaded page; the flows API has no such
// parameters), page size, click-to-view detail drawer.
import { api } from '../api/client';
import { CommitInput } from '../components/CommitInput';
import { FlowTable } from '../components/Tables';
import { ErrorBox, Pager, Skeleton } from '../components/ui';
import { useConsole } from '../hooks/useConsole';
import { useLoad } from '../hooks/useLoad';
import { PROTOS } from '../lib/constants';
import { fmtBytes } from '../lib/format';
import type { ParamPatch } from '../lib/route';
import type { Flow } from '../types/api';

export function FlowsPage() {
  const c = useConsole();
  const { params, net: scope } = c;
  const limit = Number(params.limit) || 100;
  const offset = Number(params.offset) || 0;
  const net = params.net || scope;
  const { data, error } = useLoad(async signal => {
    const [d] = await Promise.all([api<{ flows?: Flow[] }>('/api/v1/flows', {
      network_id: net || '', host_id: params.host || '', target: params.target || '', limit, offset,
    }, signal), c.ensureHostNames(signal)]);
    return d.flows || [];
  }, [net, params.host, params.target, limit, offset]);
  const go = (patch: ParamPatch) => c.navigate('flows', { ...params, ...patch, offset: patch.offset ?? '' });
  const page = data || [];
  const port = Number(params.port) || 0;
  const rows = page.filter(f => (!params.proto || (f.l4_proto || '').toLowerCase() === params.proto) && (!port || f.dst_port === port));
  const pageFiltered = rows.length !== page.length || !!(params.proto || port);
  const out = rows.reduce((s, f) => s + (f.bytes_out || 0), 0);
  const inn = rows.reduce((s, f) => s + (f.bytes_in || 0), 0);
  const filtered = !!(params.host || params.target || params.net || params.proto || params.port);
  return (
    <div>
      <div className="toolbar">
        <CommitInput type="search" className="search" id="viewSearch" aria-label="Target" placeholder="Exact domain / SNI / IP" value={params.target || ''} onCommit={v => go({ target: v })} />
        <CommitInput type="text" aria-label="Host ID" placeholder="Host ID" style={{ width: '150px' }} value={params.host || ''} onCommit={v => go({ host: v })} />
        <select aria-label="Protocol" value={params.proto || ''} onChange={e => go({ proto: e.target.value })}>
          <option value="">Any proto</option>{PROTOS.slice(1).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <CommitInput type="text" inputMode="numeric" aria-label="Destination port" placeholder="Port" style={{ width: '90px' }} value={params.port || ''} onCommit={v => go({ port: v })} />
        <select aria-label="Page size" value={String(limit)} onChange={e => go({ limit: e.target.value })}>
          {['50', '100', '200'].map(v => <option key={v} value={v}>{v + ' / page'}</option>)}
        </select>
        {filtered ? <button className="btn btn-ghost btn-sm" onClick={() => c.navigate('flows')}>Clear filters</button> : null}
        <span className="spacer" />
        {pageFiltered ? <span className="muted small" title="Protocol / port filter the loaded page only">{`${rows.length} of ${page.length} on this page`}</span> : null}
        <span className="muted small">{`↑ ${fmtBytes(out)}  ↓ ${fmtBytes(inn)} on this page`}</span>
      </div>
      {error ? <ErrorBox>{'Failed to load: ' + error}</ErrorBox> : !data ? <Skeleton /> : (
        <div className="card">
          <FlowTable rows={rows} />
          <Pager offset={offset} count={page.length} limit={limit} onPage={o => go({ offset: o })} />
        </div>
      )}
    </div>
  );
}
