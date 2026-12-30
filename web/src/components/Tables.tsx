// Shared review / flow tables (Review Inbox, Overview, Host drawer tabs).
import type { BackAction } from './Drawer';
import { DataTable, type Column } from './DataTable';
import { HostCell } from './HostCells';
import { Badge, ReasonBadge, RiskMeter, StatusBadge, Tag, TimeAgo } from './ui';
import { useConsole } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { fmtBytes, fmtDur, fmtNum } from '../lib/format';
import { hostHref } from '../lib/route';
import type { Flow, ReviewItem } from '../types/api';

export interface Selection {
  eligible: (r: ReviewItem) => boolean;
  has: (id: string) => boolean;
  setMany: (ids: string[], on: boolean) => void;
}

export function ReviewTable({ rows, compact, omit = [], selection }: { rows: ReviewItem[]; compact?: boolean; omit?: string[]; selection?: Selection | null }) {
  const { hostLabel, params } = useConsole();
  const { showReview } = useDrawers();
  const eligible = selection ? rows.filter(selection.eligible) : [];
  const cols: (Column<ReviewItem> | false)[] = [
    !!selection && {
      key: 'sel', cls: 'sel-cell',
      label: (
        <input type="checkbox" title="Select all visible" aria-label="Select all visible"
          checked={eligible.length > 0 && eligible.every(r => selection.has(r.id))} disabled={!eligible.length}
          onClick={e => e.stopPropagation()} onChange={e => selection.setMany(eligible.map(r => r.id), e.target.checked)} />
      ),
      render: r => selection.eligible(r) ? (
        <input type="checkbox" aria-label={'Select review ' + r.id} checked={selection.has(r.id)}
          onClick={e => e.stopPropagation()} onChange={e => selection.setMany([r.id], e.target.checked)} />
      ) : null,
    },
    { key: 'risk', label: 'Risk', sort: r => r.risk_score, render: r => <RiskMeter score={r.risk_score} /> },
    { key: 'target', label: 'Target', sort: r => r.target, render: r => (
      <div><div className="primary trunc mono" title={r.target}>{r.target}</div><div className="secondary">{`${r.target_type} · ${r.l4_proto}/${r.dst_port}`}</div></div>
    ) },
    !compact && { key: 'host', label: 'Host', sort: r => hostLabel(r.network_id, r.host_id), render: r => <HostCell netId={r.network_id} hostId={r.host_id} extra={r.network_id} /> },
    { key: 'reasons', label: 'Reasons', render: r => <div className="chips">{(r.trigger_reasons || []).map(x => <ReasonBadge key={x} reason={x} />)}</div> },
    { key: 'status', label: 'Status', sort: r => r.status, render: r => <StatusBadge status={r.status} /> },
    { key: 'hits', label: 'Hits', num: true, sort: r => r.occurrence_count, render: r => fmtNum(r.occurrence_count) },
    { key: 'updated', label: 'Updated', sort: r => r.updated_at, render: r => <TimeAgo ts={r.updated_at} /> },
  ];
  return (
    <DataTable
      id={compact ? 'reviews-compact' : 'reviews'}
      rows={rows}
      columns={cols.filter(c => c && !omit.includes(c.key))}
      empty="No review items match"
      onRow={r => showReview(r.id)}
      selected={r => r.id === params.review}
    />
  );
}

export function FlowTable({ rows, compact, back }: { rows: Flow[]; compact?: boolean; back?: BackAction }) {
  const { hostLabel } = useConsole();
  const { showFlow } = useDrawers();
  return (
    <DataTable
      id={compact ? 'flows-compact' : 'flows'}
      rows={rows}
      empty="No flows recorded"
      onRow={r => showFlow(r, back)}
      columns={[
        { key: 'started', label: 'Started', sort: r => r.started_at, render: r => <TimeAgo ts={r.started_at} /> },
        !compact && { key: 'host', label: 'Host', sort: r => hostLabel(r.network_id, r.host_id || ''), render: r => r.host_id
          ? <HostCell netId={r.network_id} hostId={r.host_id} href={hostHref(r.network_id, r.host_id)} extra={r.network_id} />
          : <div><div className="primary">—</div><div className="secondary trunc" title={r.network_id}>{r.network_id}</div></div> },
        { key: 'dest', label: 'Destination', sort: r => r.matched_domain || r.sni || r.http_host || r.dst_ip, render: r => {
          const name = r.matched_domain || r.sni || r.http_host;
          const tuple = `${r.src_ip}:${r.src_port} → ${r.dst_ip}:${r.dst_port}`;
          return (
            <div>
              {name ? <div className="primary trunc mono" title={name}>{name}</div> : <div><Badge text="raw IP" cls="b-high" /></div>}
              <div className="secondary mono trunc" title={tuple}>{tuple}</div>
            </div>
          );
        } },
        { key: 'proto', label: 'Proto', sort: r => r.app_proto || r.l4_proto, render: r => <span><Tag>{r.l4_proto}</Tag>{r.app_proto ? <Tag>{r.app_proto}</Tag> : null}</span> },
        { key: 'out', label: 'Out', num: true, sort: r => r.bytes_out, render: r => fmtBytes(r.bytes_out) },
        { key: 'in', label: 'In', num: true, sort: r => r.bytes_in, render: r => fmtBytes(r.bytes_in) },
        { key: 'dur', label: 'Duration', num: true, sort: r => r.duration_sec, render: r => fmtDur(r.duration_sec) },
        { key: 'state', label: 'State', sort: r => r.state, render: r => <Badge text={r.state || '—'} cls={r.state === 'established' || r.state === 'closed' ? 'b-mute' : 'b-info'} /> },
      ]}
    />
  );
}
