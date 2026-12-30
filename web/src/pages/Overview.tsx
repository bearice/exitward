// Overview dashboard: KPIs, risk distribution, 24h egress (server
// aggregated, flow-sample fallback), System stats, top hosts / destinations.
import type { ReactNode } from 'react';
import { api, apiAll, AuthError, isAbort } from '../api/client';
import { gwStatus } from '../components/states';
import { ReviewTable } from '../components/Tables';
import { Card, EmptyState, ErrorBox, HBars, KV, LegendItem, Skeleton, Sparkline, StackBar, StatusDot } from '../components/ui';
import { useConsole } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { useLoad } from '../hooks/useLoad';
import { OPEN_STATUSES, PAGE_MAX, REASON_STYLE } from '../lib/constants';
import { fmtAbs, fmtBytes, fmtDur, fmtNum, fmtRel, parseTs, statusLabel } from '../lib/format';
import type { Flow, Gateway, Host, ReviewItem, SystemStats } from '../types/api';

function countBy<T>(rows: T[], fn: (r: T) => string | string[] | undefined): Map<string, number> {
  const m = new Map<string, number>();
  for (const r of rows) for (const k of ([] as (string | undefined)[]).concat(fn(r))) if (k) m.set(k, (m.get(k) || 0) + 1);
  return m;
}
const topN = (m: Map<string, number>, n: number) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n).map(([name, value]) => ({ name, value }));

// Egress bytes · last 24h: the server's SQL-aggregated hourly buckets
// (GET /api/v1/system/stats egress_24h); without them, the legacy estimate
// from the most recent flow sample.
export function EgressCard({ stats, flows }: { stats: SystemStats | null; flows: Flow[] }) {
  const series = stats && Array.isArray(stats.egress_24h) && stats.egress_24h.length ? stats.egress_24h : null;
  let buckets: number[];
  let caption: string;
  if (series) {
    buckets = series.map(b => Number(b.bytes_out) || 0);
    const out = buckets.reduce((a, b) => a + b, 0);
    const cnt = series.reduce((a, b) => a + (Number(b.flow_count) || 0), 0);
    caption = `${fmtBytes(out)} out · ${fmtNum(cnt)} flows in the last 24h (hourly, all matching flows).`;
  } else {
    const now = Date.now();
    buckets = new Array<number>(24).fill(0);
    for (const f of flows) {
      const t = parseTs(f.started_at);
      if (!t) continue;
      const age = Math.floor((now - t) / 3600000);
      if (age >= 0 && age < 24) buckets[23 - age] += f.bytes_out || 0;
    }
    caption = `Estimated from the ${fmtNum(flows.length)} most recent flows (server stats unavailable).`;
  }
  return (
    <Card title="Egress bytes · last 24h" id="egressCard">
      <Sparkline buckets={buckets} labels={['-24h', '-18h', '-12h', '-6h', 'now']}
        title={series ? `${fmtAbs(series[0].hour)} → ${fmtAbs(series[series.length - 1].hour)}` : undefined} />
      <div className="muted small egress-caption" style={{ marginTop: '6px' }}>{caption}</div>
    </Card>
  );
}

// Compact server / database card: driver + size (+WAL), Go memory,
// goroutines, uptime and network-scoped row counts.
export function SystemStatsCard({ stats }: { stats: SystemStats | null }) {
  if (!stats || !stats.server || !stats.database) return <Card title="System"><EmptyState message="System stats unavailable" /></Card>;
  const srv = stats.server, db = stats.database, c = db.counts || {};
  const tile = (label: string, v?: number) => <div title={`${label}: ${fmtNum(v)}`}><b>{fmtNum(v)}</b><span>{label}</span></div>;
  return (
    <section className="card sys-stats" id="sysStatsCard">
      <div className="card-head"><h3>System</h3><span className="spacer" /><span className="muted small" title={srv.go_version || ''}>{srv.go_version || ''}</span></div>
      <div className="card-body">
        <KV rows={[
          ['Database', <span><b>{db.driver || '—'}</b> · {fmtBytes(db.size_bytes)}{Number(db.wal_bytes) > 0 ? <span className="muted">{` + ${fmtBytes(db.wal_bytes)} WAL`}</span> : null}</span>],
          ['Memory', <span>{fmtBytes(srv.heap_alloc_bytes)}<span className="muted"> heap · </span>{fmtBytes(srv.sys_bytes)}<span className="muted"> sys</span></span>],
          ['Goroutines', fmtNum(srv.goroutines)],
          ['Uptime', <span title={'Started ' + fmtAbs(srv.started_at)}>{fmtDur(srv.uptime_sec)}</span>],
        ]} />
        <div className="sys-counts">{tile('Hosts', c.hosts)}{tile('Baselines', c.baselines)}{tile('Flows', c.flows)}{tile('Open reviews', c.open_reviews)}</div>
      </div>
    </section>
  );
}

interface OverviewData { reviews: ReviewItem[]; hosts: Host[]; agents: Gateway[]; flows: Flow[]; stats: SystemStats | null }

export function OverviewPage() {
  const { net, recordHosts, updateNetworks, setPendingCount, navigate } = useConsole();
  const { showHost } = useDrawers();
  const netParam = net ? { network_id: net } : {};
  const { data, error } = useLoad<OverviewData>(async signal => {
    const [reviews, hostsData, gwData, flows, stats] = await Promise.all([
      apiAll<ReviewItem>('/api/v1/reviews', 'items', netParam, 1000, signal),
      api<{ hosts?: Host[] }>('/api/v1/hosts', { limit: PAGE_MAX }, signal),
      api<{ agents?: Gateway[] }>('/api/v1/gateways', null, signal),
      apiAll<Flow>('/api/v1/flows', 'flows', netParam, 600, signal),
      // Optional: an older server (or a transient error) degrades to the
      // flow-sample chart; only an auth failure propagates.
      api<SystemStats>('/api/v1/system/stats', netParam, signal).catch((err: unknown) => {
        if (err instanceof AuthError || isAbort(err)) throw err;
        return null;
      }),
    ]);
    recordHosts(hostsData.hosts, { complete: true });
    updateNetworks([...(hostsData.hosts || []), ...(gwData.agents || [])]);
    const inNet = (r: { network_id: string }) => !net || r.network_id === net;
    const open = reviews.filter(r => OPEN_STATUSES.includes(r.status));
    setPendingCount(open.length);
    return { reviews, hosts: (hostsData.hosts || []).filter(inNet), agents: (gwData.agents || []).filter(inNet), flows, stats };
  }, [net]);
  if (error) return <ErrorBox>{'Failed to load: ' + error}</ErrorBox>;
  if (!data) return <Skeleton />;
  const { reviews, hosts, agents, flows, stats } = data;

  const open = reviews.filter(r => OPEN_STATUSES.includes(r.status));
  const crit = open.filter(r => r.risk_score >= 75);
  const elev = open.filter(r => r.risk_score >= 45 && r.risk_score < 75);
  const low = open.length - crit.length - elev.length;
  const online = agents.filter(a => gwStatus(a).key === 'online').length;
  const bytesOut = flows.reduce((s, f) => s + (f.bytes_out || 0), 0);
  const rawIP = flows.filter(f => !(f.matched_domain || f.sni || f.http_host)).length;

  const kpi = (label: string, value: ReactNode, sub: string, cls: string, onClick: () => void) => (
    <div className={`card kpi ${cls} clickable`} onClick={onClick} role="button" tabIndex={0} onKeyDown={e => { if (e.key === 'Enter') onClick(); }}>
      <div className="label">{label}</div><div className="value">{value}</div><div className="sub">{sub}</div>
    </div>
  );
  const tot = Math.max(open.length, 1);
  const destBytes = new Map<string, number>();
  for (const f of flows) {
    const k = f.matched_domain || f.sni || f.http_host || f.dst_ip;
    destBytes.set(k, (destBytes.get(k) || 0) + (f.bytes_out || 0));
  }
  const reasonColor = (name: string) => {
    const s = (REASON_STYLE[name] || 'b-info').slice(2);
    return `var(--${s === 'info' ? 'accent' : s})`;
  };
  const topOpen = open.slice().sort((a, b) => b.risk_score - a.risk_score || ((b.updated_at || '') > (a.updated_at || '') ? 1 : -1)).slice(0, 8);
  const pendingHosts = hosts.filter(x => (x.pending_reviews || 0) > 0).sort((a, b) => (b.pending_reviews || 0) - (a.pending_reviews || 0)).slice(0, 8)
    .map(x => ({ name: x.network_id + '/' + x.id, label: x.display_name || x.id, title: `${x.id} @ ${x.network_id}`, value: x.pending_reviews || 0, color: 'var(--high)', host: x }));

  return (
    <div>
      <div className="grid kpis">
        {kpi('Open reviews', fmtNum(open.length), `${fmtNum(reviews.length)} total in window`, open.length ? 'high' : 'ok', () => navigate('reviews'))}
        {kpi('Critical risk', fmtNum(crit.length), 'open items with score ≥ 75', crit.length ? 'crit' : 'ok', () => navigate('reviews', { min_risk: 75 }))}
        {kpi('Hosts observed', fmtNum(hosts.length), `${fmtNum(hosts.filter(x => (x.pending_reviews || 0) > 0).length)} with pending reviews`, '', () => navigate('hosts'))}
        {kpi('Gateways online', `${online}/${agents.length}`, agents.length - online ? `${agents.length - online} stale or offline` : 'all reporting', agents.length && online === agents.length ? 'ok' : 'med', () => navigate('gateways'))}
        {kpi('Recent egress', fmtBytes(bytesOut), `${fmtNum(flows.length)} flows · ${fmtNum(rawIP)} raw-IP`, '', () => navigate('flows'))}
      </div>
      <div className="grid cols-3">
        <Card title="Highest-risk open items" flush actions={<a className="btn btn-sm" href="#/reviews">Open inbox →</a>}>
          <ReviewTable rows={topOpen} omit={['hits']} />
        </Card>
        <div className="grid">
          <Card title="Open risk distribution">
            <StackBar parts={[{ pct: (crit.length / tot) * 100, color: 'var(--crit)' }, { pct: (elev.length / tot) * 100, color: 'var(--med)' }, { pct: (low / tot) * 100, color: 'var(--ok)' }]} />
            <div className="legend">
              <LegendItem color="var(--crit)">{`Critical ${crit.length}`}</LegendItem>
              <LegendItem color="var(--med)">{`Elevated ${elev.length}`}</LegendItem>
              <LegendItem color="var(--ok)">{`Low ${low}`}</LegendItem>
            </div>
            <div className="section-gap">
              <h4 className="muted small" style={{ margin: '0 0 10px' }}>BY STATUS</h4>
              <HBars items={topN(countBy(reviews, r => r.status), 8).map(i => ({ ...i, label: statusLabel(i.name) }))} onClick={i => navigate('reviews', { status: i.name })} />
            </div>
          </Card>
          <Card title="Gateway status">
            {agents.length ? (
              <div style={{ display: 'grid', gap: '10px' }}>{agents.map(a => {
                const st = gwStatus(a);
                return (
                  <div key={a.id} className="adapter" style={{ cursor: 'pointer' }} onClick={() => navigate('gateways')}>
                    <StatusDot color={st.color} /><b>{a.name || a.id}</b><span className="muted small">{a.network_id}</span>
                    <span className="muted small" style={{ marginLeft: 'auto' }}>{fmtRel(a.last_heartbeat_at)}</span>
                  </div>
                );
              })}</div>
            ) : <EmptyState message="No gateway agents have reported yet" />}
          </Card>
          <SystemStatsCard stats={stats} />
        </div>
      </div>
      <div className="grid cols-2 section-gap">
        <EgressCard stats={stats} flows={flows} />
        <Card title="Trigger reasons (open)">
          <HBars items={topN(countBy(open, r => r.trigger_reasons || []), 8).map(i => ({ ...i, color: reasonColor(i.name) }))} onClick={i => navigate('reviews', { reason: i.name })} />
        </Card>
      </div>
      <div className="grid cols-2 section-gap">
        <Card title="Top destinations by bytes out"><HBars items={topN(destBytes, 8)} fmt={fmtBytes} onClick={i => navigate('flows', { target: i.name })} /></Card>
        <Card title="Hosts with most pending reviews"><HBars items={pendingHosts} onClick={i => showHost(i.host.network_id, i.host.id, i.host)} /></Card>
      </div>
    </div>
  );
}
