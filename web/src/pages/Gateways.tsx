// Gateway agents: status card grid with click-to-view detail drawer.
import { api } from '../api/client';
import { fromInteractive } from '../components/DataTable';
import { AdapterLine, captureText, gatewayAdapters, gatewayHealth, HealthReasons, lastSeen, LostNotice } from '../components/gatewayHealth';
import { gwStatus } from '../components/states';
import { Badge, Card, EmptyState, ErrorBox, JsonView, KV, Skeleton, StatusDot } from '../components/ui';
import { useConsole } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { useLoad } from '../hooks/useLoad';
import { fmtAbs, fmtBytes, fmtNum, fmtRel, lagText, tryParse } from '../lib/format';
import type { Gateway, GatewayHealth } from '../types/api';

export function GatewaysPage() {
  const { net, updateNetworks } = useConsole();
  const { showGateway } = useDrawers();
  const { data, error } = useLoad(async signal => {
    const d = await api<{ agents?: Gateway[] }>('/api/v1/gateways', null, signal);
    updateNetworks(d.agents || []);
    return d.agents || [];
  }, []);
  if (error) return <ErrorBox>{'Failed to load: ' + error}</ErrorBox>;
  if (!data) return <Skeleton />;
  const agents = data.filter(a => !net || a.network_id === net);
  if (!agents.length) return <Card><EmptyState message="No gateway agents have reported yet. Start exitward-agent with an agent token." icon="📡" /></Card>;
  const metric = (k: string, v: string, level = '') => <div className="metric"><div className="k">{k}</div><div className={'v ' + level}>{v}</div></div>;
  return (
    <div className="grid gw-grid">
      {agents.map(a => {
        const st = gwStatus(a);
        const hl = tryParse<GatewayHealth>(a.health_json) || {};
        const synced = a.desired_revision === a.installed_revision && a.installed_revision === a.acked_revision;
        const health = gatewayHealth(a, hl);
        const adapters = gatewayAdapters(a, hl);
        const capture = captureText(hl.capture, hl.capture_drops);
        const captureBad = hl.capture ? !!hl.capture.known && (hl.capture.window_drops || 0) >= (hl.capture.drop_min_packets || 1) && (hl.capture.window_drop_ratio || 0) >= (hl.capture.drop_threshold || 0.01) : !!hl.capture_drops;
        return (
          <section className="card gw" key={a.id} data-gateway={a.id}>
            <div className="card-head clickable" title="Show gateway details" onClick={e => { if (!fromInteractive(e)) showGateway(a); }}>
              <StatusDot color={st.color} />
              <div style={{ minWidth: 0 }}><h3 className="trunc" title={a.name || a.id}>{a.name || a.id}</h3><div className="muted small mono trunc" title={a.id}>{a.id}</div></div>
              <span className="spacer" /><Badge text={st.label} cls={st.cls} />
              <button className="btn btn-sm" onClick={e => { e.stopPropagation(); showGateway(a); }}>Details</button>
            </div>
            <div className="card-body" style={{ display: 'grid', gap: '12px' }}>
              <KV rows={[
                ['Health', <HealthReasons status={health.status} reasons={health.reasons} />],
                ['Network', <Badge text={a.network_id} cls="b-info" />],
                ['Role', a.role || '—'],
                ['Version', hl.agent_version || '—'],
                ['Last heartbeat', <span className="chips"><span title={fmtAbs(lastSeen(a))}>{fmtRel(lastSeen(a))}</span><LostNotice a={a} /></span>],
                ['Policy sync', hl.policy_status ? (
                  <span className="chips">
                    <Badge text={hl.policy_status} cls={hl.policy_status === 'ok' ? 'b-ok' : hl.policy_status === 'degraded' ? 'b-med' : 'b-crit'} />
                    <span className="mono small">{`r${hl.policy_revision || 0} · ${String(hl.policy_bundle_sha256 || '').slice(0, 12)}`}</span>
                    <span className="muted small">{hl.policy_valid_until ? `valid until ${fmtAbs(hl.policy_valid_until)}` : ''}</span>
                  </span>
                ) : 'Disabled'],
                ['Policy revision', (
                  <span className="chips">
                    <span className="mono small" title="desired / installed / acked">{`${a.desired_revision} / ${a.installed_revision} / ${a.acked_revision}`}</span>
                    <Badge text={synced ? 'in sync' : 'drift'} cls={synced ? 'b-ok' : 'b-med'} />
                  </span>
                )],
              ]} />
              <div className="metrics">
                {metric('Spool', fmtBytes(hl.spool_bytes))}
                {metric('Evictions', fmtNum(hl.spool_evictions || 0), hl.spool_evictions ? 'bad' : '')}
                {metric('Quarantined', fmtNum(hl.quarantined_batches || 0), hl.quarantined_batches ? 'warn' : '')}
                {metric('Parse errors', fmtNum(hl.parse_errors || 0), hl.parse_errors ? 'warn' : '')}
                <div className="metric" title={capture.title}><div className="k">Capture drops</div><div className={'v ' + (captureBad ? 'bad' : '')}>{capture.text}</div></div>
                {metric('Collector lag', lagText(hl.collector_lag_ms), (hl.collector_lag_ms || 0) > 10000 ? 'warn' : '')}
              </div>
              {adapters.length ? (
                <div>
                  <div className="muted small" style={{ marginBottom: '6px', textTransform: 'uppercase', letterSpacing: '.05em' }}>Adapters</div>
                  <div className="adapters">{adapters.map((ad, i) => <AdapterLine ad={ad} key={ad.name + i} />)}</div>
                </div>
              ) : null}
              <details><summary className="muted small" style={{ cursor: 'pointer' }}>Raw health report</summary><JsonView value={a.health_json || '{}'} /></details>
            </div>
          </section>
        );
      })}
    </div>
  );
}
