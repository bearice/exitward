// Shared gateway health rendering: overall health badge, reasons, the
// windowed capture drop rate and per-adapter reason / last event.
import type { CaptureHealth, Gateway, GatewayAdapter, GatewayHealth } from '../types/api';
import { fmtAbs, fmtNum, fmtRel } from '../lib/format';
import { Badge, StatusDot } from './ui';

export const statusCls = (s?: string) => (!s || s === 'ok' ? 'b-ok' : s === 'degraded' ? 'b-med' : 'b-crit');
export const statusColor = (s?: string) => (!s || s === 'ok' ? 'var(--ok)' : s === 'degraded' ? 'var(--med)' : 'var(--crit)');

/** Adapter explanation: the reason when reported, else the last error. */
export const adapterWhy = (ad: GatewayAdapter) => ad.reason || ad.last_error || '';

/** Overall health: the server summary, or worst adapter status for older servers. */
export function gatewayHealth(a: Gateway, hl: GatewayHealth): { status: string; reasons: string[] } {
  if (a.health_summary) return { status: a.health_summary.status || 'ok', reasons: a.health_summary.reasons || [] };
  const rank = (s?: string) => (!s || s === 'ok' ? 0 : s === 'degraded' ? 1 : 2);
  let status = 'ok';
  const reasons: string[] = [];
  for (const ad of hl.adapters || []) {
    if (rank(ad.status) === 0) continue;
    if (rank(ad.status) > rank(status)) status = ad.status || 'error';
    reasons.push(`${ad.name} ${ad.status}: ${adapterWhy(ad) || 'no reason reported'}`);
  }
  return { status, reasons };
}

export function HealthReasons({ status, reasons }: { status: string; reasons: string[] }) {
  return (
    <span className="health-reasons">
      <Badge text={status} cls={statusCls(status)} />
      {reasons.map((r, i) => <span className="health-reason small" key={i}>{r}</span>)}
    </span>
  );
}

/** Capture drop rate text: windowed when reported, cumulative otherwise. */
export function captureText(c: CaptureHealth | undefined, cumulative: number | undefined): { text: string; title: string } {
  const cum = `${fmtNum(cumulative || 0)} kernel drops since sensor start`;
  if (!c || !c.known) return { text: fmtNum(cumulative || 0), title: cum };
  const pct = ((c.window_drop_ratio || 0) * 100).toFixed(3) + '%';
  const win = Math.round((c.window_sec || 0) / 60) + 'm';
  return { text: `${pct} / ${win}`, title: `${fmtNum(c.window_drops || 0)} of ${fmtNum(c.window_packets || 0)} packets dropped in the last ${win}; ${cum}` };
}

export function AdapterLine({ ad }: { ad: GatewayAdapter }) {
  const why = adapterWhy(ad);
  return (
    <div className="adapter" data-adapter={ad.name}>
      <StatusDot color={statusColor(ad.status)} />
      <b>{ad.name}</b><span className="muted small">{fmtNum(ad.events_read) + ' events'}</span>
      {ad.clients != null ? <span className="muted small">{`${ad.clients} client${ad.clients === 1 ? '' : 's'}`}</span> : null}
      {ad.last_event_at ? <span className="muted small" title={fmtAbs(ad.last_event_at)}>{'last ' + fmtRel(ad.last_event_at)}</span> : null}
      {why ? <span className={ad.status && ad.status !== 'ok' ? 'err' : 'muted small'} title={why}>{why}</span> : null}
    </div>
  );
}
