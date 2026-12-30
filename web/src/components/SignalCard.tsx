import { fmtAbs } from '../lib/format';
import type { ExternalSignal } from '../types/api';
import { Badge, JsonView } from './ui';
import type { CSSProperties } from 'react';

export function sevClass(sev: unknown): string {
  const s = String(sev ?? '').toLowerCase();
  if (['1', 'critical', 'high'].includes(s)) return 'crit';
  if (['2', 'medium', 'warning'].includes(s)) return 'med';
  return 'info';
}

export function SignalCard({ s }: { s: ExternalSignal }) {
  const sc = sevClass(s.severity);
  const sup = s.suppressed_by || '';
  return (
    <div className={'signal' + (sup ? ' suppressed' : '')} style={{ '--c': `var(--${sc === 'info' ? 'accent' : sc})` } as CSSProperties}>
      <div className="chips">
        <Badge text={s.signal_type} cls={'b-' + sc} />
        <Badge text={'sev ' + s.severity} />
        {sup ? <Badge text={sup.startsWith('config:') ? 'suppressed · config SID' : 'suppressed'} title={'Suppressed by ' + sup} /> : null}
        <span className="muted small">{s.source + ' · ' + fmtAbs(s.observed_at)}</span>
      </div>
      <div><b>{s.signature_or_scenario || '—'}</b></div>
      {s.domain ? <div className="mono small">{s.domain + (s.domain_source ? ` · ${s.domain_source}` : '')}</div> : null}
      {s.indicator ? <div className="mono small muted">{s.indicator}</div> : null}
      {s.raw_summary_json && s.raw_summary_json !== '{}' ? (
        <details><summary className="muted small">Raw summary</summary><JsonView value={s.raw_summary_json} /></details>
      ) : null}
    </div>
  );
}
