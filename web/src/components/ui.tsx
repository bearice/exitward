// Presentational primitives. Everything renders through React text nodes:
// server data is never injected as HTML.
import { Fragment, type CSSProperties, type ReactNode } from 'react';
import { REASON_STYLE, STATUS_STYLE } from '../lib/constants';
import { fmtAbs, fmtNum, fmtRel, statusLabel } from '../lib/format';
import { useConsole } from '../hooks/useConsole';

export type Child = ReactNode;
const cssVar = (name: string, value: string) => ({ [name]: value }) as CSSProperties;

export function Badge({ text, cls = 'b-mute', title, className }: { text: ReactNode; cls?: string; title?: string; className?: string }) {
  return <span className={'badge ' + cls + (className ? ' ' + className : '')} title={title}>{text}</span>;
}

export const StatusBadge = ({ status }: { status: string }) => (
  <span className={'badge dot ' + (STATUS_STYLE[status] || 'b-mute')}>{statusLabel(status)}</span>
);

export const ReasonBadge = ({ reason }: { reason: string }) => <Badge text={reason} cls={REASON_STYLE[reason] || 'b-mute'} />;

export function actionClass(a: string | null | undefined): string {
  const s = String(a || '').toLowerCase();
  return s.includes('deny') || s.includes('block') ? 'b-crit'
    : s.includes('temp') || s.includes('investigate') ? 'b-med'
      : s.includes('allow') || s.includes('approve') ? 'b-ok' : 'b-info';
}
export const ActionBadge = ({ action }: { action?: string | null }) => <Badge text={action || '—'} cls={actionClass(action)} />;

export function riskLevel(score: number) {
  if (score >= 75) return { cls: 'crit', label: 'Critical', color: 'var(--crit)' };
  if (score >= 45) return { cls: 'med', label: 'Elevated', color: 'var(--med)' };
  return { cls: 'ok', label: 'Low', color: 'var(--ok)' };
}

export function RiskMeter({ score }: { score: number }) {
  const lv = riskLevel(score);
  return (
    <span className="risk" title={`${lv.label} risk (${score})`}>
      <span className="score" style={{ color: lv.color }}>{score}</span>
      <span className="bar"><i style={{ width: Math.max(4, Math.min(100, score)) + '%', ...cssVar('--c', lv.color) }} /></span>
    </span>
  );
}

export const Tag = ({ children, title }: { children: ReactNode; title?: string }) => <span className="tag" title={title}>{children}</span>;
export const Tags = ({ items }: { items: string[] }) => <>{items.map((t, i) => <Tag key={t + i}>{t}</Tag>)}</>;

export const TimeAgo = ({ ts }: { ts?: string | null }) => <span className="nowrap" title={fmtAbs(ts)}>{fmtRel(ts)}</span>;

export function Copyable({ text, display }: { text: string; display?: ReactNode }) {
  const { toast } = useConsole();
  return (
    <span
      className="copy mono"
      title="Click to copy"
      onClick={e => {
        e.stopPropagation();
        void navigator.clipboard?.writeText(text).then(() => toast('Copied'));
      }}
    >{display ?? text}</span>
  );
}

// JSON viewer: pretty-prints and syntax-highlights by tokenizing into React
// spans (no innerHTML, so payload text can never become markup).
const JSON_TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
export function JsonView({ value }: { value: unknown }) {
  let text: string;
  if (typeof value !== 'string') text = JSON.stringify(value ?? null, null, 2) ?? 'null';
  else {
    try { text = JSON.stringify(JSON.parse(value), null, 2); } catch { text = value; }
  }
  const out: ReactNode[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  JSON_TOKEN.lastIndex = 0;
  while ((m = JSON_TOKEN.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const [, str, colon, lit, num] = m;
    const k = m.index;
    if (str) out.push(colon ? <Fragment key={k}><span className="k">{str}</span>{colon}</Fragment> : <span key={k} className="s">{str}</span>);
    else if (lit) out.push(<span key={k} className="b">{lit}</span>);
    else out.push(<span key={k} className="n">{num}</span>);
    last = JSON_TOKEN.lastIndex;
  }
  if (last < text.length) out.push(text.slice(last));
  return <pre className="json">{out}</pre>;
}

export function Card({ title, actions, flush, children, className, id }: { title?: ReactNode; actions?: ReactNode; flush?: boolean; children?: ReactNode; className?: string; id?: string }) {
  return (
    <section className={'card' + (className ? ' ' + className : '')} id={id}>
      {title ? <div className="card-head"><h3>{title}</h3><span className="spacer" />{actions}</div> : null}
      <div className={'card-body' + (flush ? ' flush' : '')}>{children}</div>
    </section>
  );
}

export const Section = ({ title, children, className }: { title: ReactNode; children?: ReactNode; className?: string }) => (
  <div className={'section' + (className ? ' ' + className : '')}><h4>{title}</h4>{children}</div>
);

export type KVRow = readonly [ReactNode, ReactNode] | false | null | undefined | 0 | '';
export function KV({ rows }: { rows: KVRow[] }) {
  return (
    <dl className="kv">
      {rows.filter((r): r is readonly [ReactNode, ReactNode] => !!r).map(([k, v], i) => (
        <Fragment key={i}><dt>{k}</dt><dd>{v ?? '—'}</dd></Fragment>
      ))}
    </dl>
  );
}

export const EmptyState = ({ message, icon = '∅' }: { message: ReactNode; icon?: string }) => (
  <div className="empty"><div className="big">{icon}</div>{message}</div>
);

export const Skeleton = ({ rows = 6 }: { rows?: number }) => (
  <div className="card"><div className="loading">
    {Array.from({ length: rows }, (_, i) => <div key={i} className="skeleton" style={{ width: 95 - (i % 3) * 15 + '%' }} />)}
  </div></div>
);

export const ErrorBox = ({ children }: { children: ReactNode }) => <div className="error-box" role="alert">{children}</div>;

// hasMore (when the server reports it) is authoritative for Next.
export function Pager({ offset, count, limit, onPage, hasMore }: { offset: number; count: number; limit: number; onPage: (o: number) => void; hasMore?: boolean }) {
  const more = hasMore === undefined ? count >= limit : !!hasMore;
  return (
    <div className="pager">
      <span className="muted small">{count ? `Rows ${offset + 1}–${offset + count}` : 'No rows'}</span>
      <button className="btn btn-sm" data-page="prev" disabled={offset === 0} onClick={() => onPage(Math.max(0, offset - limit))}>← Prev</button>
      <button className="btn btn-sm" data-page="next" disabled={!more} onClick={() => onPage(offset + limit)}>Next →</button>
    </div>
  );
}

export interface BarItem { name: string; value: number; label?: ReactNode; title?: string; color?: string }
export function HBars<T extends BarItem>({ items, color, fmt = fmtNum, onClick }: { items: T[]; color?: string; fmt?: (n: number) => string; onClick?: (i: T) => void }) {
  if (!items.length) return <EmptyState message="Nothing to show" />;
  const max = Math.max(...items.map(i => i.value), 1);
  return (
    <div className="hbars">
      {items.map(i => (
        <div key={i.name} className="hbar" style={onClick ? { cursor: 'pointer' } : undefined} onClick={onClick ? () => onClick(i) : undefined} title={i.title || i.name}>
          <span className="name">{i.label || i.name}</span>
          <span className="track"><i style={{ width: (i.value / max) * 100 + '%', ...cssVar('--c', i.color || color || 'var(--accent)') }} /></span>
          <span className="v">{fmt(i.value)}</span>
        </div>
      ))}
    </div>
  );
}

export function Sparkline({ buckets, labels, title }: { buckets: number[]; labels?: string[]; title?: string }) {
  const W = 600, H = 90, P = 14;
  const max = Math.max(...buckets, 1);
  const step = (W - 2) / Math.max(1, buckets.length - 1);
  const pts = buckets.map((v, i) => [1 + i * step, H - P - (v / max) * (H - P - 6)]);
  const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
  return (
    <div title={title} data-testid="sparkline">
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="spark">
        <path className="area" d={`${line} L ${W - 1} ${H - P} L 1 ${H - P} Z`} />
        <path className="line" d={line} vectorEffect="non-scaling-stroke" />
      </svg>
      {labels ? (
        <div className="legend" style={{ justifyContent: 'space-between' }}>
          {labels.map(l => <span key={l} className="muted" style={cssVar('--c', 'transparent')}>{l}</span>)}
        </div>
      ) : null}
    </div>
  );
}

export const StatusDot = ({ color, style }: { color: string; style?: CSSProperties }) => (
  <span className="status-dot" style={{ ...cssVar('--c', color), ...style }} />
);

export const LegendItem = ({ color, children }: { color: string; children: ReactNode }) => <span style={cssVar('--c', color)}>{children}</span>;
export const StackBar = ({ parts }: { parts: { pct: number; color: string }[] }) => (
  <div className="stack">{parts.map((p, i) => <i key={i} style={{ width: p.pct + '%', background: p.color }} />)}</div>
);

// Detail-value helpers (record drawers).
export const dText = (v: unknown) => (v === null || v === undefined || v === '' ? '—' : String(v));
export const DMono = ({ v }: { v: unknown }) => (v === null || v === undefined || v === '' ? <>—</> : <span className="mono">{String(v)}</span>);
export const DTime = ({ ts }: { ts?: string | null }) => (ts ? <span>{fmtAbs(ts)} <span className="muted">({fmtRel(ts)})</span></span> : <>—</>);
export const DCopy = ({ v }: { v: unknown }) => (v === null || v === undefined || v === '' ? <>—</> : <Copyable text={String(v)} />);
