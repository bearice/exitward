// Detail drawer layout + the generic read-only record drawer.
import { useEffect, useRef, type ReactNode } from 'react';
import { useConsole } from '../hooks/useConsole';
import { JsonView, KV, Section, dText, type KVRow } from './ui';

export function DrawerLayout({ title, children }: { title: ReactNode; children: ReactNode }) {
  const { closeDrawer } = useConsole();
  const body = useRef<HTMLDivElement>(null);
  useEffect(() => { if (body.current) body.current.scrollTop = 0; }, []);
  return (
    <>
      <header className="drawer-head">
        <div className="drawer-title">{title}</div>
        <button className="icon-btn" title="Close (Esc)" aria-label="Close" onClick={closeDrawer}>✕</button>
      </header>
      <div className="drawer-body" ref={body}>{children}</div>
    </>
  );
}

export interface BackAction { label: string; fn: () => void }
export const BackButton = ({ back }: { back?: BackAction }) =>
  back ? <button className="btn btn-sm" onClick={back.fn}>{'← ' + back.label}</button> : null;

// Generic read-only detail drawer: full untruncated key/value rows plus the
// raw JSON record (rendered through the escaping JSON viewer).
export function RecordDrawer({ title, subtitle, rows, raw, actions, sections }: {
  title: ReactNode;
  subtitle?: ReactNode;
  rows: KVRow[];
  raw?: unknown;
  actions?: ReactNode[];
  sections?: ReactNode[];
}) {
  const acts = (actions || []).filter(Boolean);
  const titleNode = typeof title === 'string' || typeof title === 'number' || title === null || title === undefined ? (
    <div>
      <h2 className="record-title" title={String(title ?? '')}>{dText(title)}</h2>
      {subtitle ? (typeof subtitle === 'string' ? <div className="muted small mono">{subtitle}</div> : subtitle) : null}
    </div>
  ) : title;
  return (
    <DrawerLayout title={titleNode}>
      <div className="record-drawer" style={{ display: 'grid', gap: '18px' }}>
        {acts.length ? <div className="links">{acts}</div> : null}
        <Section title="Details"><KV rows={rows} /></Section>
        {(sections || []).filter(Boolean)}
        {raw === undefined ? null : <Section title="Raw record"><JsonView value={raw ?? null} /></Section>}
      </div>
    </DrawerLayout>
  );
}
