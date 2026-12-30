// Generic sortable table with click-to-open rows.
import { useState, type MouseEvent, type ReactNode } from 'react';
import { EmptyState } from './ui';

export interface Column<T> {
  key: string;
  label: ReactNode;
  render?: (row: T) => ReactNode;
  sort?: (row: T) => string | number | undefined | null;
  num?: boolean;
  cls?: string;
}

// Sort choices survive re-renders and refreshes for the session.
const sortState = new Map<string, { key: string; dir: 'asc' | 'desc' }>();

// Clicks on controls inside a clickable row never open the row drawer.
const INTERACTIVE = 'a, button, input, select, textarea, label, summary, details, .copy';
export function fromInteractive(e: MouseEvent | { target: EventTarget | null }): boolean {
  for (let n = e.target as (Element | null); n && n.tagName !== 'TR'; n = n.parentElement) {
    if (typeof n.matches === 'function' && n.matches(INTERACTIVE)) return true;
  }
  return false;
}

export function DataTable<T>({ id, columns, rows, onRow, empty = 'No data', selected, rowKey }: {
  id: string;
  columns: (Column<T> | false | null | undefined)[];
  rows: T[];
  onRow?: (row: T) => void;
  empty?: ReactNode;
  selected?: (row: T) => boolean;
  rowKey?: (row: T, i: number) => string;
}) {
  const cols = columns.filter((c): c is Column<T> => !!c);
  const [sort, setSort] = useState(() => sortState.get(id) || null);
  const col = sort ? cols.find(c => c.key === sort.key) : undefined;
  let data = rows;
  if (col && col.sort && sort) {
    const dir = sort.dir === 'asc' ? 1 : -1;
    const f = col.sort;
    data = rows.slice().sort((a, b) => {
      const va = f(a) ?? '', vb = f(b) ?? '';
      return (va > vb ? 1 : va < vb ? -1 : 0) * dir;
    });
  }
  const onSort = (c: Column<T>) => {
    const active = sort && sort.key === c.key;
    const next = { key: c.key, dir: active && sort.dir === 'desc' ? 'asc' as const : 'desc' as const };
    sortState.set(id, next);
    setSort(next);
  };
  return (
    // Focusable scroll region: keyboard users can scroll a table wider than its card.
    <div className="table-wrap" tabIndex={0} role="region" aria-label={id + ' table'}>
      <table>
        <thead><tr>
          {cols.map(c => {
            const active = sort && sort.key === c.key;
            return (
              <th key={c.key} className={(c.sort ? 'sortable ' : '') + (c.num ? 'num' : '')} onClick={c.sort ? () => onSort(c) : undefined}>
                {c.label}{active ? <span className="arrow">{sort.dir === 'asc' ? '↑' : '↓'}</span> : null}
              </th>
            );
          })}
        </tr></thead>
        <tbody>
          {data.map((r, i) => (
            <tr key={rowKey ? rowKey(r, i) : String((r as { id?: string }).id ?? i)}
              className={((onRow ? 'clickable ' : '') + (selected && selected(r) ? 'sel' : '')).trim() || undefined}
              onClick={onRow ? e => { if (!fromInteractive(e)) onRow(r); } : undefined}>
              {cols.map(c => (
                <td key={c.key} className={((c.num ? 'num ' : '') + (c.cls || '')).trim() || undefined}>
                  {c.render ? c.render(r) : String((r as Record<string, unknown>)[c.key] ?? '')}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {!data.length ? <EmptyState message={empty} /> : null}
    </div>
  );
}
