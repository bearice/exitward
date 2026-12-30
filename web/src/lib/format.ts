// Pure formatting helpers shared by every view.

const nf = new Intl.NumberFormat();

export function fmtNum(n: number | null | undefined): string {
  return n === null || n === undefined || Number.isNaN(n) ? '—' : nf.format(n);
}

export function fmtBytes(input: unknown): string {
  let b = Number(input) || 0;
  if (b < 1024) return b + ' B';
  const u = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let i = -1;
  do {
    b /= 1024;
    i++;
  } while (b >= 1024 && i < u.length - 1);
  return b.toFixed(b >= 100 ? 0 : b >= 10 ? 1 : 2) + ' ' + u[i];
}

export function fmtDur(input: unknown): string {
  const sec = Number(input) || 0;
  if (sec < 60) return sec + 's';
  if (sec < 3600) return Math.floor(sec / 60) + 'm ' + (sec % 60) + 's';
  if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + Math.floor((sec % 3600) / 60) + 'm';
  return Math.floor(sec / 86400) + 'd ' + Math.floor((sec % 86400) / 3600) + 'h';
}

export function parseTs(s: string | null | undefined): number | null {
  if (!s) return null;
  const t = Date.parse(s);
  if (Number.isNaN(t) || t <= 0 || s.startsWith('0001-')) return null;
  return t;
}

export function fmtAbs(s: string | null | undefined): string {
  const t = parseTs(s);
  if (!t) return '—';
  const d = new Date(t);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function fmtRel(s: string | null | undefined): string {
  const t = parseTs(s);
  if (!t) return '—';
  let diff = (Date.now() - t) / 1000;
  const future = diff < 0;
  diff = Math.abs(diff);
  let out: string;
  if (diff < 45) return 'just now';
  else if (diff < 3600) out = Math.round(diff / 60) + 'm';
  else if (diff < 86400) out = Math.round(diff / 3600) + 'h';
  else if (diff < 86400 * 30) out = Math.round(diff / 86400) + 'd';
  else return fmtAbs(s).slice(0, 10);
  return future ? 'in ' + out : out + ' ago';
}

export const plural = (n: number, one: string, many: string) => `${fmtNum(n)} ${n === 1 ? one : many}`;

export const blank = (v: unknown): v is null | undefined | '' => v === null || v === undefined || v === '';

export function tryParse<T = unknown>(s: unknown): T | null {
  if (typeof s !== 'string') return null;
  try {
    return JSON.parse(s) as T;
  } catch {
    return null;
  }
}

export const statusLabel = (s: string | null | undefined) => (s || '').replace(/_/g, ' ');

export function lagText(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—';
  return ms >= 1000 ? (ms / 1000).toFixed(1) + ' s' : ms + ' ms';
}
