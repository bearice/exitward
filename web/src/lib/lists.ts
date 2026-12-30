// Free-text list parsing used by host bindings, exemptions and filters.

// Bindings are edited as whitespace / comma separated lists.
export const splitList = (v: unknown) => String(v || '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
export const sameList = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i]);
export const csvList = (v: unknown) => String(v || '').split(',').map(x => x.trim()).filter(Boolean);
export const csvInts = (v: unknown) => csvList(v).map(x => parseInt(x, 10)).filter(n => Number.isFinite(n));
// Destination CIDRs: comma / whitespace / newline separated, trimmed and deduped.
export const cidrList = (v: unknown) => [...new Set(String(v || '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean))];
export const portsText = (list?: number[], ranges?: string[]) => [...(list || []).map(String), ...(ranges || [])].join(', ') || 'any';

export function parsePorts(raw: unknown, where: string): number[] {
  const out: number[] = [];
  for (const p of String(raw || '').split(/[\s,]+/).filter(Boolean)) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`${where}: invalid port "${p}"`);
    out.push(n);
  }
  return out;
}
