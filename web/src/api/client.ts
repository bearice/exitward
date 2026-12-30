// Thin fetch wrapper for the Exitward REST API. The bearer token is only
// ever sent as an Authorization header to this same origin.
import { PAGE_MAX } from '../lib/constants';

let token = '';
export const setAuthToken = (t: string) => { token = t; };
export const getAuthToken = () => token;

export class AuthError extends Error {
  override name = 'AuthError';
}

export class ApiError extends Error {
  override name = 'ApiError';
  status: number;
  data: Record<string, unknown>;
  code: string;
  constructor(status: number, data: unknown) {
    const d = (data && typeof data === 'object' ? data : {}) as Record<string, unknown>;
    super(`HTTP ${status}: ${(typeof d.error === 'string' && d.error) || 'request failed'}`);
    this.status = status;
    this.data = d;
    this.code = typeof d.code === 'string' ? d.code : '';
  }
}

export type QueryValue = string | number | boolean | null | undefined;
export type Query = Record<string, QueryValue>;

export function buildUrl(path: string, params?: Query): string {
  const url = new URL(path, window.location.origin);
  for (const [k, v] of Object.entries(params || {})) {
    if (v === null || v === undefined) continue;
    // l4_proto is the one exact-value filter where '' is meaningful (a
    // blank protocol): present-but-empty selects it, absent means any.
    if (v !== '' || k === 'l4_proto') url.searchParams.set(k, String(v));
  }
  return url.pathname + url.search;
}

export async function api<T = unknown>(path: string, params?: Query | null, signal?: AbortSignal): Promise<T> {
  const res = await fetch(buildUrl(path, params || undefined), { headers: { Authorization: 'Bearer ' + token }, signal });
  if (res.status === 401) throw new AuthError('Token rejected (401)');
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const d = (await res.json()) as { error?: string };
      msg = d.error || msg;
    } catch { /* ignore */ }
    throw new ApiError(res.status, { error: msg });
  }
  return (await res.json()) as T;
}

// Pages through offset-capable endpoints up to `max` rows.
export async function apiAll<T>(path: string, key: string, params: Query, max: number, signal?: AbortSignal): Promise<T[]> {
  const out: T[] = [];
  for (let offset = 0; offset < max; offset += PAGE_MAX) {
    const data = await api<Record<string, T[] | undefined>>(path, { ...params, limit: PAGE_MAX, offset }, signal);
    const rows = data[key] || [];
    out.push(...rows);
    if (rows.length < PAGE_MAX) break;
  }
  return out;
}

export const newKey = (): string =>
  typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : String(Date.now()) + Math.random().toString(16).slice(2);

export async function apiWrite<T = Record<string, unknown>>(method: string, path: string, body?: unknown, idemKey?: string, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' };
  if (idemKey) headers['Idempotency-Key'] = idemKey;
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal });
  let data: unknown = null;
  try { data = await res.json(); } catch { /* empty */ }
  if (res.status === 401) throw new AuthError('Token rejected (401)');
  if (!res.ok) throw new ApiError(res.status, data);
  return data as T;
}

export const isAbort = (err: unknown) => !!err && typeof err === 'object' && (err as { name?: string }).name === 'AbortError';
export const errMessage = (err: unknown) => (err instanceof Error ? err.message : String(err));

export const hostPath = (netId: string, hostId: string) => `/api/v1/hosts/${encodeURIComponent(netId)}/${encodeURIComponent(hostId)}`;
