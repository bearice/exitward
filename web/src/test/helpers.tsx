// Test helpers: a routed fetch mock and a ConsoleProvider render wrapper.
import { render, type RenderResult } from '@testing-library/react';
import type { ReactNode } from 'react';
import { vi } from 'vitest';
import { setAuthToken } from '../api/client';
import { ConsoleProvider } from '../components/ConsoleProvider';
import type { Me } from '../types/api';

export interface Call { method: string; path: string; query: URLSearchParams; body: Record<string, unknown> | null; headers: Record<string, string> }
type Reply = unknown | { __status: number; body?: unknown };
type Handler = (call: Call, n: number) => Reply | Promise<Reply>;

export const status = (code: number, body?: unknown) => ({ __status: code, body });

// mockApi({'GET /api/v1/hosts': {...}, 'POST /api/v1/x': (call) => ...}).
// Unmatched requests reply 404 so missing routes fail loudly.
export function mockApi(routes: Record<string, Reply | Handler>) {
  const calls: Call[] = [];
  const counts = new Map<string, number>();
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://localhost');
    const method = (init?.method || 'GET').toUpperCase();
    const key = `${method} ${url.pathname}`;
    let body: Record<string, unknown> | null = null;
    if (init?.body) body = JSON.parse(String(init.body)) as Record<string, unknown>;
    const call: Call = { method, path: url.pathname, query: url.searchParams, body, headers: (init?.headers || {}) as Record<string, string> };
    calls.push(call);
    const n = (counts.get(key) || 0) + 1;
    counts.set(key, n);
    const route = key in routes ? routes[key] : undefined;
    let reply: Reply = route === undefined ? status(404, { error: 'no mock for ' + key }) : route;
    if (typeof reply === 'function') reply = await (reply as Handler)(call, n);
    let code = 200;
    let payload: unknown = reply;
    if (reply && typeof reply === 'object' && '__status' in (reply as object)) {
      code = (reply as { __status: number }).__status;
      payload = (reply as { body?: unknown }).body ?? {};
    }
    return {
      ok: code >= 200 && code < 300, status: code, statusText: String(code),
      json: async () => payload,
    } as unknown as Response;
  });
  vi.stubGlobal('fetch', fn);
  return { calls, fn, find: (method: string, path: string) => calls.filter(c => c.method === method && c.path === path) };
}

export const ADMIN: Me = {
  principal: 'admin', networks: ['net-a'],
  capabilities: ['read', 'triage', 'grant_temp', 'policy_admin', 'mode_admin'],
  features: { policy_writes: true, bulk_review_dismiss: true, signal_suppressions: true, dynamic_triage: true, enrichment: true },
};
export const READONLY: Me = { principal: 'viewer', networks: ['net-a'], capabilities: ['read'], features: { policy_writes: true } };

export function renderConsole(ui: ReactNode, { me = ADMIN, hash = '' }: { me?: Me | null; hash?: string } = {}): RenderResult & { onLogout: ReturnType<typeof vi.fn> } {
  setAuthToken('test-token');
  window.history.replaceState(null, '', '/' + hash);
  const onLogout = vi.fn();
  const r = render(<ConsoleProvider me={me} onLogout={onLogout}>{ui}</ConsoleProvider>);
  return { ...r, onLogout };
}

// Common empty fixtures for meta refreshes.
export const META = {
  'GET /api/v1/hosts': { hosts: [] },
  'GET /api/v1/gateways': { agents: [] },
};
