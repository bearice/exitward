import { createContext, useContext, type ReactNode } from 'react';
import type { Host, Me, Params, WriteResult } from '../types/api';
import type { ParamPatch } from '../lib/route';
import type { PromptSpec, PromptValues } from '../components/PromptModal';

export interface DrawerOptions {
  // Route params owned by this drawer, dropped when it closes (record
  // drawers own none, so e.g. the Flows host filter survives).
  clearParams?: string[];
}

export interface ConsoleApi {
  // auth / capabilities
  me: Me | null;
  can: (cap: string) => boolean;
  canWrite: () => boolean;
  feature: (name: string) => boolean;
  logout: (msg?: string) => void;
  // network scope
  net: string;
  setNet: (net: string) => void;
  networks: string[];
  updateNetworks: (rows: { network_id?: string }[]) => void;
  // host display names (Issue #22)
  hostNamesVersion: number;
  recordHosts: (hosts: Host[] | null | undefined, opts?: { complete?: boolean }) => void;
  ensureHostNames: (signal?: AbortSignal) => Promise<void>;
  hostLabel: (netId: string, hostId: string) => string;
  hostText: (netId: string, hostId: string) => string;
  // routing
  route: string;
  params: Params;
  navigate: (name: string, params?: ParamPatch) => void;
  setParams: (patch: ParamPatch) => void;
  // refresh
  refreshKey: number;
  refresh: () => void;
  refreshMeta: () => void;
  markUpdated: () => void;
  setBusy: (busy: boolean) => void;
  setPendingCount: (n: number) => void;
  pendingCount: number;
  lastUpdated: number | null;
  busy: boolean;
  // feedback
  toast: (msg: string, isErr?: boolean) => void;
  handleError: (err: unknown) => void;
  // overlays
  openModal: <T>(render: (done: (v: T | null) => void) => ReactNode) => Promise<T | null>;
  prompt: (spec: PromptSpec) => Promise<PromptValues | null>;
  openDrawer: (node: ReactNode, opts?: DrawerOptions) => void;
  closeDrawer: () => void;
  drawerOpen: boolean;
  // writes
  policyWrite: (method: string, path: string, body: Record<string, unknown> | null, opts?: { success?: string }) => Promise<WriteResult | null>;
}

export const ConsoleContext = createContext<ConsoleApi | null>(null);

export function useConsole(): ConsoleApi {
  const c = useContext(ConsoleContext);
  if (!c) throw new Error('useConsole must be used inside <ConsoleProvider>');
  return c;
}
