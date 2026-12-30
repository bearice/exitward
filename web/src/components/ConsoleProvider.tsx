// Global console state: capabilities, network scope, host-name cache, hash
// route, refresh cycle, toasts, modal stack, detail drawer and the shared
// policy-write flow (idempotency key + HTTP 428 protected-host confirmation).
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, apiWrite, ApiError, AuthError, errMessage, isAbort, newKey } from '../api/client';
import { PAGE_MAX, REFRESH_MS } from '../lib/constants';
import { buildHash, mergeParams, parseHash, type ParamPatch } from '../lib/route';
import type { Gateway, Host, Me, Params, PolicyPreview, WriteResult } from '../types/api';
import { ConsoleContext, type ConsoleApi, type DrawerOptions } from '../hooks/useConsole';
import { PromptModal, type PromptSpec, type PromptValues } from './PromptModal';
import { ConfirmProtected } from './PolicyModals';

interface ModalEntry { id: number; render: () => ReactNode; cancel: () => void }
interface DrawerState { id: number; node: ReactNode; clearParams: string[] }
interface Toast { id: number; msg: string; err: boolean }

const hostKey = (netId: string, hostId: string) => `${netId || ''}/${hostId || ''}`;

export function ConsoleProvider({ me, onLogout, children }: { me: Me | null; onLogout: (msg?: string) => void; children: ReactNode }) {
  const [route, setRoute] = useState(() => parseHash(window.location.hash));
  const routeRef = useRef(route);
  routeRef.current = route;

  const [net, setNetState] = useState(() => localStorage.getItem('exitward_net') || '');
  const netRef = useRef(net);
  netRef.current = net;
  const [networks, setNetworks] = useState<string[]>([]);

  const hostNames = useRef(new Map<string, string>());
  const hostNamesAt = useRef(0);
  const hostNamesLoading = useRef<Promise<void> | null>(null);
  const [hostNamesVersion, setHostNamesVersion] = useState(0);

  const [refreshKey, setRefreshKey] = useState(0);
  const [pendingCount, setPendingCount] = useState(0);
  const [lastUpdated, setLastUpdated] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [modals, setModals] = useState<ModalEntry[]>([]);
  const modalsRef = useRef(modals);
  modalsRef.current = modals;
  const [drawer, setDrawer] = useState<DrawerState | null>(null);
  const drawerRef = useRef(drawer);
  drawerRef.current = drawer;
  const seq = useRef(0);

  const logout = useCallback((msg?: string) => onLogout(msg), [onLogout]);

  const toast = useCallback((msg: string, isErr = false) => {
    const id = ++seq.current;
    setToasts(t => [...t, { id, msg, err: isErr }]);
    window.setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), 2600);
  }, []);

  const handleError = useCallback((err: unknown) => {
    if (isAbort(err)) return;
    if (err instanceof AuthError) { logout(err.message); return; }
    toast(errMessage(err), true);
  }, [logout, toast]);

  // ---------------------------------------------------------------- routing
  useEffect(() => {
    const onHash = () => {
      const r = parseHash(window.location.hash);
      if (r.name !== routeRef.current.name || (!r.params.review && !r.params.host)) setDrawer(null);
      setRoute(r);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const navigate = useCallback((name: string, params?: ParamPatch) => {
    window.location.hash = buildHash(name, params);
  }, []);

  // Update params in the URL without re-fetching (client-side state).
  const setParams = useCallback((patch: ParamPatch) => {
    const cur = routeRef.current;
    const params: Params = mergeParams(cur.params, patch);
    window.history.replaceState(null, '', buildHash(cur.name, params));
    const next = { name: cur.name, params };
    routeRef.current = next;
    setRoute(next);
  }, []);

  // ---------------------------------------------------------------- host names
  const recordHosts = useCallback((hosts: Host[] | null | undefined, { complete = false } = {}) => {
    for (const x of hosts || []) {
      if (!x || !x.id) continue;
      const k = hostKey(x.network_id, x.id);
      if (typeof x.display_name === 'string' && x.display_name.trim()) hostNames.current.set(k, x.display_name);
      else hostNames.current.delete(k);
    }
    if (complete) hostNamesAt.current = Date.now();
    setHostNamesVersion(v => v + 1);
  }, []);

  // Lazily loads host names for views that never fetch hosts themselves.
  // Never rejects: a failure only means rows fall back to raw host ids.
  const ensureHostNames = useCallback(async (signal?: AbortSignal) => {
    if (hostNamesAt.current && Date.now() - hostNamesAt.current < REFRESH_MS) return;
    if (!hostNamesLoading.current) {
      hostNamesLoading.current = api<{ hosts?: Host[] }>('/api/v1/hosts', { limit: PAGE_MAX }, signal)
        .then(d => recordHosts(d && d.hosts, { complete: true }), () => {})
        .finally(() => { hostNamesLoading.current = null; });
    }
    await hostNamesLoading.current;
  }, [recordHosts]);

  const hostLabel = useCallback((netId: string, hostId: string) => {
    const name = hostNames.current.get(hostKey(netId, hostId));
    return typeof name === 'string' && name.trim() ? name : hostId || '';
  }, []);
  // Plain-text form for modal copy: "name (id)", or just the id.
  const hostText = useCallback((netId: string, hostId: string) => {
    const label = hostLabel(netId, hostId);
    return label && label !== hostId ? `${label} (${hostId})` : hostId || '';
  }, [hostLabel]);

  // ---------------------------------------------------------------- networks / meta
  const updateNetworks = useCallback((rows: { network_id?: string }[]) => {
    setNetworks(prev => {
      const set = new Set(prev);
      for (const r of rows) if (r && r.network_id) set.add(r.network_id);
      if (netRef.current) set.add(netRef.current);
      const list = [...set].sort();
      return list.join('|') === prev.join('|') ? prev : list;
    });
  }, []);

  const refreshMeta = useCallback(() => {
    void (async () => {
      try {
        const [hosts, gws] = await Promise.all([
          api<{ hosts?: Host[] }>('/api/v1/hosts', { limit: PAGE_MAX }),
          api<{ agents?: Gateway[] }>('/api/v1/gateways'),
        ]);
        recordHosts(hosts.hosts, { complete: true });
        updateNetworks([...(hosts.hosts || []), ...(gws.agents || [])]);
        const n = netRef.current;
        setPendingCount((hosts.hosts || []).filter(x => !n || x.network_id === n).reduce((s, x) => s + (x.pending_reviews || 0), 0));
      } catch (err) {
        if (err instanceof AuthError) logout(err.message);
      }
    })();
  }, [recordHosts, updateNetworks, logout]);

  // Top network selector: the new scope wins over any network_id pinned by a
  // group drill-down (route params), so the next fetch queries the new network.
  const setNet = useCallback((n: string) => {
    localStorage.setItem('exitward_net', n);
    netRef.current = n;
    const cur = routeRef.current;
    if (cur.params.network_id !== undefined && cur.params.network_id !== '') {
      const params = { ...cur.params };
      delete params.network_id;
      delete params.offset;
      delete params.goffset;
      window.history.replaceState(null, '', buildHash(cur.name, params));
      setRoute({ name: cur.name, params });
    }
    setNetState(n);
    refreshMeta();
  }, [refreshMeta]);

  const refresh = useCallback(() => setRefreshKey(k => k + 1), []);
  const markUpdated = useCallback(() => setLastUpdated(Date.now()), []);

  // ---------------------------------------------------------------- overlays
  const openModal = useCallback(<T,>(render: (done: (v: T | null) => void) => ReactNode): Promise<T | null> => {
    return new Promise<T | null>(resolve => {
      const id = ++seq.current;
      const done = (v: T | null) => {
        setModals(ms => ms.filter(m => m.id !== id));
        resolve(v);
      };
      setModals(ms => [...ms, { id, render: () => render(done), cancel: () => done(null) }]);
    });
  }, []);

  const prompt = useCallback((spec: PromptSpec) => openModal<PromptValues>(done => <PromptModal spec={spec} done={done} />), [openModal]);

  const openDrawer = useCallback((node: ReactNode, opts: DrawerOptions = {}) => {
    const id = ++seq.current;
    setDrawer({ id, node, clearParams: opts.clearParams ?? ['review', 'host'] });
  }, []);

  const closeDrawer = useCallback(() => {
    const d = drawerRef.current;
    if (!d) return;
    drawerRef.current = null;
    setDrawer(null);
    if (d.clearParams.length) setParams(Object.fromEntries(d.clearParams.map(k => [k, ''])));
  }, [setParams]);

  // ---------------------------------------------------------------- writes
  const policyWrite = useCallback(async (method: string, path: string, body: Record<string, unknown> | null, { success = 'Saved' } = {}): Promise<WriteResult | null> => {
    const key = newKey();
    try {
      let res: WriteResult;
      try {
        res = await apiWrite<WriteResult>(method, path, body ?? undefined, key);
      } catch (err) {
        if (!(err instanceof ApiError) || err.status !== 428 || !err.data.preview) throw err;
        const pv = err.data.preview as PolicyPreview;
        const ok = await openModal<boolean>(done => <ConfirmProtected pv={pv} done={done} />);
        if (!ok) { toast('Cancelled'); return null; }
        res = await apiWrite<WriteResult>(method, path, { ...(body || {}), confirmation_token: pv.confirmation_token }, key);
      }
      toast(res && res.summary ? `${success}: ${res.summary}` : success);
      return res || {};
    } catch (err) {
      if (err instanceof AuthError) { logout(err.message); return null; }
      const code = err instanceof ApiError ? err.code : '';
      const hint = code === 'stale_review' || code === 'state_conflict' || code === 'stale_host' ? ' — reload and retry'
        : code === 'selection_changed' ? ' — the matching reviews changed; preview again' : '';
      toast(errMessage(err) + hint, true);
      return null;
    }
  }, [openModal, toast, logout]);

  // Escape: dismiss the top modal, else close the drawer.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      const ms = modalsRef.current;
      if (ms.length) { ms[ms.length - 1].cancel(); return; }
      closeDrawer();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [closeDrawer]);

  const value = useMemo<ConsoleApi>(() => ({
    me,
    can: cap => !!(me && (me.capabilities || []).includes(cap)),
    canWrite: () => !!(me && me.features && me.features.policy_writes),
    feature: name => !!(me && me.features && me.features[name]),
    logout,
    net, setNet, networks, updateNetworks,
    hostNamesVersion, recordHosts, ensureHostNames, hostLabel, hostText,
    route: route.name, params: route.params, navigate, setParams,
    refreshKey, refresh, refreshMeta, markUpdated, setBusy, setPendingCount, pendingCount, lastUpdated, busy,
    toast, handleError,
    openModal, prompt, openDrawer, closeDrawer, drawerOpen: !!drawer,
    policyWrite,
  }), [me, logout, net, setNet, networks, updateNetworks, hostNamesVersion, recordHosts, ensureHostNames, hostLabel, hostText,
    route, navigate, setParams, refreshKey, refresh, refreshMeta, markUpdated, pendingCount, lastUpdated, busy,
    toast, handleError, openModal, prompt, openDrawer, closeDrawer, drawer, policyWrite]);

  const top = modals.length ? modals[modals.length - 1] : null;
  return (
    <ConsoleContext.Provider value={value}>
      {children}
      {drawer ? (
        <>
          <div className="drawer-backdrop" onClick={closeDrawer} data-testid="drawer-backdrop" />
          <aside className="drawer" aria-modal="true" role="dialog" data-testid="drawer" key={drawer.id}>{drawer.node}</aside>
        </>
      ) : null}
      {modals.length ? <div className="modal-backdrop" onClick={() => top && top.cancel()} /> : null}
      {modals.map(m => (
        <div key={m.id} className="modal" role="dialog" aria-modal="true" hidden={m !== top}>{m.render()}</div>
      ))}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map(t => <div key={t.id} className={'toast' + (t.err ? ' err' : '')}>{t.msg}</div>)}
      </div>
    </ConsoleContext.Provider>
  );
}
