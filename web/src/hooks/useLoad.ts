// Route-scoped data loading: aborts on change/unmount, re-runs silently on
// the global refresh tick (keeping the previous data on screen), and shows a
// skeleton only when the inputs themselves change.
import { useEffect, useRef, useState } from 'react';
import { AuthError, errMessage, isAbort } from '../api/client';
import { useConsole } from './useConsole';

export interface Loaded<T> { data: T | undefined; error: string | undefined; reload: () => void }

export function useLoad<T>(fn: (signal: AbortSignal) => Promise<T>, deps: unknown[], { global = true } = {}): Loaded<T> {
  const { refreshKey, logout, markUpdated, setBusy } = useConsole();
  const depsKey = JSON.stringify(deps);
  const [state, setState] = useState<{ key: string; data?: T; error?: string }>({ key: '' });
  const [nonce, setNonce] = useState(0);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  useEffect(() => {
    const ctrl = new AbortController();
    if (global) setBusy(true);
    setState(s => (s.key === depsKey ? s : { key: depsKey }));
    fnRef.current(ctrl.signal).then(
      data => {
        if (ctrl.signal.aborted) return;
        setState({ key: depsKey, data });
        if (global) markUpdated();
      },
      err => {
        if (ctrl.signal.aborted || isAbort(err)) return;
        if (err instanceof AuthError) { logout(err.message); return; }
        setState({ key: depsKey, error: errMessage(err) });
      },
    ).finally(() => { if (!ctrl.signal.aborted && global) setBusy(false); });
    return () => {
      ctrl.abort();
      if (global) setBusy(false);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [depsKey, global ? refreshKey : 0, nonce]);
  const fresh = state.key === depsKey;
  return { data: fresh ? state.data : undefined, error: fresh ? state.error : undefined, reload: () => setNonce(n => n + 1) };
}
