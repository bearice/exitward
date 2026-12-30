// App root: token login gate → ConsoleProvider → Shell.
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { api, AuthError, errMessage, setAuthToken } from './api/client';
import { ConsoleProvider } from './components/ConsoleProvider';
import { Shell } from './components/Shell';
import type { Me } from './types/api';

const TOKEN_KEY = 'exitward_token';
export const storedToken = () => sessionStorage.getItem(TOKEN_KEY) || localStorage.getItem(TOKEN_KEY) || '';

type Phase = { kind: 'login'; error?: string } | { kind: 'loading' } | { kind: 'app'; me: Me | null };

export function App() {
  const [phase, setPhase] = useState<Phase>(() => (storedToken() ? { kind: 'loading' } : { kind: 'login' }));

  const logout = useCallback((msg?: string) => {
    setAuthToken('');
    sessionStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(TOKEN_KEY);
    setPhase({ kind: 'login', error: msg });
  }, []);

  const enter = useCallback(async () => {
    try {
      const me = await api<Me>('/api/v1/whoami');
      setPhase({ kind: 'app', me });
    } catch (err) {
      if (err instanceof AuthError) { logout(err.message); return; }
      setPhase({ kind: 'app', me: null }); // older server: read-only console
    }
  }, [logout]);

  useEffect(() => {
    const tok = storedToken();
    if (tok) { setAuthToken(tok); void enter(); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (phase.kind === 'login') return <Login error={phase.error} onToken={async (tok, remember) => {
    setAuthToken(tok);
    await api('/api/v1/gateways');
    (remember ? localStorage : sessionStorage).setItem(TOKEN_KEY, tok);
    await enter();
  }} onFail={() => setAuthToken('')} />;
  if (phase.kind === 'loading') return <div className="login"><div className="login-card"><p className="muted">Connecting…</p></div></div>;
  return (
    <ConsoleProvider me={phase.me} onLogout={logout}>
      <Shell />
    </ConsoleProvider>
  );
}

function Login({ error, onToken, onFail }: { error?: string; onToken: (tok: string, remember: boolean) => Promise<void>; onFail: () => void }) {
  const [tok, setTok] = useState('');
  const [remember, setRemember] = useState(false);
  const [err, setErr] = useState(error || '');
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const t = tok.trim();
    if (!t) return;
    setBusy(true);
    try {
      await onToken(t, remember);
    } catch (ex) {
      onFail();
      setErr(ex instanceof AuthError ? 'Invalid or expired token.' : errMessage(ex));
      setBusy(false);
    }
  };
  return (
    <section className="login">
      <form className="login-card" autoComplete="off" onSubmit={submit}>
        <div className="brand brand-lg"><span className="logo" /><span>Exitward</span></div>
        <p className="muted">Gateway egress observability console</p>
        <label className="field"><span>API token</span>
          <input type="password" aria-label="API token" placeholder="Bearer token (read scope or higher)" required autoFocus value={tok} onChange={e => setTok(e.target.value)} />
        </label>
        <label className="check"><input type="checkbox" checked={remember} onChange={e => setRemember(e.target.checked)} /> Remember on this device</label>
        {err ? <div className="form-error" role="alert">{err}</div> : null}
        <button className="btn btn-primary btn-block" type="submit" disabled={busy}>Connect</button>
        <p className="muted small">The token is sent only as an <code>Authorization</code> header to this server.</p>
      </form>
    </section>
  );
}
