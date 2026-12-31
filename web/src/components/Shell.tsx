// Console chrome: collapsible sidebar (56px icon rail on desktop, slide-over
// drawer on mobile), top bar (network scope, refresh, live, theme, sign
// out), keyboard shortcuts and the active page.
import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useConsole } from '../hooks/useConsole';
import { fmtRel } from '../lib/format';
import { buildHash, ROUTE_TITLES } from '../lib/route';
import { REFRESH_MS } from '../lib/constants';
import type { Health } from '../types/api';
import { StatusDot } from './ui';
import { OverviewPage } from '../pages/Overview';
import { ReviewsPage } from '../pages/Reviews';
import { HostsPage } from '../pages/Hosts';
import { FlowsPage } from '../pages/Flows';
import { GatewaysPage } from '../pages/Gateways';
import { PoliciesPage } from '../pages/Policies';
import { SuppressionsPage } from '../pages/Suppressions';
import { TriagePage } from '../pages/Triage';
import { AuditPage } from '../pages/Audit';

const PAGES: Record<string, () => ReactNode> = {
  overview: () => <OverviewPage />,
  reviews: () => <ReviewsPage />,
  hosts: () => <HostsPage />,
  flows: () => <FlowsPage />,
  gateways: () => <GatewaysPage />,
  acl: () => <PoliciesPage />,
  policies: () => <PoliciesPage />,
  suppressions: () => <SuppressionsPage />,
  triage: () => <TriagePage />,
  audit: () => <AuditPage />,
};

const NAV: ([string, string, string] | 'sep')[] = [
  ['overview', 'Overview', 'ico-grid'], ['reviews', 'Review Inbox', 'ico-inbox'], ['hosts', 'Hosts', 'ico-host'],
  ['flows', 'Flows', 'ico-flow'], ['gateways', 'Gateways', 'ico-gw'], 'sep',
  ['acl', 'ACL', 'ico-shield'], ['suppressions', 'Suppressions', 'ico-mute'], ['triage', 'Triage Rules', 'ico-shield'], ['audit', 'Audit Log', 'ico-log'],
];
const KEY_ROUTES: Record<string, string> = { '1': 'overview', '2': 'reviews', '3': 'hosts', '4': 'flows', '5': 'gateways', '6': 'acl', '7': 'audit' };
export const SIDEBAR_KEY = 'exitward_sidebar_collapsed';

function applyTheme(t: string) {
  document.documentElement.dataset.theme = t;
  localStorage.setItem('exitward_theme', t);
}
export function initialTheme() {
  return localStorage.getItem('exitward_theme') || (typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
}

export function Shell() {
  const c = useConsole();
  const { route, net, setNet, networks, refresh, refreshMeta, logout, pendingCount, lastUpdated, busy, navigate } = c;
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem(SIDEBAR_KEY) === '1');
  const [navOpen, setNavOpen] = useState(false);
  const [live, setLive] = useState(() => localStorage.getItem('exitward_live') === '1');
  const [health, setHealth] = useState<Health | null | 'down'>(null);
  const [, tick] = useState(0);

  const toggleSidebar = useCallback(() => setCollapsed(v => {
    localStorage.setItem(SIDEBAR_KEY, v ? '0' : '1');
    return !v;
  }), []);

  useEffect(() => {
    applyTheme(initialTheme());
    refreshMeta();
    void fetch('/api/v1/health').then(r => r.json() as Promise<Health>).then(setHealth, () => setHealth('down'));
    const t = window.setInterval(() => tick(n => n + 1), 15000);
    return () => window.clearInterval(t);
  }, [refreshMeta]);

  useEffect(() => {
    const title = ROUTE_TITLES[route] || 'Overview';
    document.title = title + ' · Exitward';
    setNavOpen(false);
  }, [route]);

  // Auto-refresh (Live): silent re-render every 30s; never clobbers typing.
  useEffect(() => {
    localStorage.setItem('exitward_live', live ? '1' : '0');
    if (!live) return;
    const t = window.setInterval(() => {
      if (document.hidden) return;
      const ae = document.activeElement;
      const view = document.getElementById('view');
      if (ae && view && view.contains(ae) && ae.matches('input, select')) return;
      refresh();
      refreshMeta();
    }, REFRESH_MS);
    return () => window.clearInterval(t);
  }, [live, refresh, refreshMeta]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      const typing = !!t && typeof t.matches === 'function' && t.matches('input, select, textarea');
      if (typing || e.metaKey || e.ctrlKey || e.altKey || e.key === 'Escape') return;
      if (document.querySelector('.modal:not([hidden])')) return;
      if (e.key === '/') {
        const s = document.getElementById('viewSearch') as HTMLInputElement | null;
        if (s) { e.preventDefault(); s.focus(); s.select(); }
      } else if (e.key === 'r') { refresh(); refreshMeta(); }
      else if (e.key === '[') toggleSidebar();
      else if (KEY_ROUTES[e.key]) navigate(KEY_ROUTES[e.key]);
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [refresh, refreshMeta, toggleSidebar, navigate]);

  const page = PAGES[route] || PAGES.overview;
  const h = health && health !== 'down' ? health : null;
  const sideLabel = collapsed ? 'Expand sidebar' : 'Collapse sidebar';
  return (
    <div className={'shell' + (collapsed ? ' sidebar-collapsed' : '') + (navOpen ? ' nav-open' : '')} data-testid="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="logo" />
          <span className="brand-name">Exitward</span>
          {h && h.version ? <span className="phase" id="appVersion" title="Exitward server version">{'v' + h.version}</span> : null}
          <button className="icon-btn sidebar-toggle" type="button" title={sideLabel + ' ([)'} aria-label={sideLabel} aria-expanded={!collapsed} onClick={toggleSidebar}>
            {collapsed ? '»' : '«'}
          </button>
        </div>
        <nav id="nav">
          {NAV.map((n, i) => n === 'sep' ? <div key={'sep' + i} className="nav-sep"><span className="nav-label">Governance</span></div> : (
            <a key={n[0]} href={buildHash(n[0])} data-route={n[0]} title={n[1]} className={route === n[0] ? 'active' : undefined} aria-current={route === n[0] ? 'page' : undefined}>
              <i className={'ico ' + n[2]} /><span className="nav-label">{n[1]}</span>
              {n[0] === 'reviews' && pendingCount ? <span className="count" id="navPending">{pendingCount > 999 ? '999+' : String(pendingCount)}</span> : null}
            </a>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div id="serverInfo" className="muted small">
            {health === 'down' ? 'Server unreachable' : h ? (
              <><StatusDot color={h.status === 'ok' ? 'var(--ok)' : 'var(--crit)'} style={{ display: 'inline-block', width: '7px', height: '7px', marginRight: '8px' }} />{`Server ${h.status} · ${h.driver}`}</>
            ) : null}
          </div>
        </div>
      </aside>
      <div className="nav-scrim" onClick={() => setNavOpen(false)} />
      <div className="main">
        <header className="topbar">
          <button className="icon-btn only-mobile" title="Menu" aria-label="Menu" onClick={() => setNavOpen(o => !o)}>☰</button>
          <h1 id="pageTitle">{ROUTE_TITLES[route] || 'Overview'}</h1>
          <div className="topbar-actions">
            <select id="netFilter" title="Network scope" aria-label="Network scope" value={net} onChange={e => setNet(e.target.value)}>
              <option value="">All networks</option>
              {[...new Set([...networks, ...(net ? [net] : [])])].sort().map(n => <option key={n} value={n}>{n}</option>)}
            </select>
            <button className={'icon-btn' + (busy ? ' spinning' : '')} id="refreshBtn" title="Refresh (r)" aria-label="Refresh" onClick={() => { refresh(); refreshMeta(); }}>⟳</button>
            <label className="toggle" title="Auto-refresh every 30s"><input type="checkbox" checked={live} onChange={e => setLive(e.target.checked)} /><span>Live</span></label>
            <span className="muted small" id="lastUpdated">{lastUpdated ? 'Updated ' + fmtRel(new Date(lastUpdated).toISOString()) : ''}</span>
            <button className="icon-btn" title="Toggle theme" aria-label="Toggle theme" onClick={() => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark')}>◐</button>
            <button className="btn btn-ghost" onClick={() => logout()}>Sign out</button>
          </div>
        </header>
        <main id="view" className="view" key={route + ':' + net}>{page()}</main>
      </div>
    </div>
  );
}
