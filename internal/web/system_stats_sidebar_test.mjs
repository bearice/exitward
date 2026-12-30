// Headless regression test for Issue #27: Overview renders the server's
// SQL-aggregated egress_24h buckets and the System stats card, falls back to
// the flow sample when GET /api/v1/system/stats fails, and the sidebar
// collapse toggle flips .sidebar-collapsed and persists it to localStorage
// (run with `node internal/web/system_stats_sidebar_test.mjs`).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

// ------------------------------------------------------------ DOM stub
class Node {
  constructor() { this.parentNode = null; this.childNodes = []; }
  appendChild(c) { if (c.parentNode) c.remove(); c.parentNode = this; this.childNodes.push(c); return c; }
  remove() { const p = this.parentNode; if (!p) return; p.childNodes = p.childNodes.filter(x => x !== this); this.parentNode = null; }
  replaceChildren(...cs) { for (const c of [...this.childNodes]) c.remove(); for (const c of cs) this.appendChild(c instanceof Node ? c : new Text(String(c))); }
  replaceWith(n) { const p = this.parentNode; if (!p) return; const i = p.childNodes.indexOf(this); this.parentNode = null; if (n.parentNode) n.remove(); n.parentNode = p; p.childNodes.splice(i, 1, n); }
  get textContent() { return this.childNodes.map(c => c.textContent).join(''); }
  set textContent(v) { this.replaceChildren(new Text(String(v))); }
}
class Text extends Node { constructor(t) { super(); this.data = t; } get textContent() { return this.data; } set textContent(v) { this.data = String(v); } }
class Element extends Node {
  constructor(tag) {
    super();
    this.tagName = tag.toUpperCase();
    this.attrs = {};
    this.listeners = {};
    this.dataset = {};
    this.hidden = false;
    this.className = '';
    this.style = { setProperty() {} };
    const cls = new Set();
    this.classList = { add: c => cls.add(c), remove: c => cls.delete(c), toggle: (c, on) => ((on ?? !cls.has(c)) ? cls.add(c) : cls.delete(c)), contains: c => cls.has(c) };
    if (['INPUT', 'TEXTAREA'].includes(this.tagName)) { this.value = ''; this.checked = false; }
    if (['INPUT', 'TEXTAREA', 'BUTTON', 'SELECT'].includes(this.tagName)) this.disabled = false;
  }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'value' && (this.tagName === 'INPUT' || this.tagName === 'TEXTAREA')) this.value = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter(f => f !== fn); }
  dispatch(type, ev = {}) { const e = { preventDefault() {}, stopPropagation() {}, target: this, ...ev }; return Promise.all((this.listeners[type] || []).map(fn => fn(e))); }
  click() { return this.dispatch('click'); }
  focus() {} select() {} blur() {}
  matches() { return false; }
  querySelector() { return null; }
  get children() { return this.childNodes.filter(c => c instanceof Element); }
}
class OptionElement extends Element { get value() { return this.getAttribute('value') ?? this.textContent; } }
class SelectElement extends Element {
  constructor() { super('select'); this.selectedIndex = -1; }
  get options() { return walk(this).filter(e => e instanceof OptionElement); }
  get value() { const o = this.options; if (!o.length) return ''; const i = this.selectedIndex >= 0 ? this.selectedIndex : o.findIndex(x => x.getAttribute('selected') !== null); return (o[i] || o[0]).value; }
  set value(v) { this.selectedIndex = this.options.findIndex(o => o.value === String(v)); }
}
function walk(root, out = []) { for (const c of root.childNodes) if (c instanceof Element) { out.push(c); walk(c, out); } return out; }

const byId = new Map();
const document = {
  createElement: tag => tag === 'select' ? new SelectElement() : tag === 'option' ? new OptionElement('option') : new Element(tag),
  createTextNode: t => new Text(String(t)),
  createElementNS: (_ns, tag) => new Element(tag),
  querySelector: sel => {
    if (!sel.startsWith('#')) return null;
    if (!byId.has(sel)) byId.set(sel, new Element('div'));
    return byId.get(sel);
  },
  querySelectorAll: () => [],
  addEventListener() {},
  documentElement: { dataset: {} },
  title: '',
};
const storage = () => { const m = new Map(); return { getItem: k => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k) }; };

// ------------------------------------------------------------ fetch stub
const calls = [];
const handlers = []; // [match(method, path, query, body) -> response | undefined]
const json = (status, body) => ({ status, ok: status >= 200 && status < 300, statusText: String(status), json: async () => body });
async function fakeFetch(url, opts = {}) {
  const u = new URL(String(url));
  const method = opts.method || 'GET';
  const body = opts.body ? JSON.parse(opts.body) : null;
  const call = { method, path: u.pathname, query: Object.fromEntries(u.searchParams), body };
  calls.push(call);
  for (const hd of handlers) {
    const r = hd(call, opts.signal);
    if (r !== undefined) return r;
  }
  throw new Error(`unexpected fetch ${method} ${u.pathname}?${u.searchParams}`);
}

Object.assign(globalThis, {
  Node, Element, Text, document,
  localStorage: storage(), sessionStorage: storage(),
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  location: { hash: '', origin: 'http://console.test' },
  history: { replaceState(_, __, hash) { globalThis.location.hash = hash; } },
  setInterval: () => 0, clearInterval() {},
  window: { addEventListener() {}, scrollY: 0, scrollTo() {} },
  fetch: fakeFetch,
  __exitwardConsoleTest: {},
});

const here = dirname(fileURLToPath(import.meta.url));
// A previously collapsed sidebar is restored at boot.
globalThis.localStorage.setItem('exitward_sidebar_collapsed', '1');
vm.runInThisContext(readFileSync(join(here, 'app.js'), 'utf8'), { filename: 'app.js' });
const T = globalThis.__exitwardConsoleTest;
for (const k of ['viewOverview', 'egressCard', 'systemStatsCard', 'toggleSidebar', 'state']) assert.ok(T[k], `test hook missing ${k}`);
const { state } = T;
state.token = 'tok';
state.me = { capabilities: ['read'], features: {}, networks: ['net-a'] };
state.net = '';

const text = n => n.textContent;
const byIdIn = (root, id) => walk(root).find(e => e.getAttribute('id') === id);
const XSS = '<img src=x onerror="globalThis.__pwned=1">';

// ------------------------------------------------------------ sidebar
const shell = document.querySelector('#shell');
const toggle = document.querySelector('#sidebarToggle');
assert.ok(shell.classList.contains('sidebar-collapsed'), 'persisted collapsed state restored at boot');
assert.equal(toggle.getAttribute('aria-expanded'), 'false');
assert.match(toggle.getAttribute('title'), /Expand sidebar/);
await toggle.click();
assert.ok(!shell.classList.contains('sidebar-collapsed'), 'toggle expands');
assert.equal(localStorage.getItem('exitward_sidebar_collapsed'), '0');
assert.equal(toggle.getAttribute('aria-expanded'), 'true');
assert.match(toggle.getAttribute('title'), /Collapse sidebar/);
await toggle.click();
assert.ok(shell.classList.contains('sidebar-collapsed'), 'toggle collapses');
assert.equal(localStorage.getItem('exitward_sidebar_collapsed'), '1');
T.toggleSidebar();
assert.ok(!shell.classList.contains('sidebar-collapsed'));
assert.equal(localStorage.getItem('exitward_sidebar_collapsed'), '0');

// CSS: a 56px icon rail on desktop only; index.html nav items carry title
// tooltips and wrap their text in .nav-label.
const css = readFileSync(join(here, 'app.css'), 'utf8');
assert.match(css, /\.shell\.sidebar-collapsed\s*\{\s*grid-template-columns:\s*56px minmax\(0, 1fr\);\s*\}/);
const desktop = css.slice(css.indexOf('@media (min-width: 901px)'));
assert.ok(desktop.includes('.shell.sidebar-collapsed .nav-label'), 'labels hidden in collapsed rail (desktop media query)');
const html = readFileSync(join(here, 'index.html'), 'utf8');
const links = [...html.matchAll(/<a href="#\/(\w+)" data-route="\w+"([^>]*)>/g)];
assert.ok(links.length >= 9);
for (const [, route, attrs] of links) assert.match(attrs, /title="[^"]+"/, `nav item ${route} has a title tooltip`);
assert.ok(html.includes('id="sidebarToggle"'));

// ------------------------------------------------------------ overview
const hourMs = 3600000;
const base = Math.floor(Date.now() / hourMs) * hourMs;
const egress = Array.from({ length: 24 }, (_, i) => ({ hour: new Date(base - (23 - i) * hourMs).toISOString(), bytes_out: 0, bytes_in: 0, flow_count: 0 }));
egress[23] = { ...egress[23], bytes_out: 2048, bytes_in: 10, flow_count: 3 };
egress[20] = { ...egress[20], bytes_out: 1024, bytes_in: 5, flow_count: 2 };
const STATS = {
  server: { uptime_sec: 3 * 86400 + 4 * 3600, started_at: new Date(Date.now() - 3 * 86400000).toISOString(), go_version: 'go1.test',
    goroutines: 42, heap_alloc_bytes: 5 * 1048576, heap_inuse_bytes: 6 * 1048576, sys_bytes: 20 * 1048576, num_gc: 7 },
  database: { driver: 'sqlite' + XSS, size_bytes: 3 * 1048576, wal_bytes: 512 * 1024,
    counts: { hosts: 12, baselines: 345, open_reviews: 6, total_reviews: 9, flows: 6789, external_signals: 4 } },
  egress_24h: egress,
};
let statsResp = () => json(200, STATS);
handlers.push(call => {
  switch (call.path) {
    case '/api/v1/reviews': return json(200, { items: [] });
    case '/api/v1/hosts': return json(200, { hosts: [] });
    case '/api/v1/gateways': return json(200, { agents: [] });
    case '/api/v1/flows': return json(200, { flows: [{ id: 'f1', network_id: 'net-a', host_id: 'h', dst_ip: '203.0.113.1', bytes_out: 77, started_at: new Date().toISOString() }] });
    case '/api/v1/system/stats': return statsResp();
  }
  return undefined;
});

let view = await T.viewOverview({ signal: undefined });
const sc = calls.find(c => c.path === '/api/v1/system/stats');
assert.ok(sc, 'overview fetches /api/v1/system/stats');
let eg = byIdIn(view, 'egressCard');
assert.ok(eg, 'egress card rendered');
assert.match(text(eg), /3\.00 KB out · 5 flows in the last 24h/, 'caption uses real 24h totals');
assert.doesNotMatch(text(eg), /most recent flows/);
const spark = walk(eg).find(e => e.tagName === 'SVG');
assert.ok(spark, 'sparkline svg');
const line = walk(spark).find(e => e.getAttribute('class') === 'line');
assert.equal(line.getAttribute('d').split(/[ML]/).filter(Boolean).length, 24, 'sparkline plots 24 buckets');
const sys = byIdIn(view, 'sysStatsCard');
assert.ok(sys, 'system stats card rendered');
const st = text(sys);
assert.match(st, /3\.00 MB/, 'db size');
assert.match(st, /512 KB WAL/, 'wal size');
assert.match(st, /5\.00 MB heap/, 'heap');
assert.match(st, /20\.0 MB sys/, 'sys memory');
assert.match(st, /Goroutines42/, 'goroutines');
assert.match(st, /Uptime3d 4h/, 'uptime');
for (const [n, l] of [['12', 'Hosts'], ['345', 'Baselines'], ['6,789', 'Flows'], ['6', 'Open reviews']]) assert.ok(st.includes(n + l), `count ${l}`);
assert.ok(st.includes(XSS), 'driver string rendered as text');
assert.ok(!walk(view).some(e => ['IMG', 'SCRIPT'].includes(e.tagName)), 'no markup injected');
assert.equal(globalThis.__pwned, undefined);

// Network scope is forwarded.
state.net = 'net-a';
calls.length = 0;
await T.viewOverview({ signal: undefined });
assert.equal(calls.find(c => c.path === '/api/v1/system/stats').query.network_id, 'net-a');
state.net = '';

// WAL hidden when 0.
statsResp = () => json(200, { ...STATS, database: { ...STATS.database, driver: 'postgres', wal_bytes: 0 } });
view = await T.viewOverview({ signal: undefined });
assert.doesNotMatch(text(byIdIn(view, 'sysStatsCard')), /WAL/);

// Graceful fallback when the endpoint fails (e.g. older server).
statsResp = () => json(500, { error: 'boom' });
view = await T.viewOverview({ signal: undefined });
eg = byIdIn(view, 'egressCard');
assert.match(text(eg), /Estimated from the 1 most recent flows/);
assert.match(text(view), /System stats unavailable/);

// An auth failure still propagates (logout path).
statsResp = () => json(401, { error: 'unauthorized' });
await assert.rejects(T.viewOverview({ signal: undefined }), /401/);

console.log('system_stats_sidebar_test: ok');
