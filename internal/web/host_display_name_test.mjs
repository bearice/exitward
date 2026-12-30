// Headless regression test for Issue #22: Console views label hosts by
// display_name instead of the raw host_id (not embedded; run with
// `node internal/web/host_display_name_test.mjs`).
//
// Loads app.js against a minimal DOM + fetch stub and checks the host name
// cache (recordHosts / ensureHostNames / hostLabel), the primary/secondary
// host cell, the Reviews / Flows / scope tables, operation modal copy, and
// that a hostile display_name is only ever rendered as text.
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
vm.runInThisContext(readFileSync(join(here, 'app.js'), 'utf8'), { filename: 'app.js' });
const T = globalThis.__exitwardConsoleTest;
for (const k of ['recordHosts', 'ensureHostNames', 'hostLabel', 'hostText', 'hostPrimarySecondary', 'scopeCell', 'reviewTable', 'flowTable',
  'impactList', 'confirmMerge', 'confirmProtected', 'viewReviews', 'viewPolicies', 'suppressSIDModal', 'state']) assert.ok(T[k], `test hook missing ${k}`);
const { state } = T;
state.token = 'tok';
state.me = { capabilities: ['read', 'triage', 'policy_admin'], features: { policy_writes: true }, networks: ['net-k'] };

const tick = () => new Promise(r => setTimeout(r, 0));
const find = (root, pred) => walk(root).filter(pred);
const byClass = (root, cls) => find(root, e => e.className.split(/\s+/).includes(cls));
const modal = () => document.querySelector('#modal');
const occurrences = (hay, needle) => hay.split(needle).length - 1;

const K8S = { id: 'k8s-monitoring-grafana-649159126b0d', network_id: 'net-k', display_name: 'monitoring/grafana' };
const SAME = { id: 'nas-01', network_id: 'net-k', display_name: 'nas-01' };
const XSS_NAME = '<img src=x onerror="globalThis.__pwned=1"><script>globalThis.__pwned=1</script>';
const EVIL = { id: 'evil-1', network_id: 'net-k', display_name: XSS_NAME };
const BLANK = { id: 'blank-1', network_id: 'net-k', display_name: '   ' };
const OTHER_NET = { id: 'k8s-monitoring-grafana-649159126b0d', network_id: 'net-x', display_name: 'other/grafana' };

// No element anywhere was ever populated through innerHTML / markup parsing.
const assertTextOnly = (root, what) => {
  for (const e of [root, ...walk(root)]) {
    assert.ok(!Object.prototype.hasOwnProperty.call(e, 'innerHTML'), `${what}: innerHTML assigned on <${e.tagName}>`);
    assert.ok(!['IMG', 'SCRIPT'].includes(e.tagName), `${what}: markup injected as <${e.tagName}>`);
  }
};

// ------------------------------------------------------------ cache + labels
{
  T.recordHosts([K8S, SAME, EVIL, BLANK, OTHER_NET, null, { network_id: 'net-k' }]);
  assert.equal(T.hostLabel('net-k', K8S.id), 'monitoring/grafana');
  assert.equal(T.hostLabel('net-x', K8S.id), 'other/grafana', 'names are keyed per network');
  assert.equal(T.hostLabel('net-k', SAME.id), 'nas-01');
  assert.equal(T.hostLabel('net-k', BLANK.id), 'blank-1', 'blank display_name falls back to host_id');
  assert.equal(T.hostLabel('net-k', 'ghost-9'), 'ghost-9', 'unknown host falls back to host_id');
  assert.equal(T.hostLabel('net-missing', K8S.id), K8S.id, 'unknown network falls back to host_id');
  assert.equal(T.hostText('net-k', K8S.id), `monitoring/grafana (${K8S.id})`);
  assert.equal(T.hostText('net-k', SAME.id), 'nas-01', 'no duplicated id when display_name === id');
  assert.equal(T.hostText('net-k', 'ghost-9'), 'ghost-9');
}

// ------------------------------------------------------------ primary / secondary cell
{
  const cell = T.hostPrimarySecondary('net-k', K8S.id, { extra: 'net-k' });
  const [primary] = byClass(cell, 'primary');
  assert.equal(primary.textContent, 'monitoring/grafana', 'K8s host shows display_name as primary text');
  assert.equal(primary.getAttribute('title'), K8S.id, 'host_id preserved in title');
  const ids = byClass(cell, 'host-id');
  assert.equal(ids.length, 1);
  assert.equal(ids[0].textContent, K8S.id, 'host_id preserved as secondary text');
  assert.ok(ids[0].className.includes('mono'));
  assert.ok(cell.textContent.includes('net-k'));

  const same = T.hostPrimarySecondary('net-k', SAME.id);
  assert.equal(byClass(same, 'primary')[0].textContent, 'nas-01');
  assert.equal(byClass(same, 'host-id').length, 0, 'no secondary id when display_name === host_id');
  assert.equal(occurrences(same.textContent, 'nas-01'), 1, 'string not duplicated');

  const unknown = T.hostPrimarySecondary('net-k', 'ghost-9');
  assert.equal(byClass(unknown, 'primary')[0].textContent, 'ghost-9', 'unknown host falls back to host_id');
  assert.equal(byClass(unknown, 'host-id').length, 0);
  assert.equal(occurrences(unknown.textContent, 'ghost-9'), 1);

  const linked = T.hostPrimarySecondary('net-k', K8S.id, { href: '#/hosts?host=x' });
  const a = find(linked, e => e.tagName === 'A')[0];
  assert.equal(a.textContent, 'monitoring/grafana');
  assert.equal(a.getAttribute('href'), '#/hosts?host=x');
}

// ------------------------------------------------------------ XSS: display_name is text only
{
  delete globalThis.__pwned;
  const cell = T.hostPrimarySecondary('net-k', EVIL.id);
  assert.equal(byClass(cell, 'primary')[0].textContent, XSS_NAME, 'payload rendered verbatim as text');
  assert.ok(byClass(cell, 'primary')[0].childNodes.every(c => c instanceof Text), 'primary holds a text node only');
  assertTextOnly(cell, 'host cell');
  const scope = T.scopeCell({ scope_type: 'host', scope_id: EVIL.id, network_id: 'net-k' });
  assert.ok(scope.textContent.includes(XSS_NAME));
  assertTextOnly(scope, 'scope cell');
  assert.equal(globalThis.__pwned, undefined, 'payload never executed');
  // The source never routes host data through innerHTML.
  const src = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'app.js'), 'utf8');
  for (const fn of ['hostPrimarySecondary', 'scopeCell', 'hostLabel', 'hostText', 'recordHosts']) {
    const body = src.slice(src.indexOf(`function ${fn}(`), src.indexOf(`function ${fn}(`) + 1200);
    assert.ok(!/innerHTML|insertAdjacentHTML|outerHTML/.test(body.split('\n  }\n')[0]), `${fn} must not use HTML sinks`);
  }
}

// ------------------------------------------------------------ Reviews / Flows tables
{
  const rev = { id: 'r-1', risk_score: 50, target: 'example.com', target_type: 'domain', l4_proto: 'tcp', dst_port: 443,
    host_id: K8S.id, network_id: 'net-k', trigger_reasons: ['first_seen'], status: 'new', occurrence_count: 1, updated_at: '2026-12-01T00:00:00Z' };
  const unknownRev = { ...rev, id: 'r-2', host_id: 'ghost-9' };
  const table = T.reviewTable([rev, unknownRev]);
  const cells = byClass(table, 'host-cell');
  assert.equal(cells.length, 2);
  assert.equal(byClass(cells[0], 'primary')[0].textContent, 'monitoring/grafana');
  assert.equal(byClass(cells[0], 'host-id')[0].textContent, K8S.id);
  assert.equal(byClass(cells[1], 'primary')[0].textContent, 'ghost-9');
  assert.equal(byClass(cells[1], 'host-id').length, 0);

  const flow = { id: 'f-1', started_at: '2026-12-01T00:00:00Z', host_id: K8S.id, network_id: 'net-k', sni: 'example.com',
    src_ip: '10.0.0.2', src_port: 5555, dst_ip: '1.1.1.1', dst_port: 443, l4_proto: 'tcp', bytes_out: 1, bytes_in: 1, duration_sec: 1, state: 'closed' };
  const ft = T.flowTable([flow, { ...flow, id: 'f-2', host_id: '' }]);
  const fcell = byClass(ft, 'host-cell')[0];
  const link = find(fcell, e => e.tagName === 'A')[0];
  assert.equal(link.textContent, 'monitoring/grafana');
  assert.match(link.getAttribute('href'), /k8s-monitoring-grafana-649159126b0d/, 'link still targets the host id');
  assert.equal(byClass(fcell, 'host-id')[0].textContent, K8S.id);
  assert.ok(ft.textContent.includes('—'), 'flow without host renders a dash');
}

// ------------------------------------------------------------ scope cells
{
  const host = T.scopeCell({ scope_type: 'host', scope_id: K8S.id, network_id: 'net-k' });
  assert.ok(host.textContent.includes('monitoring/grafana @ net-k'));
  assert.equal(byClass(host, 'host-id')[0].textContent, K8S.id);
  const same = T.scopeCell({ scope_type: 'host', scope_id: SAME.id, network_id: 'net-k' });
  assert.equal(occurrences(same.textContent, 'nas-01'), 1);
  const role = T.scopeCell({ scope_type: 'role', scope_id: 'monitoring/grafana', network_id: 'net-k' });
  assert.equal(byClass(role, 'host-id').length, 0, 'non-host scopes are never relabelled');
  assert.ok(role.textContent.includes('monitoring/grafana @ net-k'));
  const net = T.scopeCell({ scope_type: 'network', scope_id: '', network_id: 'net-k' });
  assert.ok(net.textContent.includes('— @ net-k'));
}

// ------------------------------------------------------------ operation modals
{
  const pv = { network_id: 'net-k', operation: 'merge_host', state_version: 3, moved_rules: 2, protected_hosts: [SAME.id], affected_hosts: [{ host_id: K8S.id }] };
  const p = T.confirmMerge(pv, K8S.id, SAME.id);
  const text = modal().textContent;
  assert.ok(text.includes(`Merge monitoring/grafana (${K8S.id}) into nas-01?`), text);
  assert.ok(text.includes('move onto nas-01.'));
  assert.ok(byClass(modal(), 'impact-row')[0].textContent.includes('monitoring/grafana'));
  find(modal(), e => e.tagName === 'BUTTON' && e.textContent === 'Cancel')[0].click();
  assert.equal(await p, false);

  const pp = T.confirmProtected({ network_id: 'net-k', operation: 'upsert_rule', state_version: 1, protected_hosts: [K8S.id, 'ghost-9'], affected_hosts: [] });
  assert.ok(modal().textContent.includes(`protected host(s): monitoring/grafana (${K8S.id}), ghost-9.`), modal().textContent);
  find(modal(), e => e.tagName === 'BUTTON' && e.textContent === 'Cancel')[0]?.click();
  T.state.modalDone?.(false);
  await pp;

  const it = { id: 'r-1', host_id: K8S.id, network_id: 'net-k', target: 'example.com', target_type: 'domain', status: 'new' };
  const ps = T.suppressSIDModal(it, { role: 'server' }, { source: 'suricata', sid: 1, ip: '1.1.1.1' });
  const opt = find(modal(), e => e.tagName === 'OPTION' && e.getAttribute('value') === 'host')[0];
  assert.equal(opt.textContent, `Host monitoring/grafana (${K8S.id})`);
  T.state.modalDone?.(null);
  await ps;
}

// ------------------------------------------------------------ ensureHostNames
{
  const fresh = new Map();
  state.hostNames = fresh;
  state.hostNamesAt = 0;
  handlers.length = 0;
  handlers.push(c => c.method === 'GET' && c.path === '/api/v1/hosts' ? json(200, { hosts: [K8S] }) : undefined);
  calls.length = 0;
  await Promise.all([T.ensureHostNames(), T.ensureHostNames()]);
  await T.ensureHostNames();
  assert.equal(calls.filter(c => c.path === '/api/v1/hosts').length, 1, 'fetched once per refresh cycle (shared in-flight request)');
  assert.equal(calls[0].query.limit, '200');
  assert.equal(T.hostLabel('net-k', K8S.id), 'monitoring/grafana');

  // Errors are swallowed and the cache stays usable / retryable.
  state.hostNamesAt = 0;
  handlers.length = 0;
  handlers.push(c => c.method === 'GET' && c.path === '/api/v1/hosts' ? json(500, { error: 'boom' }) : undefined);
  await T.ensureHostNames();
  assert.equal(state.hostNamesAt, 0, 'failed load does not mark the cycle complete');
  assert.equal(T.hostLabel('net-k', K8S.id), 'monitoring/grafana', 'previous names survive a failed refresh');
}

// ------------------------------------------------------------ viewReviews lazily loads names
{
  state.hostNames = new Map();
  state.hostNamesAt = 0;
  state.net = '';
  handlers.length = 0;
  handlers.push(c => c.method === 'GET' && c.path === '/api/v1/hosts' ? json(200, { hosts: [K8S] }) : undefined);
  handlers.push(c => c.method === 'GET' && c.path === '/api/v1/reviews' ? json(200, { items: [{ id: 'r-1', risk_score: 50, target: 'example.com',
    target_type: 'domain', l4_proto: 'tcp', dst_port: 443, host_id: K8S.id, network_id: 'net-k', trigger_reasons: [], status: 'new', occurrence_count: 1,
    updated_at: '2026-12-01T00:00:00Z' }], total: 1 }) : undefined);
  handlers.push(c => c.method === 'GET' ? json(200, {}) : undefined);
  calls.length = 0;
  state.route = 'reviews';
  state.params = { status: 'open' };
  const out = await T.viewReviews({ signal: new AbortController().signal, params: { status: 'open' }, alive: () => true });
  assert.ok(calls.some(c => c.path === '/api/v1/hosts'), 'Reviews view fetches host names');
  const root = h => (h instanceof Node ? h : { childNodes: [].concat(h || []) });
  const all = walk(root(out));
  const cell = all.find(e => e.className.split(/\s+/).includes('host-cell'));
  assert.ok(cell, 'host cell rendered in Reviews view');
  assert.equal(byClass(cell, 'primary')[0].textContent, 'monitoring/grafana');
  await tick();
}

console.log('host display name ui: ok');
