// Headless regression test for the Console Delete Host flow and the
// review-drawer blank l4_proto round-trip (Issue #15; not embedded; run by
// TestConsoleHostDeleteUI via `node internal/web/host_delete_ui_test.mjs`).
//
// Loads app.js against a minimal DOM + fetch stub and drives: setParams /
// showReview / closeDrawer keeping an explicit blank l4_proto filter; the
// danger-styled Delete host… action (preview with exact impact counts, typed
// confirmation, DELETE with the single-use token, Inventory refresh); 409
// host_in_use at preview and stale 409 at delete; cancel; and capability
// gating.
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
for (const k of ['setParams', 'showReview', 'closeDrawer', 'hostInventoryControl', 'deleteHostFlow', 'state']) assert.ok(T[k], `test hook missing ${k}`);
const { state } = T;
state.token = 'tok';
state.me = { capabilities: ['read', 'triage', 'mode_admin'], features: { policy_writes: true }, networks: ['net-p'] };

const tick = () => new Promise(r => setTimeout(r, 0));
const find = (root, pred) => walk(root).filter(pred);
const modal = () => document.querySelector('#modal');
const toasts = () => document.querySelector('#toasts').textContent;
const button = (root, text) => find(root, e => e.tagName === 'BUTTON' && e.textContent === text)[0];
const waitFor = async (pred, what) => { for (let i = 0; i < 50 && !pred(); i++) await tick(); assert.ok(pred(), 'timed out waiting for ' + what); };

// ------------------------------------------------------------ blank l4_proto survives the review drawer
{
  handlers.length = 0;
  handlers.push(c => c.method === 'GET' && c.path === '/api/v1/reviews/r-1' ? json(404, { error: 'not found' }) : undefined);
  handlers.push(c => c.method === 'GET' ? json(200, {}) : undefined);
  state.route = 'reviews';
  state.params = { status: 'open', l4_proto: '', dst_port: '0' };
  await T.showReview('r-1');
  assert.equal(state.params.review, 'r-1');
  assert.equal(state.params.l4_proto, '', 'opening the drawer keeps the explicit blank l4_proto');
  assert.match(location.hash, /[?&]l4_proto=(&|$)/, 'hash keeps l4_proto= while the drawer is open');
  T.closeDrawer();
  assert.ok(!('review' in state.params), 'closing the drawer drops review');
  assert.equal(state.params.l4_proto, '', 'closing the drawer keeps the explicit blank l4_proto');
  assert.equal(location.hash, '#/reviews?status=open&l4_proto=&dst_port=0');
  // Other blank params are still dropped; an absent l4_proto stays absent.
  T.setParams({ q: '' });
  assert.ok(!('q' in state.params));
  state.params = { status: 'open' };
  T.setParams({ review: 'r-2' });
  T.setParams({ review: '' });
  assert.ok(!('l4_proto' in state.params), 'absent l4_proto (any) never becomes blank');
  assert.equal(location.hash, '#/reviews?status=open');
}

// ------------------------------------------------------------ Delete host… action
const HOST = { id: 'mac-020000000001', network_id: 'net-p', display_name: 'Device 02:00:00:00:00:01', role: 'unknown', updated_at: '2026-12-01T10:00:00.123456Z' };
const STATIC = { id: 'srv-1', network_id: 'net-p', display_name: 'Server', role: 'server', updated_at: '2026-12-01T09:00:00Z' };
const IMPACT = { open_bindings: 2, total_bindings: 5, mac_aliases: 1, cidr_bindings: 0, baselines: 7, open_reviews: 3, total_reviews: 4,
  flows: 11, dns_observations: 13, external_signals: 2, merge_tombstones: 1, active_policy_rules: 0, active_signal_suppressions: 0, active_flow_exemptions: 0 };
const PREVIEW = { network_id: 'net-p', operation: 'delete_host', operation_digest: 'd1', state_version: 9, policy_changed: true, affected_hosts: [], protected_hosts: [],
  requires_confirmation: true, confirmation_token: 'tok-delete-1', confirmation_expires_at: '2099-01-01T00:00:00Z', summary: 'delete host mac-020000000001', delete_impact: IMPACT };
function hostHandlers({ preview = () => json(200, PREVIEW), del = () => json(200, { operation: 'delete_host', host_id: HOST.id, summary: 'delete host ' + HOST.id, delete: { host_deleted: true } }) } = {}) {
  handlers.length = 0;
  handlers.push(c => c.method === 'GET' && c.path === '/api/v1/hosts/net-p/' + HOST.id ? json(200, { host: HOST }) : undefined);
  handlers.push(c => c.method === 'GET' && c.path === '/api/v1/hosts/net-p/srv-1' ? json(200, { host: STATIC }) : undefined);
  handlers.push(c => c.method === 'POST' && c.path === '/api/v1/policies/preview' ? preview(c) : undefined);
  handlers.push(c => c.method === 'DELETE' && c.path === '/api/v1/hosts/net-p/' + HOST.id ? del(c) : undefined);
  handlers.push(c => c.method === 'GET' && c.path === '/api/v1/hosts' ? json(200, { hosts: [] }) : undefined);
  handlers.push(c => c.method === 'GET' ? json(200, {}) : undefined);
}
state.route = 'hosts';
state.params = {};

// Capability gating + danger styling on observed and static hosts.
{
  const ctrl = new AbortController();
  for (const hst of [HOST, STATIC]) {
    const sec = T.hostInventoryControl('net-p', hst, ctrl);
    const del = button(sec, 'Delete host…');
    assert.ok(del, 'Delete host… rendered for ' + hst.id);
    assert.match(del.className, /btn-danger/);
  }
  const saved = state.me;
  state.me = { ...saved, capabilities: ['read', 'triage'] };
  assert.equal(T.hostInventoryControl('net-p', HOST, ctrl), null, 'hidden without mode_admin');
  state.me = saved;
}

// Happy path: preview -> typed confirmation -> DELETE with token -> refresh.
{
  hostHandlers();
  calls.length = 0;
  const ctrl = new AbortController();
  const sec = T.hostInventoryControl('net-p', HOST, ctrl);
  const done = button(sec, 'Delete host…').click();
  await waitFor(() => /Delete host mac-020000000001\?/.test(modal().textContent), 'delete confirmation modal');
  const pv = calls.find(c => c.path === '/api/v1/policies/preview');
  assert.deepEqual(pv.body, { operation: 'delete_host', network_id: 'net-p', delete: { host_id: HOST.id, expected_updated_at: HOST.updated_at }, reason: 'console host delete' });
  const rows = find(modal(), e => e.dataset.k);
  assert.deepEqual(Object.fromEntries(rows.map(r => [r.dataset.k, r.textContent.trim().split(' ')[0]])), {
    total_bindings: '5', open_bindings: '2', mac_aliases: '1', cidr_bindings: '0', baselines: '7', total_reviews: '4', open_reviews: '3',
    flows: '11', dns_observations: '13', external_signals: '2', merge_tombstones: '1' });
  const go = button(modal(), 'Delete host permanently');
  assert.equal(go.disabled, true, 'disabled until the id is typed');
  const typed = find(modal(), e => e.tagName === 'INPUT')[0];
  typed.value = 'mac-02000000000';
  await typed.dispatch('input');
  assert.equal(go.disabled, true, 'a wrong id keeps it disabled');
  typed.value = HOST.id;
  await typed.dispatch('input');
  assert.equal(go.disabled, false);
  assert.ok(!calls.some(c => c.method === 'DELETE'), 'nothing deleted before confirming');
  await go.click();
  await done;
  await waitFor(() => calls.some(c => c.method === 'DELETE'), 'DELETE call');
  const del = calls.find(c => c.method === 'DELETE');
  assert.deepEqual(del.body, { expected_updated_at: HOST.updated_at, reason: 'console host delete', confirmation_token: 'tok-delete-1' });
  await waitFor(() => /Host deleted/.test(toasts()), 'success toast');
  await waitFor(() => calls.some(c => c.method === 'GET' && c.path === '/api/v1/hosts'), 'Inventory refresh');
}

// 409 host_in_use at preview: clear message, no modal, nothing deleted.
{
  hostHandlers({ preview: () => json(409, { error: 'host is still referenced by active host-scoped policy: host mac-020000000001 has 1 active policy rule(s), 0 active signal suppression(s) and 2 active flow exemption(s) scoped to it; revoke them first', code: 'host_in_use' }) });
  calls.length = 0;
  document.querySelector('#toasts').replaceChildren();
  modal().replaceChildren();
  const res = await T.deleteHostFlow('net-p', HOST.id, new AbortController());
  assert.equal(res, null);
  assert.match(toasts(), /HTTP 409: .*1 active policy rule\(s\).*2 active flow exemption\(s\).* — revoke or disable them first/);
  assert.ok(!/Delete host mac/.test(modal().textContent), 'no confirmation modal on conflict');
  assert.ok(!calls.some(c => c.method === 'DELETE'));
}

// Cancel: nothing deleted.
{
  hostHandlers();
  calls.length = 0;
  const p = T.deleteHostFlow('net-p', HOST.id, new AbortController());
  await waitFor(() => button(modal(), 'Cancel'), 'modal');
  await button(modal(), 'Cancel').click();
  assert.equal(await p, null);
  assert.ok(!calls.some(c => c.method === 'DELETE'));
}

// Stale 409 at DELETE: reload hint, no success toast.
{
  hostHandlers({ del: () => json(409, { error: 'host was modified since it was read; reload and retry', code: 'stale_host' }) });
  calls.length = 0;
  document.querySelector('#toasts').replaceChildren();
  const p = T.deleteHostFlow('net-p', HOST.id, new AbortController());
  await waitFor(() => button(modal(), 'Delete host permanently'), 'modal');
  const typed = find(modal(), e => e.tagName === 'INPUT')[0];
  typed.value = HOST.id;
  await typed.dispatch('input');
  await button(modal(), 'Delete host permanently').click();
  assert.equal(await p, null);
  assert.match(toasts(), /HTTP 409: host was modified.* — reload and retry/);
  assert.ok(!/Host deleted/.test(toasts()));
}

console.log('host delete ui: ok');
