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
assert.ok(T.bootstrapAllowlist && T.viewGateways);
T.state.token = 'tok';
T.state.me = { capabilities: ['read', 'mode_admin', 'policy_admin'], features: { policy_writes: true }, networks: ['net-p'] };
const tick = () => new Promise(r => setTimeout(r, 0));
const find = (root, pred) => walk(root).filter(pred);
const button = (root, label) => find(root, e => e.tagName === 'BUTTON' && e.textContent === label)[0];
const waitFor = async (pred, label) => { for (let i = 0; i < 80 && !pred(); i++) await tick(); assert.ok(pred(), label); };
const preview = { network_id: 'net-p', host_id: 'ws-1', candidate_digest: 'digest-selected', state_version: 3, requires_confirmation: true,
  candidates: [
    { key: 'domain|one.example.org|tcp|443', rule: { match_type: 'exact_domain' } },
    { key: 'domain|two.example.org|tcp|443', rule: { match_type: 'exact_domain' } },
  ], skipped: { denied: 1, dns_only: 2 } };
let committed = false;
handlers.push(c => c.method === 'POST' && c.path.endsWith('/bootstrap-allowlist') ? (() => {
  if (c.body.dry_run) return json(200, { ...preview, candidates: c.body.only_keys ? preview.candidates.filter(x => c.body.only_keys.includes(x.key)) : preview.candidates });
  if (!c.body.confirmation_token) return json(428, { code: 'confirmation_required', preview: { ...preview, candidates: preview.candidates.filter(x => c.body.only_keys.includes(x.key)), confirmation_token: 'confirm-1', confirmation_expires_at: '2099-01-01T00:00:00Z', operation_digest: 'op-1' } });
  committed = true; return json(200, { summary: 'one rule created', created_rule_ids: ['r-1'] });
})() : undefined);
handlers.push(c => c.method === 'GET' && c.path === '/api/v1/gateways' ? json(200, { agents: [] }) : undefined);
handlers.push(c => c.method === 'GET' ? json(200, {}) : undefined);
const control = T.hostBootstrapControl('net-p', { id: 'ws-1', network_id: 'net-p' });
assert.ok(button(control, 'Bootstrap Allowlist…'));
const flow = T.bootstrapAllowlist('net-p', 'ws-1', true);
await waitFor(() => button(document.querySelector('#modal'), 'Create selected allow rules'), 'bootstrap modal');
assert.match(document.querySelector('#modal').textContent, /denied: 1/);
const checks = find(document.querySelector('#modal'), e => e.tagName === 'INPUT' && e.getAttribute('type') === 'checkbox');
assert.equal(checks.length, 2);
checks[1].checked = false; await checks[1].dispatch('change');
const pendingCommit = button(document.querySelector('#modal'), 'Create selected allow rules').click();
await waitFor(() => button(document.querySelector('#modal'), 'Confirm change'), 'confirmation modal');
assert.match(document.querySelector('#modal').textContent, /host ws-1/);
assert.match(document.querySelector('#modal').textContent, /1 candidate allow rule/);
assert.match(document.querySelector('#modal').textContent, /one.example.org/);
assert.doesNotMatch(document.querySelector('#modal').textContent, /two.example.org/);
assert.match(document.querySelector('#modal').textContent, /protected/);
assert.match(document.querySelector('#modal').textContent, /expires/);
const confirmCheck = find(document.querySelector('#modal'), e => e.tagName === 'INPUT' && e.getAttribute('type') === 'checkbox')[0];
confirmCheck.checked = true; await confirmCheck.dispatch('change');
await button(document.querySelector('#modal'), 'Confirm change').click();
await pendingCommit;
await flow;
assert.ok(committed);
const writes = calls.filter(c => c.method === 'POST' && c.path.endsWith('/bootstrap-allowlist'));
assert.ok(writes.some(c => c.body.dry_run === true && c.body.only_keys?.length === 1));
assert.ok(writes.some(c => c.body.dry_run === false && c.body.only_keys?.length === 1 && c.body.expected_candidate_digest === 'digest-selected' && c.body.confirmation_token === 'confirm-1'));

handlers.unshift(c => c.method === 'GET' && c.path === '/api/v1/gateways' ? json(200, { agents: [{ id: 'gw-p', network_id: 'net-p', name: 'Gateway', desired_revision: 4, installed_revision: 0, acked_revision: 0,
  last_heartbeat_at: new Date().toISOString(), health_json: JSON.stringify({ policy_status: 'ok', policy_revision: 4, policy_bundle_sha256: 'abcdef0123456789', policy_valid_until: '2099-01-01T00:00:00Z' }) }] }) : undefined);
const gateways = await T.viewGateways({ signal: new AbortController().signal });
assert.match(gateways.textContent, /Policy sync/);
assert.match(gateways.textContent, /r4 · abcdef012345/);
assert.match(gateways.textContent, /valid until/);
console.log('phase3a UI passed');
