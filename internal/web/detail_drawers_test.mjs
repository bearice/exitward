// Headless regression test for Issue #23: click-to-view detail drawers on
// every Console table (not embedded; run with
// `node internal/web/detail_drawers_test.mjs`).
//
// Loads app.js against a minimal DOM + fetch stub, clicks rows in Flows (full
// and host-detail compact), Host Baselines, Policies, Signal Suppressions,
// Flow Exemptions, Gateways and the Audit Log, and checks the drawer shows
// full untruncated values, host display names, and renders XSS payloads as
// text only. Also checks row controls stop propagation.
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
Node.prototype.append = function (...cs) { for (const c of cs) this.appendChild(c instanceof Node ? c : new Text(String(c))); };
const T = globalThis.__exitwardConsoleTest;
for (const k of ['showRecordDrawer', 'flowTable', 'hostBaselines', 'viewPolicies', 'viewSuppressions', 'exemptionsCard', 'viewGateways', 'viewAudit',
  'recordHosts', 'closeDrawer', 'fromInteractive', 'state']) assert.ok(T[k], `test hook missing ${k}`);
const { state } = T;
state.token = 'tok';
state.me = { capabilities: ['read', 'triage', 'policy_admin', 'mode_admin'], features: { policy_writes: true }, networks: ['net-k'] };
state.net = '';

const find = (root, pred) => walk(root).filter(pred);
const drawer = () => document.querySelector('#drawer');
// Text the user sees, including the JSON viewer (stub keeps its escaped markup in innerHTML).
const unescape = html => html.replace(/<[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const drawerText = () => [document.querySelector('#drawerTitle'), document.querySelector('#drawerBody')]
  .map(r => r.textContent + '\n' + walk(r).filter(e => e.tagName === 'PRE').map(e => unescape(e.innerHTML || '')).join('\n')).join('\n');
const XSS = '<img src=x onerror="globalThis.__pwned=1"><script>globalThis.__pwned=1</script>';
const LONG = 'very-long-segment-'.repeat(30) + 'end.example.com';
const K8S = { id: 'k8s-monitoring-grafana-649159126b0d', network_id: 'net-k', display_name: 'monitoring/grafana' };
T.recordHosts([K8S], { complete: true });

const asRoot = x => (x instanceof Node ? x : { childNodes: [].concat(x || []) });
const rowsOf = root => find(asRoot(root), e => e.tagName === 'TR' && (e.listeners.click || []).length);
async function openRow(root, i = 0) {
  const rows = rowsOf(root);
  assert.ok(rows.length > i, 'clickable row present');
  drawer().hidden = true;
  await rows[i].click();
  assert.equal(drawer().hidden, false, 'row click opens the drawer');
  return rows[i];
}
// Text only: no element was built from markup, and the JSON viewer escaped.
function assertSafe(what) {
  for (const root of [document.querySelector('#drawerTitle'), document.querySelector('#drawerBody')]) {
    for (const e of walk(root)) {
      assert.ok(!['IMG', 'SCRIPT'].includes(e.tagName), `${what}: markup injected as <${e.tagName}>`);
      if (Object.prototype.hasOwnProperty.call(e, 'innerHTML')) {
        assert.equal(e.tagName, 'PRE', `${what}: innerHTML only allowed on the escaped JSON viewer`);
        assert.ok(!/<img|<script/i.test(e.innerHTML), `${what}: JSON viewer did not escape`);
      }
    }
  }
  assert.equal(globalThis.__pwned, undefined, `${what}: payload executed`);
}
// Every interactive control inside table rows stops propagation.
async function assertRowControlsStop(root, what) {
  for (const tr of rowsOf(root)) {
    for (const el of find(tr, e => ['A', 'BUTTON', 'INPUT', 'SELECT'].includes(e.tagName) || e.className.split(/\s+/).includes('copy'))) {
      let stopped = false;
      if (el.tagName === 'BUTTON' && /Revoke/.test(el.textContent)) {
        // Revoke opens a modal; dispatch then dismiss it.
        const p = el.dispatch('click', { stopPropagation() { stopped = true; } });
        await new Promise(r => setTimeout(r, 0));
        state.modalDone?.(null);
        await p;
      } else await el.dispatch('click', { stopPropagation() { stopped = true; } });
      assert.ok(stopped, `${what}: <${el.tagName}> "${el.textContent}" must stopPropagation`);
    }
  }
}
const SIG = { signal: new AbortController().signal };

// ------------------------------------------------------------ handlers
handlers.push(c => c.method === 'GET' && c.path === '/api/v1/hosts' ? json(200, { hosts: [K8S] }) : undefined);
handlers.push(c => c.method === 'GET' && c.path === `/api/v1/hosts/net-k/${K8S.id}/baselines` ? json(200, { baselines: [{
  id: 'b-1', network_id: 'net-k', host_id: K8S.id, target_type: 'domain', target: LONG, etld_plus_one: 'example.com', l4_proto: 'tcp', dst_port: 443,
  signal_sources: 'sni,dns', first_seen: '2026-11-01T00:00:00Z', last_seen: '2026-12-01T00:00:00Z', hit_count: 42, bytes_out_total: 123456,
  bytes_in_total: 654321, beacon_score: 0.25, enrichment: { asn: 'AS13335', note: XSS } }] }) : undefined);
handlers.push(c => c.method === 'GET' && c.path === '/api/v1/policies' ? json(200, { rules: [{
  id: 'rule-1', network_id: 'net-k', scope_type: 'host', scope_id: K8S.id, action: 'allow', match_type: 'domain_exact', pattern: LONG,
  l4_proto: 'tcp', dst_port: 443, created_by: 'console:alice', reason: XSS, enabled: true, created_at: '2026-12-01T00:00:00Z', kind: 'permanent' }] }) : undefined);
handlers.push(c => c.method === 'GET' && c.path === '/api/v1/suppressions' ? json(200, { suppressions: [{
  id: 'sup-1', network_id: 'net-k', source: 'suricata', match_kind: 'sid', match_value: '2027865', scope_type: 'host', scope_id: K8S.id,
  target_type: 'domain_exact', target_value: LONG, reason: XSS, created_by: 'console:bob', created_at: '2026-12-01T00:00:00Z', hit_count: 3 }] }) : undefined);
handlers.push(c => c.method === 'GET' && c.path === '/api/v1/exemptions' ? json(200, { exemptions: [{
  id: 'ex-1', network_id: 'net-k', scope_type: 'host', scope_id: K8S.id, proto: 'udp', src_ports: [], dst_ports: [3478],
  src_port_ranges: ['30300-30599'], dst_port_ranges: ['40000-40100'], skip_baseline: true, reason: XSS + ' ' + LONG, created_by: 'console:carol',
  created_at: '2026-12-01T00:00:00Z' }] }) : undefined);
const HEALTH = { agent_version: '0.5.0', policy_status: 'ok', policy_revision: 7, policy_bundle_sha256: 'a'.repeat(64), spool_bytes: 2048,
  parse_errors: 2, collector_lag_ms: 1500, adapters: [{ name: 'suricata', status: 'degraded', events_read: 99, last_error: XSS + ' ' + LONG }] };
handlers.push(c => c.method === 'GET' && c.path === '/api/v1/gateways' ? json(200, { agents: [{
  id: 'gw-1', network_id: 'net-k', name: XSS, role: 'edge', desired_revision: 7, installed_revision: 7, acked_revision: 6,
  last_heartbeat_at: new Date().toISOString(), health_json: JSON.stringify(HEALTH) }] }) : undefined);
handlers.push(c => c.method === 'GET' && c.path === '/api/v1/audit' ? json(200, { audit: [{
  id: 'aud-1', network_id: 'net-k', revision: 12, actor_type: 'token', actor_id: 'tok-ops', principal: 'alice@example', action: 'policy.upsert',
  target_ref: LONG, old_value_json: 'null', new_value_json: JSON.stringify({ operation_digest: 'dg-123456', pattern: XSS }), reason: XSS,
  created_at: '2026-12-01T00:00:00Z', request_id: 'req-1' }] }) : undefined);
handlers.push(c => c.method === 'GET' ? json(200, {}) : undefined);

// ------------------------------------------------------------ Flows (full view)
{
  const flow = { id: 'flow-1', agent_id: 'gw-1', network_id: 'net-k', host_id: K8S.id, src_ip: '10.0.0.2', src_port: 51515, dst_ip: '203.0.113.9',
    l4_proto: 'tcp', dst_port: 443, sni: LONG, http_host: XSS, app_proto: 'tls', bytes_out: 2048, bytes_in: 4096, duration_sec: 12,
    started_at: '2026-12-01T00:00:00Z', ended_at: '2026-12-01T00:00:12Z', state: 'closed', capture_point: 'lan' };
  state.route = 'flows';
  state.params = { host: K8S.id };
  const table = T.flowTable([flow]);
  await assertRowControlsStop(table, 'flows');
  await openRow(table);
  const t = drawerText();
  for (const v of [LONG, XSS, '10.0.0.2:51515', '203.0.113.9:443', 'tcp 10.0.0.2:51515 → 203.0.113.9:443', 'monitoring/grafana', K8S.id, 'flow-1', 'closed', 'lan', '2,048'])
    assert.ok(t.includes(v), `flow drawer shows ${v}`);
  assertSafe('flow drawer');
  T.closeDrawer();
  assert.equal(state.params.host, K8S.id, 'closing a record drawer keeps the Flows host filter');
}

// ------------------------------------------------------------ Flows (host-detail compact) + back
{
  let back = 0;
  const flow = { id: 'flow-2', network_id: 'net-k', host_id: K8S.id, src_ip: '10.0.0.2', src_port: 1, dst_ip: '198.51.100.1', l4_proto: 'udp', dst_port: 53, state: 'new' };
  state.route = 'hosts';
  state.params = { host: 'net-k/' + K8S.id };
  const table = T.flowTable([flow], { compact: true, back: { label: 'Back to host', fn: () => { back++; } } });
  await openRow(table);
  assert.ok(drawerText().includes('198.51.100.1:53'));
  assert.ok(drawerText().includes('raw IP'));
  const btn = find(document.querySelector('#drawerBody'), e => e.tagName === 'BUTTON' && /Back to host/.test(e.textContent))[0];
  assert.ok(btn, 'compact flow drawer offers Back to host');
  await btn.click();
  assert.equal(back, 1);
  T.closeDrawer();
  assert.ok(!('host' in state.params), 'closing a drawer opened from the host drawer drops the host param');
}

// ------------------------------------------------------------ Host baselines
{
  const wrap = await T.hostBaselines('net-k', K8S.id, SIG.signal);
  const primary = find(wrap, e => e.className.includes('primary') && e.textContent === LONG)[0];
  assert.equal(primary.getAttribute('title'), LONG, 'truncated baseline target has a title tooltip');
  await openRow(wrap);
  const t = drawerText();
  for (const v of [LONG, 'example.com', 'tcp/443', 'sni', 'dns', '42', 'AS13335', 'b-1', 'Back to host']) assert.ok(t.includes(v), `baseline drawer shows ${v}`);
  assertSafe('baseline drawer');
}

// ------------------------------------------------------------ Policies
{
  state.route = 'policies';
  state.params = {};
  const view = await T.viewPolicies({ ...SIG, params: {} });
  await assertRowControlsStop(view, 'policies');
  await openRow(view);
  const t = drawerText();
  for (const v of [LONG, XSS, 'monitoring/grafana', K8S.id, 'allow', 'domain_exact', 'permanent', 'console:alice', 'rule-1', 'tcp/443']) assert.ok(t.includes(v), `policy drawer shows ${v}`);
  assertSafe('policy drawer');
}

// ------------------------------------------------------------ Signal suppressions
{
  state.route = 'suppressions';
  const view = await T.viewSuppressions({ ...SIG, params: {} });
  await assertRowControlsStop(view, 'suppressions');
  await openRow(view);
  const t = drawerText();
  for (const v of ['suricata', 'sid', '2027865', 'monitoring/grafana', K8S.id, 'domain_exact', LONG, XSS, 'console:bob', 'sup-1']) assert.ok(t.includes(v), `suppression drawer shows ${v}`);
  assertSafe('suppression drawer');
}

// ------------------------------------------------------------ Flow exemptions
{
  const c = await T.exemptionsCard(SIG.signal, false);
  await assertRowControlsStop(c, 'exemptions');
  await openRow(c);
  const t = drawerText();
  for (const v of ['monitoring/grafana', K8S.id, 'udp', '3478', '30300-30599', '40000-40100', 'skipped entirely', LONG, XSS, 'console:carol', 'ex-1']) assert.ok(t.includes(v), `exemption drawer shows ${v}`);
  assertSafe('exemption drawer');
}

// ------------------------------------------------------------ Gateways
{
  const view = await T.viewGateways(SIG);
  const head = find(view, e => e.className.includes('card-head') && e.className.includes('clickable'))[0];
  assert.ok(head, 'gateway card head is clickable');
  drawer().hidden = true;
  await head.click();
  assert.equal(drawer().hidden, false, 'clicking the gateway card head opens the drawer');
  const t = drawerText();
  for (const v of ['gw-1', 'net-k', 'edge', 'desired 7 / installed 7 / acked 6', 'drift', '0.5.0', 'a'.repeat(64), '1.5 s', 'suricata', 'degraded', '99', LONG, XSS])
    assert.ok(t.includes(v), `gateway drawer shows ${v}`);
  assertSafe('gateway drawer');
  const details = find(view, e => e.tagName === 'BUTTON' && e.textContent === 'Details')[0];
  let stopped = false;
  drawer().hidden = true;
  await details.dispatch('click', { stopPropagation() { stopped = true; } });
  assert.ok(stopped && !drawer().hidden, 'Details button opens the drawer without bubbling');
}

// ------------------------------------------------------------ Audit log
{
  state.route = 'audit';
  const view = await T.viewAudit({ ...SIG, params: {} });
  const target = find(view, e => e.className.includes('trunc') && e.textContent === LONG)[0];
  assert.equal(target.getAttribute('title'), LONG, 'truncated audit target has a title tooltip');
  await assertRowControlsStop(view, 'audit');
  await openRow(view);
  const t = drawerText();
  for (const v of ['policy.upsert', 'token:tok-ops', 'alice@example', 'net-k', '12', LONG, 'dg-123456', XSS, 'req-1', 'aud-1', 'Before', 'After'])
    assert.ok(t.includes(v), `audit drawer shows ${v}`);
  assertSafe('audit drawer');
}

// ------------------------------------------------------------ showRecordDrawer + interactive-target guard
{
  T.showRecordDrawer(XSS, [['Key', XSS], ['Empty', null]], { payload: XSS }, { actions: [] });
  assert.ok(document.querySelector('#drawerTitle').textContent.includes(XSS));
  assertSafe('generic record drawer');
  const tr = { tagName: 'TR' };
  assert.equal(T.fromInteractive({ target: { tagName: 'BUTTON', matches: s => s.includes('button'), parentNode: tr } }), true);
  assert.equal(T.fromInteractive({ target: { tagName: 'SPAN', matches: () => false, parentNode: { tagName: 'A', matches: s => s.includes('a,') || s.startsWith('a'), parentNode: tr } } }), true);
  assert.equal(T.fromInteractive({ target: { tagName: 'TD', matches: () => false, parentNode: tr } }), false);
  assert.equal(T.fromInteractive({ target: tr }), false);
}

console.log('detail drawers ui: ok');
