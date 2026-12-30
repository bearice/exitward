// Headless regression test for Issue #24: Review drawer information
// hierarchy and page-wide overflow from wide tables (not embedded; run with
// `node internal/web/review_hierarchy_test.mjs`).
//
// Loads app.js against a minimal DOM + fetch stub, opens a Review drawer and
// checks: the header reads "<display_name> → <target>:<port>" with an
// enrichment org chip; the triage bar precedes the Why-flagged evidence and
// host context cards; enrichment / RDAP and metadata / raw JSON sit in closed
// <details>; XSS payloads render as text only. Also checks app.css keeps the
// main column bounded (minmax(0, 1fr)) and .table-wrap scrolls in place.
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
for (const k of ['showReview', 'closeDrawer', 'recordHosts', 'dataTable', 'state']) assert.ok(T[k], `test hook missing ${k}`);
const { state } = T;
state.token = 'tok';
state.me = { capabilities: ['read', 'triage', 'policy_admin', 'grant_temp'], features: { policy_writes: true, enrichment: true, signal_suppressions: true }, networks: ['net-g'] };
state.net = '';

const find = (root, pred) => walk(root).filter(pred);
const hasClass = (e, c) => e.className.split(/\s+/).includes(c);
const title = () => document.querySelector('#drawerTitle');
const body = () => document.querySelector('#drawerBody');
const XSS = '<img src=x onerror="globalThis.__pwned=1"><script>globalThis.__pwned=1</script>';
function assertSafe(what) {
  for (const root of [title(), body()]) {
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

const now = new Date().toISOString();
const HOST = { id: 'ws-gina-01', network_id: 'net-g', display_name: 'gina', role: 'workstation', mode: 'observe', protected: false, agent_autonomy: 'recommend',
  context: { summary: 'Gina\'s dev laptop; runs Docker.', triage_guidance: 'Raw-IP game traffic is expected after hours.' } };
const ITEM = { id: 'rev-1', network_id: 'net-g', host_id: HOST.id, target_type: 'raw_ip', target: '109.61.81.133', l4_proto: 'tcp', dst_port: 37307,
  risk_score: 90, status: 'needs_human', trigger_reasons: ['raw_ip', 'ids_alert'], occurrence_count: 1, created_at: now, updated_at: now, version: 3,
  evidence_digest: 'digest-abcdef0123456789', evidence_json: JSON.stringify({ dst_ip: '109.61.81.133', dst_port: 37307, bytes_out: 4096, bytes_in: 512, duration_sec: 75,
    signature: 'SID:2027865 ET POLICY odd port', source: 'suricata', note: XSS }) };
const ENRICH = { target_type: 'raw_ip', target: '109.61.81.133', status: 'fresh', asn: 'AS60068', org: 'DATACAMP-MNT', rdap_server: 'https://rdap.db.ripe.net/',
  fetched_at: now, expires_at: now, ti_matches_json: '[]' };
const SIGNAL = { signal_type: 'ids_alert', severity: 1, source: 'suricata', observed_at: now, signature_or_scenario: 'SID:2027865 ET POLICY odd port', indicator: '109.61.81.133' };
let reply = { item: ITEM, host: HOST, enrichment: ENRICH, external_signals: [SIGNAL], external_signals_match: 'target', assessments: [] };
handlers.push(c => c.method === 'GET' && c.path === '/api/v1/reviews/rev-1' ? json(200, reply) : undefined);
handlers.push(c => c.method === 'GET' ? json(200, {}) : undefined);

// ------------------------------------------------------------ header / hierarchy
{
  state.route = 'reviews';
  state.params = {};
  await T.showReview('rev-1');
  const h2 = find(title(), e => e.tagName === 'H2')[0];
  assert.equal(h2.textContent, 'gina → 109.61.81.133:37307', 'header reads <display_name> → <target>:<port>');
  assert.equal(h2.getAttribute('title'), HOST.id, 'raw host_id in the header tooltip');
  const pills = find(title(), e => hasClass(e, 'review-pills'))[0];
  assert.ok(pills, 'subtitle pill strip');
  const pt = pills.textContent;
  for (const want of ['Critical · 90', 'needs human', 'raw_ip · tcp/37307', 'ids_alert', 'DATACAMP-MNT', '1 hit · just now']) {
    assert.ok(pt.includes(want), `header pills include ${want}: ${pt}`);
  }
  const org = find(pills, e => hasClass(e, 'enrich-chip'))[0];
  assert.equal(org.textContent, 'DATACAMP-MNT');
  assert.match(org.getAttribute('title'), /AS60068/);

  // Document order: triage bar → evidence → context → closed <details>.
  const all = walk(body());
  const idx = pred => all.findIndex(pred);
  const iBar = idx(e => hasClass(e, 'triage-bar'));
  const iEv = idx(e => hasClass(e, 'evidence-card'));
  const iCtx = idx(e => hasClass(e, 'context-card'));
  const iEnr = idx(e => e.tagName === 'DETAILS' && e.dataset.details === 'enrichment');
  const iMeta = idx(e => e.tagName === 'DETAILS' && e.dataset.details === 'metadata');
  assert.ok(iBar >= 0 && iEv >= 0 && iCtx >= 0 && iEnr >= 0 && iMeta >= 0, 'all review drawer regions rendered');
  assert.ok(iBar < iEv && iEv < iCtx && iCtx < iEnr && iEnr < iMeta, `order bar<evidence<context<enrichment<metadata: ${[iBar, iEv, iCtx, iEnr, iMeta]}`);

  // Primary vs secondary actions.
  const bar = all[iBar];
  const prim = find(bar, e => hasClass(e, 'triage-primary'))[0];
  const sec = find(bar, e => hasClass(e, 'triage-secondary'))[0];
  const labels = root => find(root, e => ['BUTTON', 'A'].includes(e.tagName)).map(e => e.textContent);
  assert.deepEqual(labels(prim), ['Approve', 'Deny', 'Dismiss', 'Suppress SID'], 'primary decisions (raw_ip: no Temp Allow)');
  assert.deepEqual(labels(sec), ['Flows', 'Host', 'All reviews', 'Add Note', 'Re-enrich'], 'secondary utilities');
  for (const b of find(sec, e => ['BUTTON', 'A'].includes(e.tagName))) assert.ok(hasClass(b, 'btn-ghost') && hasClass(b, 'btn-sm'), 'secondary actions are quiet');

  // Evidence card: flow facts + external signal; technical details closed.
  const ev = all[iEv];
  for (const want of ['109.61.81.133:37307', '4.00 KB / 512 B', '1m 15s', 'External signals (1)', 'SID:2027865']) {
    assert.ok(ev.textContent.includes(want), `evidence card includes ${want}`);
  }
  assert.ok(!ev.textContent.includes('Assessments'), 'empty assessments section omitted');
  const ctx = all[iCtx];
  assert.ok(ctx.textContent.includes('Raw-IP game traffic is expected after hours.'), 'triage guidance surfaced');
  assert.ok(find(ctx, e => hasClass(e, 'context-guidance')).length === 1, 'triage guidance highlighted');
  for (const d of find(body(), e => e.tagName === 'DETAILS')) {
    assert.equal(d.getAttribute('open'), null, 'technical <details> are closed by default');
    assert.equal(d.open, undefined);
  }
  const enr = all[iEnr], meta = all[iMeta];
  assert.ok(hasClass(enr, 'drawer-details') && hasClass(meta, 'drawer-details'));
  for (const want of ['Organization', 'DATACAMP-MNT', 'ASN', 'AS60068', 'RDAP server', 'Fetched', 'Expires', 'TI matches']) {
    assert.ok(enr.textContent.includes(want), `enrichment details include ${want}`);
  }
  for (const want of ['Network ID', 'First raised', 'Last updated', 'Version', 'Review ID', 'Evidence digest', 'Agent autonomy', 'recommend']) {
    assert.ok(meta.textContent.includes(want), `metadata details include ${want}`);
  }
  assert.ok(find(meta, e => e.tagName === 'PRE').length === 1, 'raw evidence JSON lives inside metadata details');
  const inDetails = e => { for (let n = e.parentNode; n; n = n.parentNode) if (n.tagName === 'DETAILS') return true; return false; };
  assert.ok(find(body(), e => e.tagName === 'PRE').every(inDetails), 'no raw JSON expanded above the fold');
  assertSafe('baseline review');
}

// ------------------------------------------------------------ hit summary, NRD chip, no enrichment
{
  reply = { item: { ...ITEM, target_type: 'domain', target: 'new.example', dst_port: 443, occurrence_count: 26, trigger_reasons: ['first_seen'],
    updated_at: new Date(Date.now() - 3 * 60000).toISOString(), evidence_json: '{}' }, host: HOST,
  enrichment: { ...ENRICH, target_type: 'domain', target: 'example', org: '', asn: '', domain_age_days: 5, registered_at: now } };
  await T.showReview('rev-1');
  const pt = find(title(), e => hasClass(e, 'review-pills'))[0].textContent;
  assert.ok(pt.includes('26 hits · updated 3m ago'), pt);
  assert.ok(pt.includes('NRD · 5d old'), pt);
  assert.ok(pt.includes('tcp/443') && !pt.includes('raw_ip'), pt);
  assert.ok(find(find(body(), e => hasClass(e, 'triage-primary'))[0], e => e.tagName === 'BUTTON').some(b => b.textContent === 'Temp Allow'), 'Temp Allow for domains');

  reply = { item: { ...ITEM, dst_port: 0, l4_proto: 'icmp' }, host: HOST, enrichment: null };
  await T.showReview('rev-1');
  assert.equal(find(title(), e => e.tagName === 'H2')[0].textContent, 'gina → 109.61.81.133', 'no :port when dst_port is 0');
  assert.equal(find(body(), e => e.tagName === 'DETAILS' && e.dataset.details === 'enrichment').length, 0, 'no enrichment details without enrichment');
}

// ------------------------------------------------------------ XSS in display_name / org / summary / triage_guidance
{
  const EVIL = { ...HOST, display_name: XSS, context: { summary: XSS, triage_guidance: XSS } };
  T.recordHosts([EVIL], { complete: true });
  reply = { item: ITEM, host: EVIL, enrichment: { ...ENRICH, org: XSS }, external_signals: [], assessments: [] };
  await T.showReview('rev-1');
  assert.equal(find(title(), e => e.tagName === 'H2')[0].textContent, `${XSS} → 109.61.81.133:37307`);
  assert.equal(find(title(), e => hasClass(e, 'enrich-chip'))[0].textContent, XSS);
  const ctx = find(body(), e => hasClass(e, 'context-card'))[0];
  assert.equal(find(ctx, e => hasClass(e, 'context-summary'))[0].textContent, XSS);
  assert.ok(find(ctx, e => hasClass(e, 'context-guidance'))[0].textContent.includes(XSS));
  assertSafe('xss review');
}

// ------------------------------------------------------------ tables: focusable scroll region
{
  const wrap = T.dataTable({ id: 'x', columns: [{ key: 'a', label: 'A' }], rows: [{ a: '1' }] });
  assert.ok(hasClass(wrap, 'table-wrap'));
  assert.equal(wrap.getAttribute('tabindex'), '0');
  assert.equal(wrap.getAttribute('role'), 'region');
}

// ------------------------------------------------------------ app.css overflow guards
{
  const css = readFileSync(join(here, 'app.css'), 'utf8');
  const rule = sel => {
    const re = new RegExp('(^|\\n)' + sel.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*\\{([^}]*)\\}', 'g');
    return [...css.matchAll(re)].map(m => m[2]).join(';');
  };
  assert.match(rule('.shell'), /grid-template-columns:\s*232px\s+minmax\(0,\s*1fr\)/, '.shell main column is minmax(0, 1fr)');
  assert.doesNotMatch(css, /grid-template-columns:\s*232px\s+1fr/, 'no unbounded 1fr main column');
  const tw = rule('.table-wrap');
  assert.match(tw, /overflow-x:\s*auto/);
  assert.match(tw, /max-inline-size:\s*100%/);
  for (const sel of ['.main', '.view', '.card', '.card-body', '.grid > *']) assert.match(rule(sel), /min-width:\s*0/, `${sel} has min-width: 0`);
  assert.match(rule('.trunc'), /text-overflow:\s*ellipsis/);
  for (const sel of ['.drawer-details', '.triage-bar', '.evidence-card, .context-card']) assert.ok(rule(sel), `${sel} styled`);
}

console.log('review hierarchy ui: ok');
