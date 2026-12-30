// Headless regression test for Issue #29 (UI polish): Review drawer evidence
// (Origin src_ip:src_port with IPv6 brackets, direction / response_normalized,
// last_occurrence_at, resolved_domains chips), Host Detail "At a glance"
// context + triage guidance callout, Suppress modal signature_prefix match
// kind, and Flow Exemption dst_cidrs submission
// (run with `node internal/web/ui_polish_test.mjs`).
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
  querySelectorAll(sel) { const tag = String(sel).toUpperCase(); return walk(this).filter(e => e.tagName === tag); }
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
vm.runInThisContext(readFileSync(join(here, 'app.js'), 'utf8'), { filename: 'app.js' });
Node.prototype.append = function (...cs) { for (const c of cs) this.appendChild(c instanceof Node ? c : new Text(String(c))); };
const T = globalThis.__exitwardConsoleTest;
for (const k of ['showReview', 'showHost', 'reviewEvidenceCard', 'hostGuidanceCard', 'suppressSIDModal', 'exemptionsCard', 'endpoint',
  'resolvedDomains', 'stripSIDPrefix', 'cidrList', 'closeDrawer', 'state']) assert.ok(T[k], `test hook missing ${k}`);
const { state } = T;
state.token = 'tok';
state.me = { capabilities: ['read', 'triage', 'policy_admin'], features: { policy_writes: true, signal_suppressions: true, dynamic_triage: true }, networks: ['net-d'] };
state.net = '';

const find = (root, pred) => walk(root).filter(pred);
const hasClass = (e, c) => (e.className || '').split(/\s+/).includes(c);
const drawerBody = () => document.querySelector('#drawerBody');
const drawerTitle = () => document.querySelector('#drawerTitle');
const modal = () => document.querySelector('#modal');
const XSS = '<img src=x onerror="globalThis.__pwned=1"><script>globalThis.__pwned=1</script>';
function assertSafe(what, roots) {
  for (const root of roots) {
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
const tick = () => new Promise(r => setTimeout(r, 0));

// ------------------------------------------------------------ pure helpers
assert.equal(T.endpoint('192.0.2.10', 51234), '192.0.2.10:51234');
assert.equal(T.endpoint('2001:db8::10', 443), '[2001:db8::10]:443', 'IPv6 literal bracketed with a port');
assert.equal(T.endpoint('[2001:db8::10]', 443), '[2001:db8::10]:443', 'already-bracketed IPv6 not double-bracketed');
assert.equal(T.endpoint('2001:db8::10', 0), '2001:db8::10', 'bare IPv6 without a port');
assert.equal(T.endpoint('', 80), null);
assert.deepEqual(T.resolvedDomains([' a.example.com ', { domain: 'b.example.net' }, { name: 'a.example.com' }, 7, null, '']), ['a.example.com', 'b.example.net']);
assert.deepEqual(T.resolvedDomains(undefined), []);
assert.equal(T.stripSIDPrefix('SID:2000001 ET POLICY Example Family'), 'ET POLICY Example Family');
assert.equal(T.stripSIDPrefix('  sid:1  Example'), 'Example');
assert.deepEqual(T.cidrList(' 192.0.2.0/24,\n2001:db8::/32 ,, 192.0.2.0/24\n'), ['192.0.2.0/24', '2001:db8::/32']);
assert.deepEqual(T.cidrList(' \n '), []);

// ------------------------------------------------------------ fixtures
const now = new Date().toISOString();
const earlier = new Date(Date.now() - 3 * 3600e3).toISOString();
const HOST = { id: 'ws-01', network_id: 'net-d', display_name: 'dev-laptop', role: 'workstation', mode: 'observe', protected: false,
  active_ips: ['192.0.2.10'], baseline_count: 3, pending_reviews: 1,
  context: { summary: 'Developer laptop ' + XSS, triage_guidance: 'Raw-IP CDN traffic is expected. ' + XSS, tags: ['dev'] } };
const ITEM = { id: 'rev-29', network_id: 'net-d', host_id: HOST.id, target_type: 'raw_ip', target: '192.0.2.80', l4_proto: 'tcp', dst_port: 443,
  risk_score: 60, status: 'needs_human', trigger_reasons: ['raw_ip', 'ids_alert'], occurrence_count: 5, created_at: earlier, updated_at: now,
  last_occurrence_at: now, version: 2, evidence_digest: 'digest-29',
  evidence_json: JSON.stringify({ src_ip: '192.0.2.10', src_port: 51234, dst_ip: '192.0.2.80', dst_port: 443, direction: 'response_normalized',
    signature: 'SID:2000001 ET POLICY Example Family ' + XSS, source: 'suricata' }) };
const SIGNAL = { signal_type: 'ids_alert', severity: 2, source: 'suricata', observed_at: now, signature_or_scenario: 'SID:2000001 ET POLICY Example Family', indicator: '192.0.2.80' };
const DOMAINS = ['cdn.example.com', 'static.example.net', XSS];
let reply = { item: ITEM, host: HOST, external_signals: [SIGNAL], external_signals_match: 'target', assessments: [], resolved_domains: DOMAINS };
handlers.push(c => c.method === 'GET' && c.path === '/api/v1/reviews/rev-29' ? json(200, { ...reply }) : undefined);
handlers.push(c => c.method === 'GET' && c.path === `/api/v1/hosts/net-d/${HOST.id}` ? json(200, { host: HOST }) : undefined);

const evidenceCard = () => find(drawerBody(), e => hasClass(e, 'evidence-card'))[0];

// ------------------------------------------------------------ Review drawer evidence
{
  state.route = 'reviews';
  state.params = {};
  handlers.push(c => c.method === 'GET' ? json(200, {}) : undefined);
  await T.showReview('rev-29');
  const ev = evidenceCard();
  assert.ok(ev, 'evidence card rendered');
  const origin = find(ev, e => e.dataset.evidence === 'origin')[0];
  assert.ok(origin, 'origin row rendered');
  assert.ok(origin.textContent.includes('Origin') && origin.textContent.includes('192.0.2.10:51234'), `Origin src_ip:src_port: ${origin.textContent}`);
  const all = walk(ev);
  assert.ok(all.indexOf(origin) < all.findIndex(e => e.tagName === 'DL'), 'origin is shown before the fact list (prominent)');
  const dirBadge = find(origin, e => hasClass(e, 'badge') && e.textContent === 'response normalized')[0];
  assert.ok(dirBadge, 'response_normalized direction badge');
  assert.match(dirBadge.getAttribute('title'), /normalized from IDS response alert/i, 'direction badge tooltip explains normalization');
  assert.ok(origin.textContent.includes('server→client response'), 'inline hint for response_normalized');

  const occ = find(ev, e => e.dataset.evidence === 'occurrences')[0];
  assert.ok(occ && occ.textContent.includes('5 hits') && occ.textContent.includes('first raised'), `occurrences + first raised: ${occ && occ.textContent}`);
  const last = find(occ, e => e.dataset.evidence === 'last-occurrence')[0];
  assert.ok(last && last.textContent.includes('last seen'), 'last_occurrence_at shown');

  const rd = find(ev, e => e.dataset.evidence === 'resolved-domains')[0];
  assert.ok(rd, 'resolved domains section');
  assert.ok(rd.textContent.includes('Resolved domains (3)'));
  const chips = find(rd, e => hasClass(e, 'tag')).map(e => e.textContent);
  assert.deepEqual(chips, DOMAINS, 'resolved domains rendered as text chips');
  assert.ok(ev.textContent.includes('192.0.2.80:443'), 'destination still listed');
  assertSafe('review drawer', [drawerTitle(), drawerBody()]);
  T.closeDrawer();
}

// IPv6 origin, non-normalized direction, item-level resolved_domains objects.
{
  reply = { item: { ...ITEM, evidence_json: JSON.stringify({ src_ip: '2001:db8::10', src_port: 40000, dst_ip: '2001:db8::80', dst_port: 443, direction: 'request' }) },
    host: HOST, external_signals: [], assessments: [], resolved_domains: [{ domain: 'svc.example.org' }] };
  await T.showReview('rev-29');
  const ev = evidenceCard();
  const origin = find(ev, e => e.dataset.evidence === 'origin')[0];
  assert.ok(origin.textContent.includes('[2001:db8::10]:40000'), `IPv6 origin bracketed: ${origin.textContent}`);
  assert.ok(origin.textContent.includes('direction: request'), 'other direction values shown neutrally');
  assert.ok(!origin.textContent.includes('server→client'), 'normalization hint only for response_normalized');
  assert.ok(ev.textContent.includes('[2001:db8::80]:443'), 'IPv6 destination bracketed');
  assert.deepEqual(find(ev, e => e.dataset.evidence === 'resolved-domains' ).flatMap(s => find(s, e => hasClass(e, 'tag')).map(e => e.textContent)), ['svc.example.org']);
  T.closeDrawer();
}

// Older server: no last_occurrence_at / resolved_domains / src / direction.
{
  const { last_occurrence_at, ...old } = ITEM;
  reply = { item: { ...old, occurrence_count: 1, evidence_json: JSON.stringify({ dst_ip: '192.0.2.80', dst_port: 443 }) }, host: HOST, external_signals: [], assessments: [] };
  await T.showReview('rev-29');
  const ev = evidenceCard();
  assert.equal(find(ev, e => e.dataset.evidence === 'origin').length, 0, 'origin omitted without src_ip/direction');
  assert.equal(find(ev, e => e.dataset.evidence === 'last-occurrence').length, 0, 'last occurrence omitted when absent');
  assert.equal(find(ev, e => e.dataset.evidence === 'resolved-domains').length, 0, 'resolved domains omitted when absent');
  assert.ok(find(ev, e => e.dataset.evidence === 'occurrences')[0].textContent.includes('1 hit'), 'occurrences still shown');
  T.closeDrawer();
}

// ------------------------------------------------------------ Host Detail glance card
{
  state.route = 'hosts';
  state.params = {};
  await T.showHost('net-d', HOST.id, HOST);
  await tick();
  const body = drawerBody();
  const glance = find(body, e => e.dataset.host === 'glance')[0];
  assert.ok(glance && hasClass(glance, 'context-card'), 'At a glance card uses the context-card language');
  assert.ok(glance.parentNode.childNodes[0] === glance && glance.parentNode.parentNode === body, 'glance card is the first block in Host Detail');
  assert.ok(find(glance, e => hasClass(e, 'context-summary'))[0].textContent.startsWith('Developer laptop'), 'summary surfaced');
  const g = find(glance, e => hasClass(e, 'context-guidance'))[0];
  assert.ok(g && g.textContent.includes('Raw-IP CDN traffic is expected.'), 'triage guidance callout');
  assertSafe('host detail', [drawerTitle(), body]);
  T.closeDrawer();
  assert.equal(T.hostGuidanceCard({ context: { tags: ['x'] } }), null, 'no card without summary or guidance');
  assert.equal(T.hostGuidanceCard({}), null);
  const onlyG = T.hostGuidanceCard({ context: { triage_guidance: 'Escalate unknown ports.' } });
  assert.equal(find(onlyG, e => hasClass(e, 'context-summary')).length, 0);
  assert.equal(find(onlyG, e => hasClass(e, 'context-guidance')).length, 1);
}

// ------------------------------------------------------------ Suppress modal: signature_prefix
const submitForm = async () => { const form = find(modal(), e => e.tagName === 'FORM')[0]; await form.dispatch('submit'); };
const selects = () => find(modal(), e => e.tagName === 'SELECT');
const fieldInput = label => {
  const f = find(modal(), e => e.tagName === 'LABEL' && hasClass(e, 'field') && e.childNodes[0] && e.childNodes[0].textContent === label)[0];
  assert.ok(f, `field ${label}`);
  return f.childNodes[1];
};
{
  const info = { source: 'suricata', sid: 2000001, ip: '192.0.2.80', signature: 'SID:2000001 ET POLICY Example Family' };
  const it = { ...ITEM };
  // Default: exact SID (unchanged contract).
  let p = T.suppressSIDModal(it, HOST, info);
  const matchSel = fieldInput('Match');
  assert.deepEqual(matchSel.options.map(o => o.value), ['sid', 'signature_prefix'], 'match kind options include signature_prefix');
  const prefixIn = fieldInput('Signature prefix');
  assert.equal(prefixIn.parentNode.hidden, true, 'prefix field hidden for SID match');
  assert.equal(prefixIn.value, 'ET POLICY Example Family', 'prefix pre-filled with leading SID:n stripped');
  assert.match(prefixIn.getAttribute('placeholder'), /min 4/, 'placeholder hints the minimum length');
  assert.ok(prefixIn.parentNode.textContent.includes('SID:n'), 'hint mentions leading SID:n is ignored');
  find(modal(), e => e.tagName === 'TEXTAREA')[0].value = 'benign family';
  await submitForm();
  let body = await p;
  assert.equal(body.match_kind, 'sid');
  assert.equal(body.match_value, '2000001');

  // signature_prefix
  p = T.suppressSIDModal(it, HOST, info);
  const sel = fieldInput('Match');
  sel.value = 'signature_prefix';
  await sel.dispatch('change');
  const pin = fieldInput('Signature prefix');
  assert.equal(pin.parentNode.hidden, false, 'prefix field shown for signature_prefix');
  assert.equal(pin.required, true);
  pin.value = 'SID:9 ET POLICY Example';
  await pin.dispatch('input');
  assert.ok(modal().textContent.includes('prefix "ET POLICY Example"'), 'summary reflects prefix');
  find(modal(), e => e.tagName === 'TEXTAREA')[0].value = 'rotating SIDs';
  await submitForm();
  body = await p;
  assert.equal(body.match_kind, 'signature_prefix');
  assert.equal(body.match_value, 'ET POLICY Example', 'leading SID:n stripped from match_value');
  assert.equal(body.reason, 'rotating SIDs');

  // Too short: stays open, nothing submitted.
  let settled = false;
  p = T.suppressSIDModal(it, HOST, info);
  p.then(() => { settled = true; });
  const s2 = fieldInput('Match');
  s2.value = 'signature_prefix';
  await s2.dispatch('change');
  fieldInput('Signature prefix').value = 'SID:1 ET';
  find(modal(), e => e.tagName === 'TEXTAREA')[0].value = 'x';
  await submitForm();
  await tick();
  assert.equal(settled, false, 'prefix shorter than 4 chars is rejected client-side');
  state.modalDone(null);
  assert.equal(await p, null);
  assertSafe('suppress modal', [modal()]);
}

// ------------------------------------------------------------ Exemption modal: dst_cidrs
{
  const posts = [];
  handlers.unshift(c => {
    if (c.method === 'GET' && c.path === '/api/v1/exemptions') return json(200, { exemptions: [] });
    if (c.method === 'POST' && c.path === '/api/v1/exemptions') { posts.push(c.body); return json(201, { exemption: { id: 'ex-1' } }); }
    return undefined;
  });
  const fill = async (cidrs) => {
    const c = await T.exemptionsCard(new AbortController().signal, false);
    const btn = find(c, e => e.tagName === 'BUTTON' && e.textContent === 'New exemption')[0];
    assert.ok(btn, 'New exemption button');
    const done = btn.click();
    await tick();
    const ta = fieldInput('Destination CIDRs (optional; comma or newline separated)');
    assert.equal(ta.tagName, 'TEXTAREA', 'dst_cidrs is a textarea');
    assert.match(ta.getAttribute('placeholder'), /192\.0\.2\.0\/24/);
    fieldInput('Scope ID (host id / role; empty for network)').value = HOST.id;
    fieldInput('Destination ports (comma separated)').value = '443';
    fieldInput('Reason').value = 'CDN egress';
    ta.value = cidrs;
    await submitForm();
    await done;
    await tick();
    return posts[posts.length - 1];
  };
  let body = await fill(' 192.0.2.0/24,\n 2001:db8::/32 \n');
  assert.ok(body, 'exemption POSTed');
  assert.deepEqual(body.dst_cidrs, ['192.0.2.0/24', '2001:db8::/32'], 'dst_cidrs trimmed and split on comma/newline');
  assert.deepEqual(body.dst_ports, [443]);
  body = await fill('  \n ');
  assert.ok(!('dst_cidrs' in body), 'dst_cidrs omitted when empty (backward compatible)');
  assert.equal(posts.length, 2);
}

console.log('ui polish: ok');
