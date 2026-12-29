// Headless regression test for the Console group_by views (Issue #14; not
// embedded; run by TestConsoleReviewGroupsUI via
// `node internal/web/review_groups_ui_test.mjs`).
//
// Loads app.js against a minimal DOM + fetch stub and drives: the flat Review
// Inbox drill-down params (incl. port 0 / SID 0) and the bulk-filter guard;
// the grouped Inbox (exact /groups query, cards, lazy Expand, the stale-render
// abort guard, Filter, Dismiss group… with the capped id note, the dry-run
// modal and the 428 protected-host confirmation); and the Hosts inventory
// Group by Role sections.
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
for (const k of ['viewReviews', 'viewHosts', 'reviewBaseQuery', 'groupDrillQuery', 'groupFilterParams', 'state']) assert.ok(T[k], `test hook missing ${k}`);
const { state } = T;
state.token = 'tok';
state.me = { capabilities: ['read', 'triage'], features: { policy_writes: true, bulk_review_dismiss: true }, networks: ['net-p'] };
state.route = 'reviews';

const tick = () => new Promise(r => setTimeout(r, 0));
const find = (root, pred) => walk(root).filter(pred);
const byAttrId = (root, id) => find(root, e => e.getAttribute('id') === id)[0];
const modal = () => document.querySelector('#modal');
const lastCall = (pred) => [...calls].reverse().find(pred);
const GROUP_PARAMS = new Set(['network_id', 'group_by', 'sort', 'status', 'host_id', 'role', 'target_type', 'trigger_reason', 'l4_proto', 'dst_port',
  'search', 'min_risk', 'limit', 'offset', 'target', 'domain', 'ids_sid']);

// ------------------------------------------------------------ pure helpers
{
  const base = T.reviewBaseQuery({ reason: 'ids_alert', q: 'cam', dst_port: '0' }, 'open', 'net-p');
  assert.equal(base.network_id, 'net-p');
  assert.equal(base.trigger_reason, 'ids_alert');
  assert.equal(base.dst_port, '0', 'port 0 must survive');
  assert.equal(base.search, 'cam');
  const q = T.groupDrillQuery(base, { network_id: 'net-p', host_id: 'srv-1', ids_sid: 0 });
  assert.equal(q.host_id, 'srv-1');
  assert.equal(q.ids_sid, '0', 'ids_sid 0 must survive');
  // Filter intersects (never replaces) the base reasons/domains.
  const p = T.groupFilterParams({ status: 'open', group_by: 'port', gsort: 'risk', goffset: '50', reason: 'x', domain: 'a.example.com' },
    { l4_proto: 'udp', dst_port: 0, trigger_reasons: ['raw_ip'], domains: ['example.com'] });
  assert.deepEqual(p, { status: 'open', reason: 'x,raw_ip', domain: 'a.example.com,example.com', l4_proto: 'udp', dst_port: '0' });
  // l4_proto is exact with no aliases: '' (blank) stays '', literal 'none'
  // stays 'none', and an absent protocol stays absent (undefined).
  assert.equal(T.groupDrillQuery(base, { l4_proto: '', dst_port: 0 }).l4_proto, '');
  assert.equal(T.groupDrillQuery(base, { l4_proto: 'none', dst_port: 0 }).l4_proto, 'none');
  assert.equal(T.groupDrillQuery(base, { dst_port: 0 }).l4_proto, undefined);
  assert.equal(T.groupDrillQuery(base, { l4_proto: null, dst_port: 0 }).l4_proto, undefined);
  assert.equal(T.groupFilterParams({}, { l4_proto: '', dst_port: 0 }).l4_proto, '');
  assert.equal(T.groupFilterParams({}, { l4_proto: 'none', dst_port: 0 }).l4_proto, 'none');
  assert.equal('l4_proto' in T.groupFilterParams({}, { dst_port: 0 }), false);
  assert.equal(T.reviewBaseQuery({ l4_proto: '' }, 'open').l4_proto, '', 'route l4_proto= is an exact blank');
  assert.equal(T.reviewBaseQuery({}, 'open').l4_proto, undefined, 'absent route l4_proto is any');
  const dq = T.groupDrillQuery({ ...base, domain: 'a.example.com' }, { trigger_reasons: ['ids_alert'], domains: ['a.example.com', 'example.com'] });
  assert.equal(T.groupDrillQuery({ ...base, trigger_reason: 'first_seen' }, { trigger_reasons: ['ids_alert'] }).trigger_reason, 'first_seen,ids_alert');
  assert.equal(dq.domain, 'a.example.com,example.com');
}

// ------------------------------------------------------------ flat view drill-down params
{
  handlers.length = 0;
  handlers.push(c => c.path === '/api/v1/reviews' ? json(200, { items: [] }) : undefined);
  const params = { status: 'open', network_id: 'net-p', domain: 'example.com', dst_port: '0', ids_sid: '0' };
  state.params = params;
  const node = await T.viewReviews({ signal: new AbortController().signal, params, alive: () => true });
  const c = lastCall(x => x.path === '/api/v1/reviews');
  assert.equal(c.query.domain, 'example.com');
  assert.equal(c.query.dst_port, '0');
  assert.equal(c.query.ids_sid, '0');
  assert.equal(c.query.network_id, 'net-p');
  assert.equal(c.query.status, 'open', 'open status is sent to the server');
  assert.ok(!('search' in c.query), 'no search when none is set');
  const filterBtn = byAttrId(node, 'bulkDismissFilter');
  assert.equal(filterBtn.disabled, true, 'drill-down filters must block filter-based bulk dismiss');
  assert.match(filterBtn.attrs.title || filterBtn.title || '', /Drill-down/);
  const drill = byAttrId(node, 'drillBar');
  assert.ok(drill, 'drill-down chips rendered');
  assert.deepEqual(find(drill, e => e.dataset.drill).map(e => e.dataset.drill), ['network_id', 'domain', 'dst_port', 'ids_sid']);
  const groupSel = byAttrId(node, 'groupBy');
  assert.deepEqual(groupSel.options.map(o => o.textContent), ['Group: None', 'Group: Host', 'Group: Role', 'Group: Target', 'Group: Domain (eTLD+1)',
    'Group: Proto / Port', 'Group: Trigger Reason', 'Group: IDS SID', 'Group: Host × Port', 'Group: Host × SID']);
  await groupSel.dispatch('change', { target: { value: 'host' } });
  assert.match(location.hash, /^#\/reviews\?/);
  assert.match(location.hash, /group_by=host/);
}

// ------------------------------------------------------------ grouped view
const groupsPayload = {
  group_by: 'host', sort: 'risk', total_reviews: 7, grouped_reviews: 7, total_groups: 2, has_more: false,
  groups: [
    { key: 'host:net-p/srv-1', label: 'Protected Server', subtitle: 'srv-1 · net-p · server', review_count: 5, total_occurrences: 12, host_count: 1, max_risk: 90,
      oldest_created_at: '2026-12-01T00:00:00Z', newest_updated_at: '2026-12-02T00:00:00Z', sample_targets: ['198.51.100.7', 'x.example.co.uk'],
      filter: { network_id: 'net-p', host_id: 'srv-1' } },
    { key: 'host:net-p/cam-1', label: 'Lobby Camera', subtitle: 'cam-1 · net-p · iot', review_count: 2, total_occurrences: 6, host_count: 1, max_risk: 60,
      oldest_created_at: '2026-12-01T00:00:00Z', newest_updated_at: '2026-12-02T00:00:00Z', sample_targets: ['203.0.113.9'],
      filter: { network_id: 'net-p', host_id: 'cam-1', l4_proto: 'udp', dst_port: 0 } },
  ],
};
const review = (id, host) => ({ id, network_id: 'net-p', host_id: host, target_type: 'raw_ip', target: '198.51.100.7', l4_proto: 'tcp', dst_port: 22,
  trigger_reasons: ['ids_alert'], status: 'needs_human', risk_score: 80, occurrence_count: 1, created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-02T00:00:00Z' });
let hangCam = true;
const dryRuns = [], executes = [];
handlers.length = 0;
handlers.push((c, signal) => {
  if (c.path === '/api/v1/reviews/groups') return json(200, groupsPayload);
  if (c.path === '/api/v1/reviews' && c.method === 'GET') {
    if (c.query.host_id === 'cam-1' && hangCam) {
      return new Promise((_, rej) => signal.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' }))));
    }
    if (c.query.host_id === 'srv-1') {
      return json(200, { items: Array.from({ length: Number(c.query.limit) }, (_, i) => review('r' + i, 'srv-1')), total_count: 250 });
    }
    if (c.query.host_id === 'cam-1') return json(200, { items: [review('c1', 'cam-1'), { ...review('c2', 'cam-1'), status: 'approved' }], total_count: 2 });
    return json(200, { items: [] });
  }
  if (c.path === '/api/v1/reviews/bulk-dismiss') {
    if (c.body.dry_run) {
      dryRuns.push(c.body);
      const prot = c.body.review_ids.includes('r0');
      return json(200, { selected_count: c.body.review_ids.length, matched_count: c.body.review_ids.length, has_more: false, sample_ids: c.body.review_ids.slice(0, 3),
        protected_hosts: prot ? ['srv-1'] : [], confirmation_token: prot ? 'tok-dry' : '', selection_digest: 'dig-' + c.body.review_ids.length });
    }
    executes.push(c.body);
    if (!c.body.confirmation_token) {
      return json(428, { error: 'confirmation required', code: 'confirmation_required', preview: { operation: 'bulk_dismiss_reviews', protected_hosts: ['cam-1'],
        confirmation_token: 'tok-428', summary: 'dismiss', state_version: 3 } });
    }
    return json(200, { dismissed_count: c.body.review_ids.length, summary: 'dismissed' });
  }
  return undefined;
});
{
  const params = { status: 'open', group_by: 'host', gsort: 'risk', reason: 'ids_alert' };
  state.params = params;
  const ctrl = new AbortController();
  let aliveFlag = true;
  const node = await T.viewReviews({ signal: ctrl.signal, params, alive: () => aliveFlag });
  const gq = lastCall(x => x.path === '/api/v1/reviews/groups').query;
  for (const k of Object.keys(gq)) assert.ok(GROUP_PARAMS.has(k), `groups query sends unknown parameter ${k}`);
  assert.equal(gq.group_by, 'host');
  assert.equal(gq.sort, 'risk');
  assert.equal(gq.status, 'open');
  assert.equal(gq.trigger_reason, 'ids_alert');
  assert.equal(gq.limit, '50');
  assert.equal(gq.offset, '0');
  assert.equal(gq.network_id, undefined, 'no network scope selected');
  const cards = find(node, e => e.className === 'rg-card');
  assert.equal(cards.length, 2);
  assert.match(cards[0].textContent, /Protected Server/);
  assert.match(cards[0].textContent, /5 reviews/);
  assert.match(cards[0].textContent, /12 hits/);
  assert.match(cards[0].textContent, /198\.51\.100\.7/);
  assert.match(byAttrId(node, 'groupTotals').textContent, /2 groups · 7 reviews/);
  const sortSel = byAttrId(node, 'groupSort');
  assert.deepEqual(sortSel.options.map(o => o.value), ['count', 'risk', 'occurrences', 'recent']);
  const act = (card, a) => find(card, e => e.dataset.act === a)[0];

  // Expand: lazy fetch of exactly the group's reviews, rendered inline.
  handlers.unshift(c => (c.path === '/api/v1/reviews' && c.query.host_id === 'srv-1')
    ? json(200, { items: [review('e1', 'srv-1'), review('e2', 'srv-1')], total_count: 5 }) : undefined);
  const body0 = find(cards[0], e => e.className === 'rg-body')[0];
  assert.equal(body0.hidden, true);
  await act(cards[0], 'expand').click();
  const eq = lastCall(x => x.path === '/api/v1/reviews').query;
  assert.deepEqual({ host_id: eq.host_id, network_id: eq.network_id, trigger_reason: eq.trigger_reason, status: eq.status, with_total: eq.with_total },
    { host_id: 'srv-1', network_id: 'net-p', trigger_reason: 'ids_alert', status: 'open', with_total: '1' });
  assert.equal(body0.hidden, false);
  const rows = find(body0, e => e.tagName === 'TR' && e.className.includes('clickable'));
  assert.equal(rows.length, 2, 'expanded reviews are clickable rows (detail drawer)');
  assert.match(body0.textContent, /Showing 2 of 5/);
  const fetchesBefore = calls.length;
  await act(cards[0], 'expand').click(); // collapse
  await act(cards[0], 'expand').click(); // re-open: cached, no refetch
  assert.equal(calls.length, fetchesBefore);
  handlers.shift();

  // Stale-render guard: a pending expansion is aborted with the view.
  const body1 = find(cards[1], e => e.className === 'rg-body')[0];
  const pending = act(cards[1], 'expand').click();
  await tick();
  assert.match(body1.textContent, /Loading/);
  aliveFlag = false;
  ctrl.abort();
  await pending;
  assert.match(body1.textContent, /Loading/, 'aborted expansion must not render');
  assert.equal(find(body1, e => e.className === 'error-box').length, 0);
  aliveFlag = true;
  hangCam = false;

  // Filter: flat view with exactly the group's filters (port 0 kept).
  await act(cards[1], 'filter').click();
  const hp = new URLSearchParams(location.hash.split('?')[1]);
  assert.equal(hp.get('group_by'), null);
  assert.equal(hp.get('host_id'), 'cam-1');
  assert.equal(hp.get('dst_port'), '0');
  assert.equal(hp.get('l4_proto'), 'udp');
  assert.equal(hp.get('reason'), 'ids_alert');
  assert.equal(hp.get('network_id'), 'net-p');
}

// Dismiss group… (fresh render): capped id load + dry-run + modal + execute.
{
  const params = { status: 'open', group_by: 'host', reason: 'ids_alert' };
  state.params = params;
  const node = await T.viewReviews({ signal: new AbortController().signal, params, alive: () => true });
  const cards = find(node, e => e.className === 'rg-card');
  const act = (card, a) => find(card, e => e.dataset.act === a)[0];
  const done = act(cards[0], 'dismiss').click();
  for (let i = 0; i < 5 && !byAttrId(modal(), 'bulkReason'); i++) await tick();
  const idsCall = lastCall(x => x.path === '/api/v1/reviews');
  assert.equal(idsCall.query.limit, '200');
  assert.equal(idsCall.query.network_id, 'net-p');
  assert.equal(idsCall.query.host_id, 'srv-1');
  assert.equal(dryRuns.length, 1);
  assert.equal(dryRuns[0].dry_run, true);
  assert.equal(dryRuns[0].network_id, 'net-p');
  assert.equal(dryRuns[0].review_ids.length, 200);
  const cap = byAttrId(modal(), 'groupCapNote');
  assert.ok(cap, 'capped selection shows a note');
  assert.match(cap.textContent, /200-review bulk limit/);
  assert.match(cap.textContent, /remaining 50/);
  assert.match(modal().textContent, /200 of 250/);
  const reason = byAttrId(modal(), 'bulkReason');
  const ack = byAttrId(modal(), 'bulkAck');
  const confirm = byAttrId(modal(), 'bulkConfirm');
  assert.ok(ack, 'protected hosts require acknowledgement');
  reason.value = 'known scanner noise';
  await reason.dispatch('input');
  assert.equal(confirm.disabled, true);
  ack.checked = true;
  await ack.dispatch('change');
  assert.equal(confirm.disabled, false);
  await confirm.click();
  await done;
  assert.equal(executes.length, 1);
  assert.equal(executes[0].confirmation_token, 'tok-dry');
  assert.equal(executes[0].expected_count, 200);
  assert.equal(executes[0].expected_selection_digest, 'dig-200');
  assert.equal(executes[0].reason, 'known scanner noise');
  assert.equal(executes[0].dry_run, undefined);

  // Second group: only active ids are sent; execution hits 428 -> protected confirmation.
  const done2 = act(cards[1], 'dismiss').click();
  for (let i = 0; i < 5 && !byAttrId(modal(), 'bulkReason'); i++) await tick();
  assert.deepEqual(dryRuns[1].review_ids, ['c1'], 'terminal reviews are never sent');
  assert.equal(byAttrId(modal(), 'groupCapNote'), undefined);
  const reason2 = byAttrId(modal(), 'bulkReason');
  reason2.value = 'camera ntp';
  await reason2.dispatch('input');
  const confirm2 = byAttrId(modal(), 'bulkConfirm');
  assert.equal(confirm2.disabled, false);
  const clicked = confirm2.click();
  for (let i = 0; i < 10 && !/protected hosts/.test(modal().textContent); i++) await tick();
  assert.match(modal().textContent, /Confirm change affecting protected hosts/);
  const box = find(modal(), e => e.tagName === 'INPUT' && e.attrs.type === 'checkbox')[0];
  const go = find(modal(), e => e.tagName === 'BUTTON' && e.textContent === 'Confirm change')[0];
  box.checked = true;
  await box.dispatch('change');
  await go.click();
  await clicked;
  await done2;
  for (let i = 0; i < 10 && executes.length < 3; i++) await tick();
  assert.equal(executes.length, 3);
  assert.equal(executes[1].confirmation_token, undefined);
  assert.equal(executes[2].confirmation_token, 'tok-428');
  assert.deepEqual(executes[2].review_ids, ['c1']);
}

// Read-only tokens never see Dismiss group….
{
  const me = state.me;
  state.me = { capabilities: ['read'], features: {}, networks: ['net-p'] };
  const params = { group_by: 'role' };
  const node = await T.viewReviews({ signal: new AbortController().signal, params, alive: () => true });
  assert.equal(find(node, e => e.dataset.act === 'dismiss').length, 0);
  assert.equal(find(node, e => e.dataset.act === 'expand').length, 2);
  state.me = me;
}

// ------------------------------------------------------------ Hosts: Group by Role
{
  const host = (id, role, pending = 0) => ({ id, network_id: 'net-p', display_name: id.toUpperCase(), role, mode: 'observe', pending_reviews: pending, active_ips: [], baseline_count: 0, updated_at: '2026-12-01T00:00:00Z' });
  handlers.length = 0;
  handlers.push(c => c.path === '/api/v1/hosts' ? json(200, { hosts: [host('srv-1', 'server', 2), host('srv-2', 'server'), host('ph-1', 'mobile'), host('cam-1', 'iot', 1), host('x-1', '')] }) : undefined);
  state.route = 'hosts';
  const params = { group: 'role' };
  state.params = params;
  const node = await T.viewHosts({ signal: new AbortController().signal, params });
  const toggle = byAttrId(node, 'hostsGroupRole');
  assert.equal(toggle.checked, true);
  const secs = find(node, e => e.className === 'role-section');
  assert.deepEqual(secs.map(s => s.dataset.role), ['server', 'infra', 'container', 'workstation', 'mobile', 'iot', 'vpn_client', 'unknown']);
  const count = role => find(secs.find(s => s.dataset.role === role), e => e.className === 'count-pill')[0].textContent;
  assert.deepEqual(['server', 'infra', 'mobile', 'iot', 'unknown'].map(count), ['2', '0', '1', '1', '1']);
  const head = role => find(secs.find(s => s.dataset.role === role), e => e.className.startsWith('role-head'))[0];
  const bodyOf = role => find(secs.find(s => s.dataset.role === role), e => e.className === 'role-body')[0];
  assert.equal(head('infra').disabled, true, 'empty roles are not expandable');
  assert.equal(bodyOf('infra').hidden, true);
  assert.equal(bodyOf('server').hidden, false);
  assert.match(head('server').textContent, /2 pending/);
  assert.equal(find(bodyOf('server'), e => e.tagName === 'TR' && e.className.includes('clickable')).length, 2);
  await head('server').click();
  assert.equal(bodyOf('server').hidden, true);
  assert.equal(head('server').getAttribute('aria-expanded'), 'false');
  // collapse state survives a redraw (toggle off and on again)
  toggle.checked = false;
  await toggle.dispatch('change');
  assert.equal(find(node, e => e.className === 'role-section').length, 0, 'flat table when ungrouped');
  assert.doesNotMatch(location.hash, /group=role/);
  toggle.checked = true;
  await toggle.dispatch('change');
  assert.match(location.hash, /group=role/);
  const secs2 = find(node, e => e.className === 'role-section');
  assert.equal(find(secs2[0], e => e.className === 'role-body')[0].hidden, true, 'server stays collapsed');
  assert.equal(find(secs2.find(s => s.dataset.role === 'mobile'), e => e.className === 'role-body')[0].hidden, false);
}

// ------------------------------------------------------------ follow-up probes
// A tiny server emulation for GET /api/v1/reviews (AND lists, exact blank
// protocol, status alias, search over display name).
const dataset = [
  { ...review('A', 'ws-2'), target: 'a.example.com', target_type: 'domain', trigger_reasons: ['first_seen', 'ids_alert'], display: 'WS 2' },
  { ...review('B', 'ws-2'), target: 'b.example.com', target_type: 'domain', trigger_reasons: ['ids_alert'], display: 'WS 2' },
  { ...review('P0', 'ws-1'), target: 'blank.example.com', l4_proto: '', dst_port: 0, display: 'WS 1' },
  { ...review('U0', 'ws-1'), target: 'udp.example.com', l4_proto: 'udp', dst_port: 0, display: 'WS 1' },
  { ...review('N0', 'ws-1'), target: 'none.example.com', l4_proto: 'none', dst_port: 0, display: 'WS 1' },
  { ...review('CAM', 'cam-1'), target: '203.0.113.9', display: 'Lobby Camera' },
];
const and = v => String(v || '').split(',').filter(Boolean);
function serveReviews(q) {
  const items = dataset.filter(r =>
    (!q.network_id || r.network_id === q.network_id) && (!q.host_id || r.host_id === q.host_id)
    && and(q.trigger_reason).every(x => r.trigger_reasons.includes(x))
    && and(q.domain).every(d => r.target === d || r.target.endsWith('.' + d))
    && (q.l4_proto === undefined || r.l4_proto === q.l4_proto.trim())
    && (q.dst_port === undefined || r.dst_port === Number(q.dst_port))
    && (!q.status || q.status === 'all' || (q.status === 'open' ? ['new', 'enriching', 'agent_triaged', 'needs_human'].includes(r.status) : r.status === q.status))
    && (!q.search || [r.target, r.host_id, r.display].join(' ').toLowerCase().includes(q.search.toLowerCase())));
  return { items: items.slice(0, Number(q.limit) || 50).map(({ display, ...r }) => r), total_count: items.length };
}
const grp = (key, label, filter, n = 1) => ({ key, label, subtitle: '', review_count: n, total_occurrences: n, host_count: 1, max_risk: 80,
  oldest_created_at: '2026-12-01T00:00:00Z', newest_updated_at: '2026-12-02T00:00:00Z', sample_targets: [], filter });
let groupsReply = null;
const dry = [], exec = [];
handlers.length = 0;
handlers.push(c => {
  if (c.path === '/api/v1/reviews/groups') return json(200, groupsReply);
  if (c.path === '/api/v1/reviews' && c.method === 'GET') return json(200, serveReviews(c.query));
  if (c.path === '/api/v1/reviews/bulk-dismiss') {
    if (c.body.dry_run) { dry.push(c.body); return json(200, { selected_count: c.body.review_ids.length, matched_count: c.body.review_ids.length, protected_hosts: [], selection_digest: 'd' }); }
    exec.push(c.body); return json(200, { dismissed_count: c.body.review_ids.length });
  }
  return json(200, {}); // meta refreshes etc.
});
const groupedView = async (params, me) => {
  state.params = params; state.route = 'reviews';
  return T.viewReviews({ signal: new AbortController().signal, params, alive: () => true });
};
const dismissVia = async (card, reason) => {
  const done = find(card, e => e.dataset.act === 'dismiss')[0].click();
  for (let i = 0; i < 10 && !byAttrId(modal(), 'bulkReason'); i++) await tick();
  const r = byAttrId(modal(), 'bulkReason'); r.value = reason; await r.dispatch('input');
  await byAttrId(modal(), 'bulkConfirm').click();
  await done;
};

// P1: trigger_reason group under a trigger_reason filter selects exactly [A].
{
  // Server filter already carries the base reason; also tolerate one that does not.
  for (const filter of [{ trigger_reasons: ['first_seen', 'ids_alert'] }, { trigger_reasons: ['ids_alert'] }]) {
    groupsReply = { total_groups: 1, total_reviews: 1, has_more: false, groups: [grp('reason:ids_alert', 'ids_alert', filter)] };
    const node = await groupedView({ status: 'open', group_by: 'trigger_reason', reason: 'first_seen', network_id: 'net-p' });
    const card = find(node, e => e.className === 'rg-card')[0];
    await find(card, e => e.dataset.act === 'expand')[0].click();
    const eq = lastCall(x => x.path === '/api/v1/reviews').query;
    assert.equal(eq.trigger_reason, 'first_seen,ids_alert', 'expand intersects reasons');
    assert.doesNotMatch(find(card, e => e.className === 'rg-body')[0].textContent, /null/); assert.equal(find(card, e => e.tagName === 'TR' && e.className.includes('clickable')).length, 1, 'expand shows only [A]');
    const before = dry.length;
    await dismissVia(card, 'noise');
    assert.deepEqual(dry[before].review_ids, ['A'], 'dry run selects exactly [A]');
    assert.deepEqual(exec[exec.length - 1].review_ids, ['A'], 'execution selects exactly [A]');
    await find(card, e => e.dataset.act === 'filter')[0].click();
    assert.equal(new URLSearchParams(location.hash.split('?')[1]).get('reason'), 'first_seen,ids_alert');
  }
  // Flat view with an intersected reason list: chips + bulk-filter guard, server gets the list.
  const params = { status: 'open', reason: 'first_seen,ids_alert', network_id: 'net-p' };
  state.params = params;
  const node = await T.viewReviews({ signal: new AbortController().signal, params, alive: () => true });
  assert.equal(lastCall(x => x.path === '/api/v1/reviews').query.trigger_reason, 'first_seen,ids_alert');
  assert.equal(find(node, e => e.tagName === 'TR' && e.className.includes('clickable')).length, 1);
  assert.equal(byAttrId(node, 'bulkDismissFilter').disabled, true);
  assert.ok(find(byAttrId(node, 'drillBar'), e => e.dataset.drill === 'reason').length);
}
// P1: domain group under a narrower domain filter selects exactly [A].
{
  groupsReply = { total_groups: 1, total_reviews: 1, has_more: false, groups: [grp('domain:example.com', 'example.com', { domains: ['a.example.com', 'example.com'] })] };
  const node = await groupedView({ status: 'open', group_by: 'domain', domain: 'a.example.com', network_id: 'net-p' });
  const card = find(node, e => e.className === 'rg-card')[0];
  const before = dry.length;
  await dismissVia(card, 'noise');
  assert.equal(lastCall(x => x.path === '/api/v1/reviews').query.domain, 'a.example.com,example.com');
  assert.deepEqual(dry[before].review_ids, ['A'], 'domain dry run selects exactly [A], not [A, B]');
  await find(card, e => e.dataset.act === 'filter')[0].click();
  assert.equal(new URLSearchParams(location.hash.split('?')[1]).get('domain'), 'a.example.com,example.com');
}
// P1: l4_proto is exact — blank '', 'udp' and the literal 'none' on port 0 are
// three distinct port / host_port groups; expand, preview, dismissal and the
// flat Filter view each select exactly that group's one review.
for (const dim of ['port', 'host_port']) {
  const pre = dim === 'host_port' ? { network_id: 'net-p', host_id: 'ws-1' } : {};
  const cases = [['', '(none)/0', 'P0'], ['udp', 'udp/0', 'U0'], ['none', 'none/0', 'N0']];
  groupsReply = { total_groups: 3, total_reviews: 3, has_more: false,
    groups: cases.map(([proto, label]) => grp(`${dim}:${proto}/0`, label, { ...pre, l4_proto: proto, dst_port: 0 })) };
  for (const [i, [proto, , id]] of cases.entries()) {
    const node = await groupedView({ status: 'open', group_by: dim, host_id: 'ws-1' });
    const card = find(node, e => e.className === 'rg-card')[i];
    await find(card, e => e.dataset.act === 'expand')[0].click();
    const ex = lastCall(x => x.path === '/api/v1/reviews');
    assert.equal(ex.query.l4_proto, proto, `${dim} ${JSON.stringify(proto)} expand sends the exact protocol`);
    assert.equal('l4_proto' in ex.query, true, 'l4_proto key is present');
    assert.equal(ex.query.dst_port, '0');
    const rows = find(card, e => e.tagName === 'TR' && e.className.includes('clickable'));
    assert.equal(rows.length, 1, `${dim} ${JSON.stringify(proto)} expand shows exactly 1 review`);
    const net = state.net; state.net = 'net-p';
    const d0 = dry.length, e0 = exec.length;
    await dismissVia(card, 'noise');
    assert.deepEqual(dry[d0].review_ids, [id], `${dim} ${JSON.stringify(proto)} preview selects exactly [${id}]`);
    assert.deepEqual(exec[e0].review_ids, [id], `${dim} ${JSON.stringify(proto)} dismissal selects exactly [${id}]`);
    state.net = net;
    await find(card, e => e.dataset.act === 'filter')[0].click();
    const hp = new URLSearchParams(location.hash.split('?')[1]);
    assert.equal(hp.has('l4_proto'), true);
    assert.equal(hp.get('l4_proto'), proto, 'route keeps the exact protocol');
    const fparams = Object.fromEntries(hp);
    state.params = fparams;
    const flat = await T.viewReviews({ signal: new AbortController().signal, params: fparams, alive: () => true });
    assert.equal(lastCall(x => x.path === '/api/v1/reviews').query.l4_proto, proto);
    const frows = find(flat, e => e.tagName === 'TR' && e.className.includes('clickable'));
    assert.equal(frows.length, 1, `${dim} ${JSON.stringify(proto)} flat filter shows exactly 1 review`);
    assert.equal(byAttrId(flat, 'bulkDismissFilter').disabled, true, 'protocol drill-down blocks filter dismissal');
    const bar = byAttrId(flat, 'drillBar');
    assert.match(bar.textContent, proto === '' ? /l4_proto=\(blank\)/ : new RegExp(`l4_proto=${proto} ×`));
    // Removing the protocol chip drops the key entirely (back to any protocol).
    await find(bar, e => e.dataset.drill === 'l4_proto')[0].click();
    assert.equal(new URLSearchParams(location.hash.split('?')[1]).has('l4_proto'), false);
  }
}
// No l4_proto key at all: every protocol on port 0 (any).
{
  const params = { status: 'open', host_id: 'ws-1', dst_port: '0' };
  state.params = params;
  const node = await T.viewReviews({ signal: new AbortController().signal, params, alive: () => true });
  const c = lastCall(x => x.path === '/api/v1/reviews');
  assert.equal('l4_proto' in c.query, false);
  assert.equal(find(node, e => e.tagName === 'TR' && e.className.includes('clickable')).length, 3);
}
// P2: flat search and status go to the server (display-name match is kept).
{
  for (const [status, sent] of [['open', 'open'], ['all', 'all'], ['needs_human', 'needs_human']]) {
    const params = { status, q: 'Lobby Camera' };
    state.params = params;
    const node = await T.viewReviews({ signal: new AbortController().signal, params, alive: () => true });
    const q = lastCall(x => x.path === '/api/v1/reviews').query;
    assert.equal(q.search, 'Lobby Camera');
    assert.equal(q.status, sent);
    assert.equal(find(node, e => e.tagName === 'TR' && e.className.includes('clickable')).length, 1, 'server match is not re-filtered away');
    assert.equal(byAttrId(node, 'bulkDismissFilter').disabled, true, 'search is not a bulk-filter field');
  }
}
// P2: switching networks drops a pinned drill-down network_id.
{
  state.route = 'reviews';
  state.params = { status: 'open', network_id: 'net-p', host_id: 'ws-1' };
  state.net = 'net-p';
  await T.onNetworkChange('net-q');
  assert.equal(state.params.network_id, undefined);
  assert.equal(state.params.host_id, 'ws-1');
  assert.equal(lastCall(x => x.path === '/api/v1/reviews').query.network_id, 'net-q');
  assert.doesNotMatch(location.hash, /network_id=net-p/);
  state.net = '';
}
// P3: grouped Next follows has_more (exact 50/50 boundary).
{
  const fifty = Array.from({ length: 50 }, (_, i) => grp('role:r' + i, 'r' + i, { role: 'server' }));
  for (const more of [false, true]) {
    groupsReply = { total_groups: more ? 51 : 50, total_reviews: 50, has_more: more, groups: fifty };
    const node = await groupedView({ status: 'open', group_by: 'role' });
    const next = find(node, e => e.dataset.page === 'next')[0];
    assert.equal(next.disabled, !more, `Next disabled=${!more} when has_more=${more}`);
  }
}
// P3: Inventory scopes to the selected network and discloses a capped list.
{
  const mk = (n, net) => Array.from({ length: n }, (_, i) => ({ id: 'h' + i, network_id: net, display_name: 'H' + i, role: i % 2 ? 'server' : 'iot', mode: 'observe',
    pending_reviews: 0, active_ips: [], baseline_count: 0, updated_at: '2026-12-01T00:00:00Z' }));
  for (const n of [200, 5]) {
    handlers.unshift(c => c.path === '/api/v1/hosts' ? json(200, { hosts: mk(n, 'net-p') }) : undefined);
    state.net = 'net-p'; state.route = 'hosts';
    const params = { group: 'role' };
    state.params = params;
    const node = await T.viewHosts({ signal: new AbortController().signal, params });
    assert.equal(lastCall(x => x.path === '/api/v1/hosts').query.network_id, 'net-p');
    const note = byAttrId(node, 'hostsCapNote');
    if (n === 200) {
      assert.ok(note, 'capped host list is disclosed');
      assert.match(note.textContent, /showing first 200/);
      const pill = find(node, e => e.className === 'count-pill')[0];
      assert.equal(pill.textContent, '100+');
    } else {
      assert.equal(note, undefined);
    }
    handlers.shift();
  }
  state.net = '';
}

console.log('review groups ui: ok');
process.exit(0);
