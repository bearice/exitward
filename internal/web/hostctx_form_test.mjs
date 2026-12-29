// Headless regression test for the Console Host Context editor (not embedded;
// run by TestConsoleHostContextForm via `node internal/web/hostctx_form_test.mjs`).
//
// Loads app.js against a minimal DOM stub, opens hostContextModal on a host
// whose context uses all four expected_egress target types and service
// strings containing "|", and checks that unchanged and summary-only submits
// round-trip every field (notably target_type) and omit unchanged notes.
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
  replaceChildren(...cs) { for (const c of [...this.childNodes]) c.remove(); for (const c of cs) this.appendChild(typeof c === 'string' ? new Text(c) : c); }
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
    const styleProps = {};
    this.style = { setProperty: (k, v) => { styleProps[k] = v; } };
    const cls = new Set();
    this.classList = { add: c => cls.add(c), remove: c => cls.delete(c), toggle: (c, on) => ((on ?? !cls.has(c)) ? cls.add(c) : cls.delete(c)), contains: c => cls.has(c) };
    if (this.tagName === 'INPUT' || this.tagName === 'TEXTAREA') this.value = '';
  }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === 'value' && (this.tagName === 'INPUT' || this.tagName === 'TEXTAREA')) this.value = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter(f => f !== fn); }
  dispatch(type, ev = {}) { const e = { preventDefault() {}, stopPropagation() {}, target: this, ...ev }; for (const fn of this.listeners[type] || []) fn(e); return e; }
  focus() {} select() {} blur() {}
  querySelector() { return null; }
  get children() { return this.childNodes.filter(c => c instanceof Element); }
}
class OptionElement extends Element {
  get value() { return this.getAttribute('value') ?? this.textContent; }
}
// <select>: value reflects a real <option>; assigning a value with no matching
// option selects nothing (as browsers do), so a dropped option is detectable.
class SelectElement extends Element {
  constructor() { super('select'); this.selectedIndex = -1; }
  get options() { return walk(this).filter(e => e instanceof OptionElement); }
  get value() { const o = this.options; if (!o.length) return ''; return (o[this.selectedIndex] || o[0]).value; }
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
};
const storage = () => { const m = new Map(); return { getItem: k => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k) }; };
Object.assign(globalThis, {
  Node, Element, Text, document,
  localStorage: storage(), sessionStorage: storage(),
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  location: { hash: '' },
  setInterval: () => 0, clearInterval() {},
  window: { addEventListener() {} },
  __exitwardConsoleTest: {},
});

const here = dirname(fileURLToPath(import.meta.url));
vm.runInThisContext(readFileSync(join(here, 'app.js'), 'utf8'), { filename: 'app.js' });
const { hostContextModal } = globalThis.__exitwardConsoleTest;
assert.equal(typeof hostContextModal, 'function', 'test hook did not expose hostContextModal');

// ------------------------------------------------------------ helpers
const modal = () => document.querySelector('#modal');
const find = (pred) => walk(modal()).filter(pred);
const field = (name) => {
  const els = find(e => e.dataset.ctxField === name);
  assert.ok(els.length, `field ${name} not found`);
  return els[0];
};
const submit = () => {
  const form = find(e => e.tagName === 'FORM')[0];
  assert.ok(form, 'form not rendered');
  form.dispatch('submit');
};
async function run(host, edit) {
  const p = hostContextModal(host);
  let failure = null;
  p.catch(e => { failure = e; });
  await Promise.resolve();
  if (failure) throw failure;
  if (edit) edit();
  submit();
  return p;
}

// What the server returns for a host (canonical form: domain_suffix targets
// are stored without the "*." prefix; ports/description may be omitted).
const host = {
  id: 'ws-1', display_name: 'ws-1', context_version: 7, notes: 'legacy free text',
  context: {
    summary: 'Build worker', os: 'linux', owner: 'team-a', tags: ['build', 'ci'],
    services: [
      { name: 'api | v2', ports: [443, 8443], description: 'front | back proxy' },
      { name: 'sshd' },
    ],
    expected_egress: [
      { target: 'example.com', target_type: 'domain_suffix', proto: 'tcp', ports: [443], purpose: 'cdn | assets' },
      { target: 'pkg.example.org', target_type: 'domain', proto: 'any' },
      { target: '192.0.2.10', target_type: 'raw_ip', proto: 'udp', ports: [53], purpose: 'resolver' },
      { target: '198.51.100.0/24', target_type: 'cidr', proto: 'any', purpose: 'partner range' },
    ],
    triage_guidance: 'Escalate | anything else.',
  },
};
const expectedContext = {
  summary: 'Build worker', os: 'linux', owner: 'team-a', triage_guidance: 'Escalate | anything else.',
  tags: ['build', 'ci'],
  services: [
    { name: 'api | v2', ports: [443, 8443], description: 'front | back proxy' },
    { name: 'sshd', ports: [], description: '' },
  ],
  expected_egress: [
    { target: 'example.com', target_type: 'domain_suffix', proto: 'tcp', ports: [443], purpose: 'cdn | assets' },
    { target: 'pkg.example.org', target_type: 'domain', proto: 'any', ports: [], purpose: '' },
    { target: '192.0.2.10', target_type: 'raw_ip', proto: 'udp', ports: [53], purpose: 'resolver' },
    { target: '198.51.100.0/24', target_type: 'cidr', proto: 'any', ports: [], purpose: 'partner range' },
  ],
};

// 1. Unchanged submit: every field round-trips; notes omitted.
{
  const body = await run(host);
  assert.deepEqual(body.context, expectedContext);
  assert.equal(body.expected_context_version, 7);
  assert.ok(!('notes' in body), 'unchanged notes must be omitted');
}

// 2. Summary-only edit: only summary changes.
{
  const body = await run(host, () => { field('summary').value = 'Build worker (nightly)'; });
  assert.deepEqual(body.context, { ...expectedContext, summary: 'Build worker (nightly)' });
  assert.ok(!('notes' in body), 'unchanged notes must be omitted');
}

// 3. A "*.example.com" suffix typed by an operator keeps its explicit type,
//    and legacy target_type "ip" is presented and saved as raw_ip.
{
  const h2 = { ...host, context: { expected_egress: [
    { target: '*.example.com', target_type: 'domain_suffix', proto: 'any' },
    { target: '203.0.113.5', target_type: 'ip', proto: 'tcp', ports: [22] },
  ] } };
  const body = await run(h2);
  assert.deepEqual(body.context.expected_egress, [
    { target: '*.example.com', target_type: 'domain_suffix', proto: 'any', ports: [], purpose: '' },
    { target: '203.0.113.5', target_type: 'raw_ip', proto: 'tcp', ports: [22], purpose: '' },
  ]);
}

// 4. Notes are sent only when edited.
{
  const body = await run(host, () => { field('notes').value = 'updated notes'; });
  assert.equal(body.notes, 'updated notes');
}

// 5. Row editor: adding a blank row is ignored; removing a row drops it; a
//    new row's type select offers exactly the four canonical types.
{
  const body = await run(host, () => {
    find(e => e.dataset.ctxAdd === 'expected_egress')[0].dispatch('click');
    const rows = find(e => e.dataset.ctxRow === 'expected_egress');
    assert.equal(rows.length, 5);
    const sel = walk(rows[4]).find(e => e.dataset.ctxField === 'target_type');
    assert.deepEqual(sel.options.map(o => o.value), ['domain', 'domain_suffix', 'raw_ip', 'cidr']);
    walk(rows[1]).find(e => e.dataset.ctxRemove === 'expected_egress').dispatch('click');
  });
  assert.deepEqual(body.context.expected_egress, [expectedContext.expected_egress[0], ...expectedContext.expected_egress.slice(2)]);
  assert.deepEqual(body.context.services, expectedContext.services);
}

// 6. Invalid ports surface an error and do not resolve.
{
  let resolved = false;
  const p = hostContextModal(host).then(() => { resolved = true; });
  walk(find(e => e.dataset.ctxRow === 'services')[0]).find(e => e.dataset.ctxField === 'ports').value = '443, 70000';
  submit();
  await Promise.resolve();
  assert.equal(resolved, false, 'invalid ports must not submit');
  const errBox = find(e => e.className === 'error-box')[0];
  assert.match(errBox.textContent, /invalid port "70000"/);
  find(e => e.tagName === 'BUTTON' && e.textContent === 'Cancel')[0].dispatch('click');
  await p;
}

console.log('hostctx form: ok');
