/* Exitward Console — dependency-free SPA served from embed.FS.
 * All server data is rendered via textContent / DOM nodes (never raw innerHTML)
 * except the JSON highlighter, which HTML-escapes before adding markup. */
(() => {
  'use strict';

  // ------------------------------------------------------------------ constants
  const OPEN_STATUSES = ['new', 'enriching', 'agent_triaged', 'needs_human'];
  const ALL_STATUSES = [...OPEN_STATUSES, 'approved', 'denied', 'suppressed'];
  const KNOWN_REASONS = ['raw_ip', 'no_sni', 'first_seen', 'ids_alert', 'ti_hit', 'beacon_suspected', 'newly_registered_domain', 'sni_is_ip'];
  const TEMP_TTLS = [[3600, '1 hour'], [4 * 3600, '4 hours'], [8 * 3600, '8 hours'], [24 * 3600, '24 hours']];
  const SUPPRESS_TTLS = [[24 * 3600, '24 hours'], [7 * 24 * 3600, '7 days'], [30 * 24 * 3600, '30 days'], [0, 'Permanent']];
  const NARROW_TARGETS = ['domain_exact', 'domain_suffix', 'ip'];
  const SUPPRESS_NOTE = 'Suppression silences review/alert creation only. Egress policy is unchanged and suppressed signals are still recorded.';
  const DESIRED_NOTE = 'Desired policy (enforcement activates in Phase 3)';
  const PAGE_MAX = 200; // server-side NormalizeLimit cap
  const REFRESH_MS = 30000;
  const ONLINE_MS = 2 * 60 * 1000;
  const STALE_MS = 10 * 60 * 1000;

  const ROUTES = {
    overview: { title: 'Overview', view: viewOverview },
    reviews: { title: 'Review Inbox', view: viewReviews },
    hosts: { title: 'Hosts', view: viewHosts },
    flows: { title: 'Flows', view: viewFlows },
    gateways: { title: 'Gateways', view: viewGateways },
    policies: { title: 'Policies', view: viewPolicies },
    suppressions: { title: 'Signal Suppressions', view: viewSuppressions },
    triage: { title: 'Triage Rules', view: viewTriageRules },
    audit: { title: 'Audit Log', view: viewAudit },
  };

  // ------------------------------------------------------------------ state
  const state = {
    token: sessionStorage.getItem('exitward_token') || localStorage.getItem('exitward_token') || '',
    net: localStorage.getItem('exitward_net') || '',
    route: 'overview',
    params: {},
    seq: 0,
    controller: null,
    networks: [],
    refreshTimer: null,
    lastUpdated: null,
    sort: {},
    me: null,
    // `${network_id}/${host_id}` -> display_name, filled from every
    // /api/v1/hosts response so views can label hosts by name (Issue #22).
    hostNames: new Map(),
    hostNamesAt: 0,
    hostNamesLoading: null,
  };

  const $ = (sel, root = document) => root.querySelector(sel);

  // ------------------------------------------------------------------ DOM helper
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'style' && typeof v === 'object') {
          for (const [sk, sv] of Object.entries(v)) {
            if (sk.startsWith('--')) el.style.setProperty(sk, sv);
            else el.style[sk] = sv;
          }
        }
        else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else if (k === 'dataset') Object.assign(el.dataset, v);
        else if (k in el && typeof v !== 'string') el[k] = v;
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    appendChildren(el, children);
    return el;
  }
  function appendChildren(el, children) {
    for (const c of children.flat(Infinity)) {
      if (c === null || c === undefined || c === false) continue;
      el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
    }
  }

  // ------------------------------------------------------------------ formatters
  const nf = new Intl.NumberFormat();
  const fmtNum = n => (n === null || n === undefined || Number.isNaN(n)) ? '—' : nf.format(n);
  function fmtBytes(b) {
    b = Number(b) || 0;
    if (b < 1024) return b + ' B';
    const u = ['KB', 'MB', 'GB', 'TB', 'PB'];
    let i = -1;
    do { b /= 1024; i++; } while (b >= 1024 && i < u.length - 1);
    return b.toFixed(b >= 100 ? 0 : b >= 10 ? 1 : 2) + ' ' + u[i];
  }
  function fmtDur(sec) {
    sec = Number(sec) || 0;
    if (sec < 60) return sec + 's';
    if (sec < 3600) return Math.floor(sec / 60) + 'm ' + (sec % 60) + 's';
    if (sec < 86400) return Math.floor(sec / 3600) + 'h ' + Math.floor((sec % 3600) / 60) + 'm';
    return Math.floor(sec / 86400) + 'd ' + Math.floor((sec % 86400) / 3600) + 'h';
  }
  function parseTs(s) {
    if (!s) return null;
    const t = Date.parse(s);
    if (Number.isNaN(t) || t <= 0 || s.startsWith('0001-')) return null;
    return t;
  }
  function fmtAbs(s) {
    const t = parseTs(s);
    if (!t) return '—';
    const d = new Date(t);
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }
  function fmtRel(s) {
    const t = parseTs(s);
    if (!t) return '—';
    let diff = (Date.now() - t) / 1000;
    const future = diff < 0;
    diff = Math.abs(diff);
    let out;
    if (diff < 45) out = 'just now';
    else if (diff < 3600) out = Math.round(diff / 60) + 'm';
    else if (diff < 86400) out = Math.round(diff / 3600) + 'h';
    else if (diff < 86400 * 30) out = Math.round(diff / 86400) + 'd';
    else return fmtAbs(s).slice(0, 10);
    if (out === 'just now') return out;
    return future ? 'in ' + out : out + ' ago';
  }
  const timeEl = s => h('span', { class: 'nowrap', title: fmtAbs(s) }, fmtRel(s));

  // ------------------------------------------------------------------ badges
  function riskLevel(score) {
    if (score >= 75) return { cls: 'crit', label: 'Critical', color: 'var(--crit)' };
    if (score >= 45) return { cls: 'med', label: 'Elevated', color: 'var(--med)' };
    return { cls: 'ok', label: 'Low', color: 'var(--ok)' };
  }
  function riskMeter(score) {
    const lv = riskLevel(score);
    return h('span', { class: 'risk', title: `${lv.label} risk (${score})` },
      h('span', { class: 'score', style: { color: lv.color } }, score),
      h('span', { class: 'bar' }, h('i', { style: { width: Math.max(4, Math.min(100, score)) + '%', '--c': lv.color } })));
  }
  const STATUS_STYLE = {
    new: 'b-info', enriching: 'b-info', agent_triaged: 'b-med', needs_human: 'b-high',
    approved: 'b-ok', denied: 'b-crit', suppressed: 'b-mute',
  };
  const statusLabel = s => (s || '').replace(/_/g, ' ');
  const statusBadge = s => h('span', { class: 'badge dot ' + (STATUS_STYLE[s] || 'b-mute') }, statusLabel(s));
  const badge = (text, cls = 'b-mute', title) => h('span', { class: 'badge ' + cls, title }, text);
  const tag = t => h('span', { class: 'tag' }, t);
  const REASON_STYLE = { ids_alert: 'b-crit', ti_hit: 'b-crit', raw_ip: 'b-high', newly_registered_domain: 'b-high', no_sni: 'b-med', first_seen: 'b-info' };
  const reasonBadge = r => badge(r, REASON_STYLE[r] || 'b-mute');
  function sevClass(sev) {
    const s = String(sev || '').toLowerCase();
    if (['1', 'critical', 'high'].includes(s)) return 'crit';
    if (['2', 'medium', 'warning'].includes(s)) return 'med';
    return 'info';
  }
  function actionBadge(a) {
    const s = String(a || '').toLowerCase();
    const cls = s.includes('deny') || s.includes('block') ? 'b-crit'
      : s.includes('temp') || s.includes('investigate') ? 'b-med'
        : s.includes('allow') || s.includes('approve') ? 'b-ok' : 'b-info';
    return badge(a || '—', cls);
  }

  function copyable(text, display) {
    return h('span', {
      class: 'copy mono', title: 'Click to copy',
      onclick: e => { e.stopPropagation(); navigator.clipboard?.writeText(text).then(() => toast('Copied')); },
    }, display ?? text);
  }

  function jsonView(raw) {
    let text = raw;
    if (typeof raw !== 'string') text = JSON.stringify(raw, null, 2);
    else {
      try { text = JSON.stringify(JSON.parse(raw), null, 2); } catch { /* keep raw */ }
    }
    const esc = String(text ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const pre = h('pre', { class: 'json' });
    pre.innerHTML = esc.replace(
      /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g,
      (m, str, colon, lit, num) => {
        if (str) return colon ? `<span class="k">${str}</span>${colon}` : `<span class="s">${str}</span>`;
        if (lit) return `<span class="b">${lit}</span>`;
        return `<span class="n">${num}</span>`;
      });
    return pre;
  }
  function tryParse(s) { try { return JSON.parse(s); } catch { return null; } }

  function toast(msg, isErr) {
    const t = h('div', { class: 'toast' + (isErr ? ' err' : '') }, msg);
    $('#toasts').appendChild(t);
    setTimeout(() => t.remove(), 2600);
  }

  // ------------------------------------------------------------------ API
  class AuthError extends Error {}
  async function api(path, params, signal) {
    const url = new URL(path, location.origin);
    for (const [k, v] of Object.entries(params || {})) {
      if (v === null || v === undefined) continue;
      // l4_proto is the one exact-value filter where '' is meaningful (a
      // blank protocol): present-but-empty selects it, absent means any.
      if (v !== '' || k === 'l4_proto') url.searchParams.set(k, v);
    }
    const res = await fetch(url, { headers: { Authorization: 'Bearer ' + state.token }, signal });
    if (res.status === 401) throw new AuthError('Token rejected (401)');
    if (!res.ok) {
      let msg = res.statusText;
      try { msg = (await res.json()).error || msg; } catch { /* ignore */ }
      throw new Error(`HTTP ${res.status}: ${msg}`);
    }
    return res.json();
  }
  // Pages through offset-capable endpoints up to `max` rows.
  async function apiAll(path, key, params, max, signal) {
    const out = [];
    for (let offset = 0; offset < max; offset += PAGE_MAX) {
      const data = await api(path, { ...params, limit: PAGE_MAX, offset }, signal);
      const rows = data[key] || [];
      out.push(...rows);
      if (rows.length < PAGE_MAX) break;
    }
    return out;
  }
  class ApiError extends Error {
    constructor(status, data) {
      super(`HTTP ${status}: ${(data && data.error) || 'request failed'}`);
      this.status = status; this.data = data || {}; this.code = this.data.code || '';
    }
  }
  const newKey = () => (crypto.randomUUID ? crypto.randomUUID() : String(Date.now()) + Math.random().toString(16).slice(2));
  async function apiWrite(method, path, body, idemKey, signal) {
    const headers = { Authorization: 'Bearer ' + state.token, 'Content-Type': 'application/json' };
    if (idemKey) headers['Idempotency-Key'] = idemKey;
    const res = await fetch(new URL(path, location.origin), { method, headers, body: body ? JSON.stringify(body) : undefined, signal });
    let data = null;
    try { data = await res.json(); } catch { /* empty */ }
    if (res.status === 401) throw new AuthError('Token rejected (401)');
    if (!res.ok) throw new ApiError(res.status, data);
    return data;
  }
  // ------------------------------------------------------------------ host display names
  const hostKey = (netId, hostId) => `${netId || ''}/${hostId || ''}`;
  // Records display names from a hosts response. `complete` marks an
  // unfiltered load, which satisfies ensureHostNames for this refresh cycle.
  function recordHosts(hosts, { complete = false } = {}) {
    for (const x of hosts || []) {
      if (!x || !x.id) continue;
      const k = hostKey(x.network_id, x.id);
      if (typeof x.display_name === 'string' && x.display_name.trim()) state.hostNames.set(k, x.display_name);
      else state.hostNames.delete(k);
    }
    if (complete) state.hostNamesAt = Date.now();
  }
  // Lazily loads host names for views that never fetch hosts themselves.
  // Never rejects: a failure only means rows fall back to raw host ids.
  async function ensureHostNames(signal) {
    if (state.hostNamesAt && Date.now() - state.hostNamesAt < REFRESH_MS) return;
    if (!state.hostNamesLoading) {
      state.hostNamesLoading = api('/api/v1/hosts', { limit: PAGE_MAX }, signal)
        .then(d => recordHosts(d && d.hosts, { complete: true }), () => {})
        .finally(() => { state.hostNamesLoading = null; });
    }
    await state.hostNamesLoading;
  }
  function hostLabel(netId, hostId) {
    const name = state.hostNames.get(hostKey(netId, hostId));
    return typeof name === 'string' && name.trim() ? name : (hostId || '');
  }
  // Plain-text form for modal copy: "name (id)", or just the id.
  function hostText(netId, hostId) {
    const label = hostLabel(netId, hostId);
    return label && label !== hostId ? `${label} (${hostId})` : (hostId || '');
  }
  // Table/detail cell: display name as primary text (raw id in title) and the
  // compact monospace id as secondary text only when they differ. Rendered
  // through h()/text nodes only.
  function hostPrimarySecondary(netId, hostId, { href, extra } = {}) {
    const label = hostLabel(netId, hostId) || '—';
    const primary = h('div', { class: 'primary trunc', title: hostId || null },
      href ? h('a', { href, onclick: e => e.stopPropagation() }, label) : label);
    return h('div', { class: 'host-cell' }, primary,
      hostId && label !== hostId ? h('div', { class: 'secondary mono host-id trunc', title: hostId }, hostId) : null,
      extra ? h('div', { class: 'secondary trunc', title: String(extra) }, extra) : null);
  }
  // Scope cell for policies / suppressions / exemptions.
  function scopeCell(r) {
    const id = r.scope_id || '';
    if (r.scope_type === 'host' && id) {
      const label = hostLabel(r.network_id, id);
      return h('div', null, h('div', null, r.scope_type),
        h('div', { class: 'secondary trunc', title: id }, label + ' @ ' + r.network_id),
        label !== id ? h('div', { class: 'secondary mono host-id trunc', title: id }, id) : null);
    }
    return h('div', null, h('div', null, r.scope_type), h('div', { class: 'secondary trunc', title: (id || '—') + ' @ ' + r.network_id }, (id || '—') + ' @ ' + r.network_id));
  }
  const scopeText = r => r.scope_type === 'host' && r.scope_id ? hostText(r.network_id, r.scope_id) : (r.scope_id || '');

  const can = cap => !!(state.me && (state.me.capabilities || []).includes(cap));
  const canWrite = () => !!(state.me && state.me.features && state.me.features.policy_writes);
  async function loadWhoAmI() {
    try { state.me = await api('/api/v1/whoami'); } catch (err) {
      if (err instanceof AuthError) throw err;
      state.me = null; // older server: read-only console
    }
  }

  // ------------------------------------------------------------------ modal
  function closeModal() { state.modalDone = null; $('#modal').hidden = true; $('#modalBackdrop').hidden = true; $('#modal').replaceChildren(); }
  // Escape / backdrop: resolve any pending prompt as cancelled.
  function dismissModal() { const d = state.modalDone; if (d) d(null); else closeModal(); }
  function openModal(...children) {
    $('#modal').replaceChildren(...children.filter(c => c !== null && c !== undefined && c !== false));
    $('#modal').hidden = false; $('#modalBackdrop').hidden = false;
  }
  function impactList(pv) {
    const label = id => hostLabel(pv.network_id, id);
    const rows = (pv.affected_hosts || []).slice(0, 25);
    if (!rows.length) return h('div', { class: 'muted small' }, 'No host verdicts change.');
    return h('div', { class: 'impact' }, rows.map(x => h('div', { class: 'impact-row' },
      h('b', { title: x.host_id }, label(x.host_id)), label(x.host_id) !== x.host_id ? h('span', { class: 'mono muted' }, x.host_id) : null, x.protected ? badge('protected', 'b-high') : null, x.indirect ? badge('indirect', 'b-mute') : null,
      x.mode_before || x.mode_after ? h('span', { class: 'mono' }, `mode ${x.mode_before || '—'} → ${x.mode_after || '—'}`) : null,
      x.probe_target ? h('span', { class: 'mono muted' }, x.probe_target) : null,
      x.verdict_before || x.verdict_after ? h('span', { class: 'mono' }, `${x.verdict_before || '—'} → ${x.verdict_after || '—'}`) : null)),
    (pv.affected_hosts || []).length > rows.length ? h('div', { class: 'muted small' }, `…and ${pv.affected_hosts.length - rows.length} more`) : null);
  }
  const isSuppressionOp = op => /signal_suppression|flow_exemption|agent_alert_filter|triage_settings/.test(op || '');
  // Two-step protected-host confirmation. Resolves true to proceed.
  function confirmProtected(pv) {
    return new Promise(resolve => {
      const done = v => { closeModal(); resolve(v); };
      state.modalDone = done;
      const ack = h('input', { type: 'checkbox' });
      const go = h('button', { class: 'btn btn-primary', disabled: true, onclick: () => done(true) }, 'Confirm change');
      ack.addEventListener('change', () => { go.disabled = !ack.checked; });
      openModal(
        h('h3', null, 'Confirm change affecting protected hosts'),
        h('div', { class: 'warn' }, isSuppressionOp(pv.operation)
          ? `This ${pv.operation} affects protected scope(s): ${(pv.protected_hosts || []).map(x => hostText(pv.network_id, x)).join(', ')}.`
          : `This ${pv.operation} changes the desired policy for protected host(s): ${(pv.protected_hosts || []).map(x => hostText(pv.network_id, x)).join(', ')}.`),
        h('div', null, pv.summary || ''),
        isSuppressionOp(pv.operation) ? null : section('Affected hosts', impactList(pv)),
        h('div', { class: 'muted small' }, `State version ${pv.state_version}. The confirmation is single-use, bound to this exact operation and state, and expires ${pv.confirmation_expires_at ? fmtRel(pv.confirmation_expires_at) : 'soon'}. ${isSuppressionOp(pv.operation) ? (/signal_suppression/.test(pv.operation) ? SUPPRESS_NOTE : TRIAGE_NOTE) : DESIRED_NOTE + '.'}`),
        h('label', { class: 'check' }, ack, ' I understand this affects protected hosts'),
        h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => done(false) }, 'Cancel'), go));
    });
  }
  // Performs a policy write with idempotency + protected-host confirmation.
  async function policyWrite(method, path, body, { success = 'Saved' } = {}) {
    const key = newKey();
    try {
      let res;
      try {
        res = await apiWrite(method, path, body, key);
      } catch (err) {
        if (!(err instanceof ApiError) || err.status !== 428 || !err.data.preview) throw err;
        const pv = err.data.preview;
        if (!(await confirmProtected(pv))) { toast('Cancelled'); return null; }
        res = await apiWrite(method, path, { ...(body || {}), confirmation_token: pv.confirmation_token }, key);
      }
      toast(res && res.summary ? `${success}: ${res.summary}` : success);
      return res;
    } catch (err) {
      if (err instanceof AuthError) { logout(err.message); return null; }
      const hint = err.code === 'stale_review' || err.code === 'state_conflict' || err.code === 'stale_host' ? ' — reload and retry'
        : err.code === 'selection_changed' ? ' — the matching reviews changed; preview again' : '';
      toast(err.message + hint, true);
      return null;
    }
  }
  function promptModal({ title, fields, submit = 'Submit', note }) {
    return new Promise(resolve => {
      const done = v => { closeModal(); resolve(v); };
      state.modalDone = done;
      const inputs = {};
      const form = h('form', { style: { display: 'grid', gap: '12px' }, onsubmit: e => {
        e.preventDefault();
        const out = {};
        for (const [k, el] of Object.entries(inputs)) out[k] = el.type === 'number' ? Number(el.value) : el.type === 'checkbox' ? el.checked : el.value;
        done(out);
      } },
      fields.map(f => {
        const el = f.type === 'select' ? h('select', null, f.options.map(([v, l]) => h('option', { value: v, selected: v === f.value }, l)))
          : f.type === 'textarea' ? h('textarea', { maxlength: f.max || 1000, required: f.required || null, rows: f.rows || null, placeholder: f.placeholder || null })
            : f.type === 'checkbox' ? h('input', { type: 'checkbox', checked: !!f.value })
              : h('input', { type: f.type || 'text', value: f.value ?? '', min: f.min, max: f.max, step: f.step, required: f.required || null, placeholder: f.placeholder || null });
        if (f.type === 'textarea') el.value = f.value ?? '';
        inputs[f.key] = el;
        if (f.type === 'checkbox') return h('label', { class: 'check' }, el, ' ' + f.label);
        return h('label', { class: 'field' }, h('span', null, f.label), el);
      }),
      note ? h('div', { class: 'muted small' }, note) : null,
      h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => done(null) }, 'Cancel'), h('button', { class: 'btn btn-primary', type: 'submit' }, submit)));
      openModal(h('h3', null, title), form);
    });
  }

  const netParam = () => (state.net ? { network_id: state.net } : {});
  const inNet = r => !state.net || r.network_id === state.net;

  // ------------------------------------------------------------------ routing
  function parseHash() {
    const raw = location.hash.replace(/^#\/?/, '');
    const [name, qs] = raw.split('?');
    return { name: ROUTES[name] ? name : 'overview', params: Object.fromEntries(new URLSearchParams(qs || '')) };
  }
  function buildHash(name, params) {
    const qs = new URLSearchParams(Object.entries(params || {}).filter(([k, v]) => v != null && (v !== '' || k === 'l4_proto'))).toString();
    return '#/' + name + (qs ? '?' + qs : '');
  }
  function go(name, params) { location.hash = buildHash(name, params); }
  // Update params in the URL without re-fetching (for client-side state).
  function setParams(patch) {
    Object.assign(state.params, patch);
    for (const k of Object.keys(state.params)) if (state.params[k] == null || (state.params[k] === '' && k !== 'l4_proto')) delete state.params[k];
    history.replaceState(null, '', buildHash(state.route, state.params));
  }

  // ------------------------------------------------------------------ rendering
  function loadingSkeleton(rows = 6) {
    return h('div', { class: 'card' }, h('div', { class: 'loading' },
      Array.from({ length: rows }, (_, i) => h('div', { class: 'skeleton', style: { width: (95 - (i % 3) * 15) + '%' } }))));
  }

  async function render({ silent = false } = {}) {
    if (state.controller) state.controller.abort();
    const controller = new AbortController();
    state.controller = controller;
    const seq = ++state.seq;
    const route = ROUTES[state.route];
    $('#pageTitle').textContent = route.title;
    document.title = route.title + ' · Exitward';
    document.querySelectorAll('#nav a').forEach(a => a.classList.toggle('active', a.dataset.route === state.route));
    const view = $('#view');
    const scrollY = window.scrollY;
    if (!silent) view.replaceChildren(loadingSkeleton());
    $('#refreshBtn').classList.add('spinning');
    try {
      const node = await route.view({ signal: controller.signal, params: state.params, alive: () => seq === state.seq });
      if (seq !== state.seq) return;
      view.replaceChildren(node);
      if (silent) window.scrollTo(0, scrollY);
      state.lastUpdated = Date.now();
      updateLastUpdated();
    } catch (err) {
      if (err.name === 'AbortError' || seq !== state.seq) return;
      if (err instanceof AuthError) return logout(err.message);
      view.replaceChildren(h('div', { class: 'error-box' }, 'Failed to load: ' + err.message));
    } finally {
      if (seq === state.seq) $('#refreshBtn').classList.remove('spinning');
    }
  }

  function updateLastUpdated() {
    $('#lastUpdated').textContent = state.lastUpdated ? 'Updated ' + fmtRel(new Date(state.lastUpdated).toISOString()) : '';
  }

  // Generic sortable table.
  function dataTable({ id, columns, rows, onRow, empty = 'No data', selected }) {
    const sort = state.sort[id] || {};
    const col = columns.find(c => c.key === sort.key);
    let data = rows.slice();
    if (col && col.sort) {
      const dir = sort.dir === 'asc' ? 1 : -1;
      data.sort((a, b) => {
        const va = col.sort(a), vb = col.sort(b);
        return (va > vb ? 1 : va < vb ? -1 : 0) * dir;
      });
    }
    // Focusable scroll region: keyboard users can scroll a table wider than its card.
    const wrap = h('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': (id ? id + ' ' : '') + 'table' });
    const draw = () => {
      const thead = h('thead', null, h('tr', null, columns.map(c => {
        const active = sort.key === c.key;
        return h('th', {
          class: (c.sort ? 'sortable ' : '') + (c.num ? 'num' : ''),
          onclick: c.sort ? () => {
            state.sort[id] = { key: c.key, dir: active && sort.dir === 'desc' ? 'asc' : 'desc' };
            wrap.replaceWith(dataTable({ id, columns, rows, onRow, empty, selected }));
          } : null,
        }, c.label, active ? h('span', { class: 'arrow' }, sort.dir === 'asc' ? '↑' : '↓') : null);
      })));
      const tbody = h('tbody', null, data.map(r => h('tr', {
        class: (onRow ? 'clickable ' : '') + (selected && selected(r) ? 'sel' : ''),
        onclick: onRow ? e => { if (!fromInteractive(e)) onRow(r); } : null,
      }, columns.map(c => h('td', { class: (c.num ? 'num ' : '') + (c.cls || '') }, c.render ? c.render(r) : r[c.key])))));
      wrap.replaceChildren(h('table', null, thead, tbody));
      if (!data.length) wrap.appendChild(emptyState(empty));
    };
    draw();
    return wrap;
  }
  // Clicks on controls inside a clickable row never open the row drawer.
  const INTERACTIVE = 'a, button, input, select, textarea, label, summary, details, .copy';
  function fromInteractive(e) {
    for (let n = e && e.target; n && n.tagName !== 'TR'; n = n.parentNode) {
      if (typeof n.matches === 'function' && n.matches(INTERACTIVE)) return true;
    }
    return false;
  }
  function emptyState(msg, icon = '∅') {
    return h('div', { class: 'empty' }, h('div', { class: 'big' }, icon), msg);
  }
  function card(title, body, { actions, flush } = {}) {
    return h('section', { class: 'card' },
      title ? h('div', { class: 'card-head' }, h('h3', null, title), h('span', { class: 'spacer' }), actions || null) : null,
      h('div', { class: 'card-body' + (flush ? ' flush' : '') }, body));
  }
  // hasMore (when the server reports it) is authoritative for Next.
  function pager({ offset, count, limit, onPage, hasMore }) {
    const more = hasMore === undefined ? count >= limit : !!hasMore;
    return h('div', { class: 'pager' },
      h('span', { class: 'muted small' }, count ? `Rows ${offset + 1}–${offset + count}` : 'No rows'),
      h('button', { class: 'btn btn-sm', dataset: { page: 'prev' }, disabled: offset === 0, onclick: () => onPage(Math.max(0, offset - limit)) }, '← Prev'),
      h('button', { class: 'btn btn-sm', dataset: { page: 'next' }, disabled: !more, onclick: () => onPage(offset + limit) }, 'Next →'));
  }
  function debounce(fn, ms) {
    let t;
    return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
  }
  function hbars(items, { color, fmt = fmtNum, onClick } = {}) {
    if (!items.length) return emptyState('Nothing to show');
    const max = Math.max(...items.map(i => i.value), 1);
    return h('div', { class: 'hbars' }, items.map(i => h('div', {
      class: 'hbar', style: onClick ? { cursor: 'pointer' } : null, onclick: onClick ? () => onClick(i) : null, title: i.title || i.name,
    },
      h('span', { class: 'name' }, i.label || i.name),
      h('span', { class: 'track' }, h('i', { style: { width: (i.value / max * 100) + '%', '--c': i.color || color || 'var(--accent)' } })),
      h('span', { class: 'v' }, fmt(i.value)))));
  }
  function countBy(rows, fn) {
    const m = new Map();
    for (const r of rows) for (const k of [].concat(fn(r))) if (k) m.set(k, (m.get(k) || 0) + 1);
    return m;
  }
  const topN = (m, n) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n).map(([name, value]) => ({ name, value }));

  function sparkline(buckets, labels) {
    const W = 600, H = 90, P = 14;
    const max = Math.max(...buckets, 1);
    const step = (W - 2) / Math.max(1, buckets.length - 1);
    const pts = buckets.map((v, i) => [1 + i * step, H - P - (v / max) * (H - P - 6)]);
    const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('class', 'spark');
    const mk = (tagName, attrs) => { const e = document.createElementNS(ns, tagName); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); return e; };
    svg.appendChild(mk('path', { class: 'area', d: `${line} L ${W - 1} ${H - P} L 1 ${H - P} Z` }));
    svg.appendChild(mk('path', { class: 'line', d: line, 'vector-effect': 'non-scaling-stroke' }));
    const wrap = h('div', null, svg);
    if (labels) wrap.appendChild(h('div', { class: 'legend', style: { justifyContent: 'space-between' } }, labels.map(l => h('span', { class: 'muted', style: { '--c': 'transparent' } }, l))));
    return wrap;
  }

  // ------------------------------------------------------------------ drawer
  // clearParams: route params owned by this drawer, dropped when it closes
  // (record drawers own none, so e.g. the Flows host filter survives).
  function openDrawer(titleNode, bodyNode, { clearParams = ['review', 'host'] } = {}) {
    state.drawerParams = clearParams;
    $('#drawerTitle').replaceChildren(titleNode);
    $('#drawerBody').replaceChildren(bodyNode);
    $('#drawer').hidden = false;
    $('#drawerBackdrop').hidden = false;
    $('#drawerBody').scrollTop = 0;
  }
  function closeDrawer() {
    if ($('#drawer').hidden) return;
    $('#drawer').hidden = true;
    $('#drawerBackdrop').hidden = true;
    if (state.drawerController) state.drawerController.abort();
    const owned = state.drawerParams || ['review', 'host'];
    if (owned.length) setParams(Object.fromEntries(owned.map(k => [k, ''])));
    document.querySelectorAll('tr.sel').forEach(tr => tr.classList.remove('sel'));
  }
  function kv(pairs) {
    return h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) => [h('dt', null, k), h('dd', null, v ?? '—')]));
  }
  const section = (title, ...body) => h('div', { class: 'section' }, h('h4', null, title), ...body);

  // ------------------------------------------------------------------ record detail drawers
  const blank = v => v === null || v === undefined || v === '';
  const dText = v => (blank(v) ? '—' : String(v));
  const dMono = v => (blank(v) ? '—' : h('span', { class: 'mono' }, String(v)));
  const dTime = ts => (ts ? h('span', null, fmtAbs(ts), ' ', h('span', { class: 'muted' }, '(' + fmtRel(ts) + ')')) : '—');
  const dCopy = v => (blank(v) ? '—' : copyable(String(v)));
  const hostHref = (netId, hostId) => buildHash('hosts', { host: netId + '/' + hostId });
  // Full scope value; host scopes show display_name with the raw id.
  function scopeDetail(r) {
    if (r.scope_type === 'host' && r.scope_id) {
      return h('div', null, h('div', { class: 'muted small' }, 'host'),
        hostPrimarySecondary(r.network_id, r.scope_id, { href: hostHref(r.network_id, r.scope_id) }));
    }
    return h('span', null, r.scope_type || '—', ' ', r.scope_id ? h('span', { class: 'mono' }, r.scope_id) : null);
  }
  // Generic read-only detail drawer: full untruncated key/value rows plus
  // the escaped raw JSON. Everything renders through h()/text nodes; the JSON
  // viewer HTML-escapes before highlighting.
  function showRecordDrawer(title, kvRows, rawObj, { actions, subtitle, sections = [], clearParams = [] } = {}) {
    if (state.drawerController) state.drawerController.abort();
    state.drawerController = null;
    const titleNode = title instanceof Node ? title
      : h('div', null, h('h2', { class: 'record-title', title: String(title ?? '') }, dText(title)),
        subtitle ? (subtitle instanceof Node ? subtitle : h('div', { class: 'muted small mono' }, String(subtitle))) : null);
    const acts = [].concat(actions || []).filter(Boolean);
    const body = h('div', { class: 'record-drawer', style: { display: 'grid', gap: '18px' } },
      acts.length ? h('div', { class: 'links' }, acts) : null,
      section('Details', kv(kvRows || [])),
      ...sections.filter(Boolean),
      rawObj === undefined ? null : section('Raw record', jsonView(rawObj ?? null)));
    openDrawer(titleNode, body, { clearParams });
    return body;
  }
  // Optional "back" (e.g. to the host drawer a row was opened from).
  const backAction = back => back ? h('button', { class: 'btn btn-sm', onclick: back.fn }, '← ' + back.label) : null;
  const flowDest = f => f.matched_domain || f.sni || f.http_host || f.dst_ip;

  function showFlowDetail(f, { back } = {}) {
    const name = f.matched_domain || f.sni || f.http_host;
    return showRecordDrawer(flowDest(f) || 'Flow', [
      ['Host', f.host_id ? hostPrimarySecondary(f.network_id, f.host_id, { href: hostHref(f.network_id, f.host_id), extra: '@ ' + f.network_id }) : '—'],
      ['Network', dText(f.network_id)],
      ['Source', dMono(`${f.src_ip}:${f.src_port}`)],
      ['Destination', dMono(`${f.dst_ip}:${f.dst_port}`)],
      ['5-tuple', dMono(`${f.l4_proto || '?'} ${f.src_ip}:${f.src_port} → ${f.dst_ip}:${f.dst_port}`)],
      ['Protocol', h('span', null, tag(f.l4_proto || '—'), f.app_proto ? tag(f.app_proto) : null)],
      ['Matched domain', dMono(f.matched_domain)],
      ['SNI', dMono(f.sni)],
      ['HTTP host', dMono(f.http_host)],
      !name && ['Destination type', badge('raw IP', 'b-high')],
      ['Bytes out', f.bytes_out != null ? `${fmtBytes(f.bytes_out)} (${fmtNum(f.bytes_out)} B)` : '—'],
      ['Bytes in', f.bytes_in != null ? `${fmtBytes(f.bytes_in)} (${fmtNum(f.bytes_in)} B)` : '—'],
      (f.packets_out != null || f.packets_in != null) && ['Packets', `${fmtNum(f.packets_out || 0)} out / ${fmtNum(f.packets_in || 0)} in`],
      ['Duration', f.duration_sec != null ? fmtDur(f.duration_sec) : '—'],
      ['State', f.state ? badge(f.state, 'b-mute') : '—'],
      ['Started', dTime(f.started_at)],
      ['Ended', dTime(f.ended_at)],
      ['Capture point', dText(f.capture_point)],
      ['Agent', dMono(f.agent_id)],
      (f.sensor_instance_id || f.sensor_run_id || f.sensor_flow_id) && ['Sensor', dMono([f.sensor_instance_id, f.sensor_run_id, f.sensor_flow_id].filter(Boolean).join(' / '))],
      ['Flow ID', dCopy(f.id)],
    ], f, {
      subtitle: `${f.l4_proto || ''}/${f.dst_port} · ${hostText(f.network_id, f.host_id)}`,
      clearParams: back ? ['host'] : [],
      actions: [backAction(back),
        f.host_id ? h('a', { class: 'btn btn-sm', href: hostHref(f.network_id, f.host_id) }, 'Host details') : null,
        name ? h('a', { class: 'btn btn-sm', href: buildHash('flows', { target: name, net: f.network_id }) }, 'Flows to target') : null],
    });
  }

  function showBaselineDetail(b, { back } = {}) {
    const enrich = b.enrichment || b.rdap || b.asn ? [
      b.asn && ['ASN', dMono(typeof b.asn === 'object' ? JSON.stringify(b.asn) : b.asn)],
      b.rdap && ['RDAP', typeof b.rdap === 'object' ? jsonView(b.rdap) : dText(b.rdap)],
      b.enrichment && ['Enrichment', typeof b.enrichment === 'object' ? jsonView(b.enrichment) : dText(b.enrichment)],
    ] : [];
    return showRecordDrawer(b.target || 'Baseline', [
      ['Target', dMono(b.target)],
      ['Target type', dText(b.target_type)],
      ['eTLD+1', dMono(b.etld_plus_one)],
      ['Proto / port', dMono(`${b.l4_proto || 'any'}/${b.dst_port}`)],
      ['Signal sources', String(b.signal_sources || '').split(/[,\s]+/).filter(Boolean).length ? h('span', null, String(b.signal_sources).split(/[,\s]+/).filter(Boolean).map(tag)) : '—'],
      ['Hits', fmtNum(b.hit_count || 0)],
      ['Bytes out', b.bytes_out_total != null ? `${fmtBytes(b.bytes_out_total)} (${fmtNum(b.bytes_out_total)} B)` : '—'],
      ['Bytes in', b.bytes_in_total != null ? `${fmtBytes(b.bytes_in_total)} (${fmtNum(b.bytes_in_total)} B)` : '—'],
      b.max_flow_duration_sec != null && ['Longest flow', fmtDur(b.max_flow_duration_sec)],
      ['Beacon score', b.beacon_score ? Number(b.beacon_score).toFixed(3) : '—'],
      b.exempt_only != null && ['Exempt only', b.exempt_only ? 'yes' : 'no'],
      ['First seen', dTime(b.first_seen)],
      ['Last seen', dTime(b.last_seen)],
      b.host_id && ['Host', hostPrimarySecondary(b.network_id, b.host_id, { extra: '@ ' + b.network_id })],
      ...enrich,
      ['Baseline ID', dCopy(b.id)],
    ], b, { subtitle: b.target_type, clearParams: back ? ['host'] : [], actions: [backAction(back)] });
  }

  function showPolicyDetail(r, stateBadge) {
    return showRecordDrawer(r.pattern || 'Policy rule', [
      ['Action', actionBadge(r.action)],
      ['Pattern', dMono(r.pattern)],
      ['Match type', dText(r.match_type)],
      ['Proto / port', r.l4_proto || r.dst_port ? dMono(`${r.l4_proto || 'any'}/${r.dst_port || '*'}`) : 'any'],
      ['Scope', scopeDetail(r)],
      ['Network', dText(r.network_id)],
      ['Kind', dText(r.kind)],
      ['State', stateBadge ? stateBadge(r) : '—'],
      ['Enabled', r.enabled ? 'yes' : 'no'],
      ['Expires', r.expires_at ? dTime(r.expires_at) : 'never'],
      r.expired_at && ['Expired', dTime(r.expired_at)],
      r.revoked_at && ['Revoked', dTime(r.revoked_at)],
      ['Reason', dText(r.reason)],
      ['Created by', dText(r.created_by)],
      ['Created', dTime(r.created_at)],
      r.review_item_id && ['Review item', h('a', { href: buildHash('reviews', { review: r.review_item_id, status: 'all' }) }, r.review_item_id)],
      ['Rule ID', dCopy(r.id)],
    ], r, { subtitle: `${r.action} · ${r.scope_type} ${scopeText(r)}` });
  }

  function showSuppressionDetail(r) {
    return showRecordDrawer((r.match_kind === 'sid' ? 'SID ' : '') + r.match_value, [
      ['Source', dText(r.source)],
      ['Match kind', dText(r.match_kind)],
      ['Match value', dMono(r.match_value)],
      ['Scope', scopeDetail(r)],
      ['Network', dText(r.network_id)],
      ['Target type', dText(r.target_type)],
      ['Target value', r.target_value ? dMono(r.target_value) : 'any'],
      (r.l4_proto || r.dst_port) && ['Proto / port', dMono(`${r.l4_proto || 'any'}/${r.dst_port || '*'}`)],
      ['State', suppressionState(r)],
      ['Expires', r.expires_at ? dTime(r.expires_at) : 'never (permanent)'],
      r.revoked_at && ['Revoked', h('span', null, dTime(r.revoked_at), r.revoked_by ? ' by ' + r.revoked_by : '')],
      ['Hits', fmtNum(r.hit_count || 0)],
      ['Last hit', dTime(r.last_hit_at)],
      ['Reason', dText(r.reason)],
      ['Created by', dText(r.created_by)],
      ['Created', dTime(r.created_at)],
      ['Suppression ID', dCopy(r.id)],
    ], r, { subtitle: `${r.source} · ${r.scope_type} ${scopeText(r)}` });
  }

  function showExemptionDetail(r) {
    const list = v => (v || []).length ? dMono(v.join(', ')) : '—';
    return showRecordDrawer(`Flow exemption · ${r.proto}`, [
      ['Scope', scopeDetail(r)],
      ['Network', dText(r.network_id)],
      ['Protocol', dMono(r.proto)],
      ['Source ports', list(r.src_ports)],
      ['Source port ranges', list(r.src_port_ranges)],
      (r.dst_cidrs || []).length && ['Destination CIDRs', list(r.dst_cidrs)],
      ['Destination ports', list(r.dst_ports)],
      ['Destination port ranges', list(r.dst_port_ranges)],
      ['Baseline', r.skip_baseline ? 'skipped entirely' : 'recorded, never raises reviews'],
      ['State', activeState(r)],
      ['Expires', r.expires_at ? dTime(r.expires_at) : 'never (permanent)'],
      r.revoked_at && ['Revoked', h('span', null, dTime(r.revoked_at), r.revoked_by ? ' by ' + r.revoked_by : '')],
      ['Reason', dText(r.reason)],
      ['Created by', dText(r.created_by)],
      ['Created', dTime(r.created_at)],
      ['Exemption ID', dCopy(r.id)],
    ], r, { subtitle: `${r.scope_type} ${scopeText(r)}` });
  }

  function showGatewayDetail(a) {
    const st = gwStatus(a);
    const hl = tryParse(a.health_json) || {};
    const synced = a.desired_revision === a.installed_revision && a.installed_revision === a.acked_revision;
    const lag = hl.collector_lag_ms != null ? (hl.collector_lag_ms >= 1000 ? (hl.collector_lag_ms / 1000).toFixed(1) + ' s' : hl.collector_lag_ms + ' ms') : '—';
    const adapters = hl.adapters || [];
    return showRecordDrawer(a.name || a.id, [
      ['Gateway ID', dCopy(a.id)],
      ['Name', dText(a.name)],
      ['Network', dText(a.network_id)],
      ['Role', dText(a.role)],
      ['Status', badge(st.label, st.cls)],
      ['Last heartbeat', dTime(a.last_heartbeat_at)],
      ['Revisions', h('span', null, dMono(`desired ${a.desired_revision} / installed ${a.installed_revision} / acked ${a.acked_revision}`), ' ', badge(synced ? 'in sync' : 'drift', synced ? 'b-ok' : 'b-med'))],
      ['Agent version', dText(hl.agent_version)],
      ['Policy status', dText(hl.policy_status || 'disabled')],
      hl.policy_revision != null && ['Policy revision', dMono(hl.policy_revision)],
      hl.policy_bundle_sha256 && ['Policy bundle', dCopy(hl.policy_bundle_sha256)],
      hl.policy_valid_until && ['Policy valid until', dTime(hl.policy_valid_until)],
      ['Spool', hl.spool_bytes != null ? fmtBytes(hl.spool_bytes) : '—'],
      ['Spool evictions', fmtNum(hl.spool_evictions || 0)],
      ['Quarantined batches', fmtNum(hl.quarantined_batches || 0)],
      ['Parse errors', fmtNum(hl.parse_errors || 0)],
      ['Capture drops', fmtNum(hl.capture_drops || 0)],
      ['Collector lag', lag],
    ], { ...a, health_json: tryParse(a.health_json) ?? a.health_json ?? null }, {
      subtitle: a.id,
      sections: [adapters.length ? section(`Adapters (${adapters.length})`, h('div', { class: 'adapters' }, adapters.map(ad => h('div', { class: 'adapter-detail' },
        kv([['Name', dText(ad.name)], ['Status', dText(ad.status)], ['Events read', fmtNum(ad.events_read || 0)], ad.last_error && ['Last error', h('span', { class: 'err' }, String(ad.last_error))]]))))) : null],
    });
  }

  function showAuditDetail(e) {
    const nv = tryParse(e.new_value_json), ov = tryParse(e.old_value_json);
    const digest = e.operation_digest || (nv && nv.operation_digest) || (ov && ov.operation_digest) || '';
    return showRecordDrawer(e.action || 'Audit entry', [
      ['Time', dTime(e.created_at)],
      ['Actor', dMono(`${e.actor_type}:${e.actor_id}`)],
      ['Principal', dText(e.principal)],
      ['Action', actionBadge(e.action)],
      ['Network', dText(e.network_id)],
      ['Revision', dText(e.revision)],
      ['Target', dMono(e.target_ref)],
      ['Operation digest', dCopy(digest)],
      e.proposal_hash && ['Proposal hash', dCopy(e.proposal_hash)],
      e.assessment_id && ['Assessment ID', dCopy(e.assessment_id)],
      ['Reason', dText(e.reason)],
      ['Token ID', dCopy(e.token_id)],
      ['Request ID', dCopy(e.request_id)],
      ['Idempotency key', dCopy(e.idempotency_key)],
      ['Entry ID', dCopy(e.id)],
    ], e, {
      subtitle: h('div', { class: 'chips' }, badge(`${e.actor_type}:${e.actor_id}`, 'b-info'), badge('rev ' + e.revision, 'b-mute'), badge(e.network_id, 'b-mute')),
      sections: [h('div', { class: 'grid cols-2', style: { gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))' } },
        section('Before', jsonView(e.old_value_json || 'null')), section('After', jsonView(e.new_value_json || 'null')))],
    });
  }

  // Review Detail drawer (Issue #24): what happened (header), how to resolve
  // it (triage bar), why it was flagged (evidence) and whose traffic it is
  // (host context) sit above the fold; enrichment / metadata / raw JSON live
  // in closed <details>. Everything renders through h()/text nodes.
  const REASON_TEXT = {
    raw_ip: 'Connection to a bare IP address (no DNS / SNI name).',
    no_sni: 'TLS / QUIC without SNI: the destination name is hidden.',
    ids_alert: 'An IDS signature fired for this traffic.',
    ti_hit: 'The destination matches a threat-intel indicator.',
    newly_registered_domain: 'The domain was registered recently.',
    first_seen: 'First time this host contacted this destination.',
    beacon_suspected: 'Periodic, beacon-like connection timing (or a long-lived tunnel).',
    long_tunnel: 'Unusually long-lived connection.',
    policy_denied: 'Traffic matches a deny rule (would be blocked when enforced).',
    cardinality_overflow: 'Too many distinct destinations to baseline individually.',
  };
  const plural = (n, one, many) => `${fmtNum(n)} ${n === 1 ? one : many}`;
  const evObj = v => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
  const nz = v => !blank(v) && v !== 0;

  // Headline verdict chips from fresh enrichment: TI hits, NRD age, org / ASN.
  function enrichmentHeadline(e) {
    if (!e || e.status !== 'fresh') return [];
    const out = parseTIMatches(e.ti_matches_json).map(m =>
      badge(`TI: ${m.indicator}`, 'b-crit', `${m.kind || 'indicator'}${m.feed ? ' · feed ' + m.feed : ''}`));
    if (e.domain_age_days != null && e.domain_age_days < 30) out.push(badge(`NRD · ${e.domain_age_days}d old`, 'b-high', 'Newly registered domain (RDAP registration date)'));
    const org = e.org || e.asn;
    if (org) out.push(h('span', { class: 'badge b-info enrich-chip', title: [e.org && 'Organization: ' + e.org, e.asn && 'ASN: ' + e.asn].filter(Boolean).join(' · ') }, org));
    return out;
  }

  function reviewHeader(it, enrichment) {
    const lv = riskLevel(it.risk_score);
    const label = hostLabel(it.network_id, it.host_id) || '—';
    const dest = it.target + (it.dst_port > 0 ? ':' + it.dst_port : '');
    const proto = it.l4_proto ? (it.dst_port > 0 ? `${it.l4_proto}/${it.dst_port}` : it.l4_proto) : '';
    const n = Number(it.occurrence_count) || 0;
    const when = n > 1 ? 'updated ' + fmtRel(it.updated_at) : fmtRel(it.created_at || it.updated_at);
    return h('div', { class: 'review-head' },
      h('h2', { class: 'review-title', title: label !== it.host_id ? it.host_id : null }, `${label} → ${dest}`),
      h('div', { class: 'chips review-pills' },
        badge(`${lv.label} · ${it.risk_score}`, 'b-' + lv.cls), statusBadge(it.status),
        proto || it.target_type === 'raw_ip' ? badge(it.target_type === 'raw_ip' ? ['raw_ip', proto].filter(Boolean).join(' · ') : proto, 'b-mute') : null,
        (it.trigger_reasons || []).map(reasonBadge),
        enrichmentHeadline(enrichment),
        h('span', { class: 'muted small review-when', title: `First raised ${fmtAbs(it.created_at)} · last updated ${fmtAbs(it.updated_at)}` },
          `${plural(n || 1, 'hit', 'hits')} · ${when}`)));
  }

  async function showReview(id) {
    setParams({ review: id });
    if (state.drawerController) state.drawerController.abort();
    const ctrl = state.drawerController = new AbortController();
    openDrawer(h('div', null, h('h2', null, 'Loading review…')), loadingSkeleton(8));
    try {
      const d = await api('/api/v1/reviews/' + encodeURIComponent(id), null, ctrl.signal);
      const it = d.item;
      if (d.host) recordHosts([d.host]);
      const evidence = tryParse(it.evidence_json);
      const title = reviewHeader(it, d.enrichment);
      const body = h('div', { class: 'review-drawer', style: { display: 'grid', gap: '16px' } },
        reviewActions(it, d.host, d.external_signals || [], evidence),
        it.resolution ? section('Resolution', kv([
          ['Outcome', actionBadge(it.resolution)], ['Note', it.resolution_note || '—'],
          it.resolved_at && ['Resolved', `${fmtAbs(it.resolved_at)} by ${it.resolved_by || '—'}`]])) : null,
        reviewEvidenceCard(it, evObj(evidence), d),
        reviewContextCard(it, d.host, ctrl, () => { if (!ctrl.signal.aborted) showReview(id); }),
        enrichmentSection(d.enrichment, it),
        reviewMetadataDetails(it, d.host),
      );
      if (ctrl.signal.aborted) return;
      openDrawer(title, body);
    } catch (err) {
      if (err.name === 'AbortError') return;
      if (err instanceof AuthError) return logout(err.message);
      openDrawer(h('h2', null, 'Review'), h('div', { class: 'error-box' }, err.message));
    }
  }

  // "ip:port", bracketing IPv6 literals ("[2001:db8::1]:443"); bare address
  // when there is no port.
  function endpoint(ip, port) {
    if (blank(ip)) return null;
    const a = String(ip).trim();
    if (!(Number(port) > 0)) return a;
    return (a.includes(':') && !a.startsWith('[') ? `[${a}]` : a) + ':' + Number(port);
  }
  const DIRECTION_HINT = 'The IDS alert fired on the server→client response; source and destination were swapped so the remote (service) port is the destination port.';
  function directionBadge(dir) {
    if (dir === 'response_normalized') return badge('response normalized', 'b-med', 'Remote port normalized from IDS response alert. ' + DIRECTION_HINT);
    return badge('direction: ' + dir, 'b-mute', 'Flow direction reported in the evidence');
  }
  const RESOLVED_MAX = 24;
  // Accepts ["a.example", ...] or [{domain|name: "a.example"}, ...]; trimmed, deduped.
  function resolvedDomains(v) {
    if (!Array.isArray(v)) return [];
    const out = [];
    for (const x of v) {
      const dn = typeof x === 'string' ? x : x && typeof x === 'object' ? (x.domain || x.name || '') : '';
      const t = String(dn).trim();
      if (t && !out.includes(t)) out.push(t);
    }
    return out;
  }

  // Why flagged: trigger explanations plus the structured event evidence.
  // Empty sub-sections are omitted.
  function reviewEvidenceCard(it, ev, d) {
    d = d || {};
    const reasons = (it.trigger_reasons || []).filter(r => REASON_TEXT[r]);
    const src = endpoint(ev.src_ip, ev.src_port);
    const dst = endpoint(ev.dst_ip, ev.dst_port || it.dst_port);
    const name = ev.matched_domain || ev.sni || ev.domain;
    const dir = blank(ev.direction) ? '' : String(ev.direction);
    const n = Number(it.occurrence_count) || 0;
    // Optional on older servers: omitted when absent.
    const last = [it.last_occurrence_at, d.last_occurrence_at, ev.last_occurrence_at].find(v => parseTs(v)) || null;
    const resolved = resolvedDomains(d.resolved_domains || it.resolved_domains);
    const origin = src || dir ? h('div', { class: 'evidence-origin', dataset: { evidence: 'origin' } },
      src ? [h('span', { class: 'evidence-label' }, 'Origin'), h('span', { class: 'mono evidence-origin-ep', title: 'Internal source endpoint of the flagged flow' }, src)] : null,
      dir ? directionBadge(dir) : null,
      dir === 'response_normalized' ? h('div', { class: 'muted small evidence-hint' }, DIRECTION_HINT) : null) : null;
    const occurrence = h('span', { dataset: { evidence: 'occurrences' } }, plural(n || 1, 'hit', 'hits'),
      parseTs(it.created_at) ? [' · first raised ', timeEl(it.created_at)] : null,
      last ? h('span', { dataset: { evidence: 'last-occurrence' } }, ' · last seen ', timeEl(last)) : null);
    const facts = [
      ['Occurrences', occurrence],
      dst && ['Destination', h('span', { class: 'mono' }, dst)],
      name && name !== it.target && ['Name', h('span', { class: 'mono' }, String(name))],
      !blank(ev.etld_plus_one) && ev.etld_plus_one !== it.target && ['Registrable domain', h('span', { class: 'mono' }, String(ev.etld_plus_one))],
      !blank(ev.app_proto) && ['App protocol', String(ev.app_proto)],
      (nz(ev.bytes_out) || nz(ev.bytes_in)) && ['Bytes out / in', `${fmtBytes(ev.bytes_out)} / ${fmtBytes(ev.bytes_in)}`],
      nz(ev.duration_sec) && ['Duration', fmtDur(ev.duration_sec) + (ev.long_tunnel ? ' (long tunnel)' : '')],
      !blank(ev.signal) && ['Seen via', String(ev.signal)],
      !blank(ev.matched_rule_id) && ['Matched rule', h('span', { class: 'mono' }, String(ev.matched_rule_id) + (ev.matched_scope ? ' · ' + ev.matched_scope : ''))],
      (ev.would_block || !blank(ev.policy_verdict)) && ['Policy verdict', h('span', { class: 'chips' },
        !blank(ev.policy_verdict) ? actionBadge(String(ev.policy_verdict)) : null, ev.would_block ? badge('would block', 'b-high') : null,
        !blank(ev.host_mode) ? badge(String(ev.host_mode), 'b-mute') : null)],
      !blank(ev.signature) && ['Signature', h('span', null, String(ev.signature), ev.source ? h('span', { class: 'muted small' }, ' · ' + ev.source) : null)],
      !blank(ev.category) && ['Category', String(ev.category)],
      !blank(ev.indicator) && ev.indicator !== it.target && ['Indicator', h('span', { class: 'mono' }, String(ev.indicator))],
      nz(ev.beacon_score) && ['Beacon', `score ${ev.beacon_score}` + (nz(ev.samples) ? ` · ${ev.samples} samples` : '')
        + (nz(ev.mean_interval_sec) ? ` · every ~${ev.mean_interval_sec}s` : '') + (ev.cv != null ? ` · cv ${ev.cv}` : '')],
    ].filter(Boolean);
    const signals = d.external_signals || [];
    const assessments = d.assessments || [];
    const ti = d.enrichment ? parseTIMatches(d.enrichment.ti_matches_json) : [];
    const parts = [
      origin,
      reasons.length ? h('ul', { class: 'why-list' }, reasons.map(r => h('li', null, reasonBadge(r), ' ', REASON_TEXT[r]))) : null,
      facts.length ? kv(facts) : null,
      resolved.length ? h('div', { class: 'evidence-sub', dataset: { evidence: 'resolved-domains' } },
        h('h5', null, `Resolved domains (${resolved.length})`),
        h('div', { class: 'muted small' }, 'Domains observed resolving to this address. Many unrelated names usually mean a shared CDN / service IP.'),
        h('div', { class: 'chips domain-chips' }, resolved.slice(0, RESOLVED_MAX).map(dn => h('span', { class: 'tag', title: dn }, dn)),
          resolved.length > RESOLVED_MAX ? badge(`+${resolved.length - RESOLVED_MAX} more`, 'b-mute', resolved.slice(RESOLVED_MAX).join(', ')) : null)) : null,
      ti.length ? h('div', { class: 'evidence-sub' }, h('h5', null, `Threat intel (${ti.length})`), h('div', { class: 'chips' }, ti.map(m =>
        badge(`${m.kind || 'indicator'}: ${m.indicator}`, 'b-crit', m.feed ? 'feed ' + m.feed : null)))) : null,
      signals.length ? h('div', { class: 'evidence-sub' }, h('h5', null, `External signals (${signals.length})`),
        d.external_signals_match && d.external_signals_match !== 'none'
          ? h('div', { class: 'muted small' }, `Correlated by ${d.external_signals_match === 'target' ? 'review target' : 'sensor flow'} within the review window.`) : null,
        h('div', { style: { display: 'grid', gap: '10px' } }, signals.map(signalCard))) : null,
      assessments.length ? h('div', { class: 'evidence-sub' }, h('h5', null, `Assessments (${assessments.length})`),
        h('div', { style: { display: 'grid', gap: '10px' } }, assessments.map(a => h('div', { class: 'assessment' },
          h('div', { class: 'row' },
            actionBadge(a.recommended_action),
            badge('risk ' + a.risk_score, 'b-' + riskLevel(a.risk_score).cls),
            badge(Math.round((a.confidence || 0) * 100) + '% confidence', 'b-mute'),
            h('span', { class: 'muted small', style: { marginLeft: 'auto' } }, `${a.actor_type}:${a.actor_id} · ${fmtRel(a.created_at)}`)),
          h('div', { class: 'muted small' }, [a.provider, a.model_name, a.prompt_version && 'prompt ' + a.prompt_version].filter(Boolean).join(' · ')),
          a.reasoning ? h('p', null, a.reasoning) : null,
          a.evidence_digest && a.evidence_digest !== it.evidence_digest ? badge('stale: evidence changed since assessment', 'b-med') : null)))) : null,
    ].filter(Boolean);
    return h('section', { class: 'evidence-card' }, h('h4', null, 'Why flagged'),
      parts.length ? parts : h('div', { class: 'muted' }, 'No structured evidence fields; see Metadata & raw evidence below.'));
  }

  // Compact host card: who is talking, and whether this is expected for it.
  function reviewContextCard(it, host, ctrl, onSaved) {
    const label = hostLabel(it.network_id, it.host_id) || '—';
    const c = ctxObj(host);
    return h('section', { class: 'context-card' }, h('h4', null, 'Host context'),
      h('div', { class: 'context-host' },
        h('a', { class: 'context-name', href: hostHref(it.network_id, it.host_id), title: it.host_id }, label),
        label !== it.host_id ? h('span', { class: 'mono muted small' }, it.host_id) : null,
        h('span', { class: 'chips' },
          host ? badge(host.role || 'unknown', 'b-info') : null, host ? badge(host.mode || '—', 'b-mute') : null,
          host && host.protected ? badge('protected', 'b-high') : null, badge(it.network_id, 'b-mute'))),
      c.summary ? h('div', { class: 'context-summary' }, c.summary) : null,
      c.triage_guidance ? h('div', { class: 'context-guidance' }, h('b', null, 'Triage guidance'), h('div', null, c.triage_guidance)) : null,
      !host ? h('div', { class: 'muted small' }, 'Host record unavailable.')
        : ctxEmpty(c) ? h('div', { class: 'muted small' }, 'No structured context documented yet.') : null,
      host ? h('details', { class: 'drawer-details nested' }, h('summary', null, 'Full host context'),
        h('div', { class: 'details-body' },
          host.notes ? kv([['Notes', host.notes]]) : null,
          hostContextSection(it.network_id, host, ctrl, onSaved))) : null);
  }

  function reviewMetadataDetails(it, host) {
    return h('details', { class: 'drawer-details', dataset: { details: 'metadata' } },
      h('summary', null, 'Metadata & raw evidence'),
      h('div', { class: 'details-body' },
        kv([
          ['Network ID', dMono(it.network_id)],
          ['Host ID', dMono(it.host_id)],
          ['Target', h('span', { class: 'mono' }, `${it.target} · ${it.target_type} · ${it.l4_proto}/${it.dst_port}`)],
          ['Risk score', riskMeter(it.risk_score)],
          ['First raised', dTime(it.created_at)],
          ['Last updated', dTime(it.updated_at)],
          it.resolved_at && ['Resolved', `${fmtAbs(it.resolved_at)} by ${it.resolved_by || '—'}`],
          ['Version', String(it.version)],
          ['Review ID', copyable(it.id)],
          ['Evidence digest', it.evidence_digest ? copyable(it.evidence_digest, it.evidence_digest.slice(0, 16) + '…') : '—'],
          ['Agent autonomy', (host && host.agent_autonomy) || '—'],
        ]),
        h('div', { class: 'section' }, h('h4', null, 'Raw evidence'),
          it.evidence_json ? jsonView(it.evidence_json) : h('div', { class: 'muted' }, 'No evidence payload.'))));
  }

  function parseTIMatches(raw) {
    const v = tryParse(raw);
    return Array.isArray(v) ? v.filter(m => m && typeof m.indicator === 'string') : [];
  }

  // Enrichment / RDAP technical details (closed by default; omitted when no
  // enrichment row exists — the headline chips carry the verdict).
  function enrichmentSection(e, it) {
    if (!e) return null;
    const ti = parseTIMatches(e.ti_matches_json);
    const isDomain = e.target_type === 'domain';
    const st = badge(e.status, e.status === 'fresh' ? 'b-ok' : e.status === 'unavailable' || e.status === 'failed' ? 'b-med' : 'b-mute');
    return h('details', { class: 'drawer-details', dataset: { details: 'enrichment' } },
      h('summary', null, 'Enrichment / RDAP ', st),
      h('div', { class: 'details-body' }, kv([
        ['Status', badge(e.status, st.className.replace(/^badge /, ''))],
        [isDomain ? 'Registrable domain' : 'Address', h('span', { class: 'mono' }, e.target || it.target)],
        ['Organization', dText(e.org)],
        ['ASN', dMono(e.asn)],
        isDomain && ['Domain created', e.registered_at ? `${fmtAbs(e.registered_at)}${e.domain_age_days != null ? ` (${e.domain_age_days} days old)` : ''}` : '—'],
        e.registrar && ['Registrar', e.registrar],
        ['RDAP server', e.rdap_server ? h('span', { class: 'mono small' }, e.rdap_server) : '—'],
        e.last_error && ['Last error', h('span', { class: 'muted' }, e.last_error)],
        ['Fetched', fmtAbs(e.fetched_at)],
        ['Expires', fmtAbs(e.expires_at)],
        ['TI matches', ti.length ? h('div', { class: 'chips' }, ti.map(m =>
          h('span', { class: 'tag', title: m.feed ? 'feed ' + m.feed : '' }, `${m.kind || 'indicator'}: ${m.indicator}`))) : 'none'],
      ])));
  }

  // Review-scoped writes. Every action is bound to the evidence digest the
  // operator is looking at (compare-and-set on the server). Primary
  // decisions are grouped on the left; navigation / utility actions are a
  // quieter group on the right.
  function reviewActions(it, host, signals, evidence) {
    const open = OPEN_STATUSES.includes(it.status);
    const primary = h('div', { class: 'triage-primary' });
    const secondary = h('div', { class: 'triage-secondary' },
      h('a', { class: 'btn btn-sm btn-ghost', href: buildHash('flows', { target: it.target, host: it.host_id, net: it.network_id }), title: 'Flows to this target' }, 'Flows'),
      h('a', { class: 'btn btn-sm btn-ghost', href: buildHash('hosts', { host: it.network_id + '/' + it.host_id }), title: 'Host details' }, 'Host'),
      h('a', { class: 'btn btn-sm btn-ghost', href: buildHash('reviews', { host_id: it.host_id, status: 'all' }), title: 'All reviews for this host' }, 'All reviews'));
    const bar = h('div', { class: 'triage-bar' }, primary, secondary);
    if (!state.me) return bar;
    const base = () => ({ expected_version: it.version, expected_evidence_digest: it.evidence_digest });
    const resolve = async (action, extra, label) => {
      const res = await policyWrite('POST', `/api/v1/reviews/${encodeURIComponent(it.id)}/resolve`, { action, ...base(), ...extra }, { success: label });
      if (res) { showReview(it.id); render({ silent: true }); refreshMeta(); }
    };
    const overflow = (it.trigger_reasons || []).includes('cardinality_overflow');
    if (open && canWrite()) {
      if (can('policy_admin') && !overflow) {
        primary.appendChild(h('button', { class: 'btn btn-ok', onclick: async () => {
          const v = await promptModal({ title: 'Approve (permanent host allow)', submit: 'Approve', fields: [{ key: 'note', label: 'Reason', type: 'textarea' }], note: DESIRED_NOTE });
          if (v) resolve('approve', { note: v.note, reason: v.note }, 'Approved');
        } }, 'Approve'));
      }
      if ((can('grant_temp') || can('policy_admin')) && it.target_type === 'domain' && !overflow && !(host && host.protected)) {
        primary.appendChild(h('button', { class: 'btn', onclick: async () => {
          const v = await promptModal({ title: 'Grant temporary allow', submit: 'Grant', fields: [
            { key: 'ttl', label: 'Duration', type: 'select', options: TEMP_TTLS.map(([s, l]) => [String(s), l]), value: '3600' },
            { key: 'note', label: 'Reason', type: 'textarea' }],
          note: `Exact domain ${it.target} · ${it.l4_proto}/${it.dst_port} on ${hostText(it.network_id, it.host_id)}. Cannot shadow deny rules. ${DESIRED_NOTE}.` });
          if (v) resolve('approve_temp', { ttl_sec: Number(v.ttl), note: v.note, reason: v.note }, 'Temporary grant');
        } }, 'Temp Allow'));
      }
      if (can('policy_admin') && !overflow) {
        primary.appendChild(h('button', { class: 'btn btn-danger', onclick: async () => {
          const v = await promptModal({ title: 'Deny (permanent host deny)', submit: 'Deny', fields: [{ key: 'note', label: 'Reason', type: 'textarea' }], note: DESIRED_NOTE });
          if (v) resolve('deny', { note: v.note, reason: v.note }, 'Denied');
        } }, 'Deny'));
      }
      if (can('grant_temp') || can('policy_admin')) {
        primary.appendChild(h('button', { class: 'btn', onclick: async () => {
          const v = await promptModal({ title: 'Dismiss review', submit: 'Dismiss', fields: [{ key: 'note', label: 'Reason', type: 'textarea' }] });
          if (v) resolve('dismiss', { note: v.note, reason: v.note }, 'Dismissed');
        } }, 'Dismiss'));
      }
    }
    const sidInfo = (it.trigger_reasons || []).includes('ids_alert') ? reviewSID(it, signals, evidence) : null;
    if (sidInfo && canSuppress()) {
      primary.appendChild(h('button', { class: 'btn', title: `Silence future ${sidInfo.source} SID ${sidInfo.sid} alerts (egress policy unchanged)`, onclick: async () => {
        const body = await suppressSIDModal(it, host, sidInfo);
        if (!body) return;
        const res = await policyWrite('POST', '/api/v1/suppressions', body, { success: 'Suppressed' });
        if (res) { showReview(it.id); render({ silent: true }); refreshMeta(); }
      } }, 'Suppress SID'));
    }
    if (can('triage')) {
      secondary.appendChild(h('button', { class: 'btn btn-sm btn-ghost', title: 'Add a triage note (recommendation only)', onclick: async () => {
        const v = await promptModal({ title: 'Add triage note (recommendation only)', submit: 'Save note', fields: [
          { key: 'recommended_action', label: 'Recommendation', type: 'select', options: ['approve', 'approve_temp', 'deny', 'block', 'escalate'].map(a => [a, a]), value: 'escalate' },
          { key: 'risk_score', label: 'Risk score (0–100)', type: 'number', min: 0, max: 100, value: it.risk_score },
          { key: 'confidence', label: 'Confidence (0–1)', type: 'number', min: 0, max: 1, step: 0.05, value: 0.5 },
          { key: 'reasoning', label: 'Reasoning', type: 'textarea', required: true }],
        note: 'Notes are bound to the current evidence digest and never change live policy.' });
        if (!v) return;
        try {
          await apiWrite('POST', `/api/v1/reviews/${encodeURIComponent(it.id)}/triage`, { action: 'note', expected_evidence_digest: it.evidence_digest, ...v });
          toast('Triage note saved');
          showReview(it.id);
        } catch (err) { if (err instanceof AuthError) return logout(err.message); toast(err.message, true); }
      } }, 'Add Note'));
      if (state.me.features && state.me.features.enrichment && (it.target_type === 'domain' || it.target_type === 'raw_ip')) {
        secondary.appendChild(h('button', { class: 'btn btn-sm btn-ghost', title: 'Queue a fresh RDAP / ASN / TI enrichment', onclick: async () => {
          try {
            const r = await apiWrite('POST', `/api/v1/reviews/${encodeURIComponent(it.id)}/triage`, { action: 'enrich', expected_evidence_digest: it.evidence_digest });
            toast(r.queued ? 'Enrichment queued' : 'Enrichment not queued (rate limited or queue full)');
          } catch (err) { if (err instanceof AuthError) return logout(err.message); toast(err.message, true); }
        } }, 'Re-enrich'));
      }
    }
    if (primary.childNodes.length) bar.appendChild(h('div', { class: 'triage-note muted small' }, DESIRED_NOTE));
    return bar;
  }

  function hostModeControl(netId, host) {
    if (!can('mode_admin') || !canWrite() || !host.id) return null;
    const mode = h('select', null, ['observe', 'warn', 'enforce_whitelist'].map(m => h('option', { value: m, selected: m === host.mode }, m)));
    const prot = h('input', { type: 'checkbox', checked: !!host.protected });
    const apply = h('button', { class: 'btn btn-sm btn-primary', onclick: async () => {
      const res = await policyWrite('POST', `/api/v1/hosts/${encodeURIComponent(netId)}/${encodeURIComponent(host.id)}/mode`,
        { mode: mode.value, protected: prot.checked, reason: 'console host posture change' }, { success: 'Host posture updated' });
      if (res) { refreshMeta(); render({ silent: true }); closeDrawer(); }
    } }, 'Apply');
    return section('Posture', h('div', { class: 'action-bar' }, mode, h('label', { class: 'check' }, prot, ' protected'), apply),
      h('div', { class: 'muted small', style: { marginTop: '8px' } }, DESIRED_NOTE));
  }

  // Auto-created inventory hosts (unknown-<ip> / mac-<hex>) can be claimed
  // (renamed / re-roled / annotated) or merged into another host.
  const isObservedHost = id => /^(unknown|mac)-/.test(id || '');
  const HOST_ROLES = ['unknown', 'workstation', 'mobile', 'server', 'infra', 'iot', 'container', 'vpn_client'];
  const hostPath = (netId, hostId) => `/api/v1/hosts/${encodeURIComponent(netId)}/${encodeURIComponent(hostId)}`;
  // Fetches the exact current host record; null if the drawer was superseded.
  async function freshHost(netId, hostId, ctrl) {
    try {
      const data = await api(hostPath(netId, hostId), null, ctrl.signal);
      return ctrl.signal.aborted ? null : data.host;
    } catch (err) {
      if (err.name === 'AbortError') return null;
      if (err instanceof AuthError) { logout(err.message); return null; }
      toast(err.message, true);
      return null;
    }
  }
  // Merge disclosure: shows what moves (incl. host-scoped rules) before apply.
  function confirmMerge(pv, source, target) {
    return new Promise(resolve => {
      const done = v => { closeModal(); resolve(v); };
      state.modalDone = done;
      const moved = pv.moved_rules || 0;
      openModal(
        h('h3', null, `Merge ${hostText(pv.network_id, source)} into ${hostText(pv.network_id, target)}?`),
        moved ? h('div', { class: 'warn' }, `${moved} active host-scoped rule(s) will move onto ${hostText(pv.network_id, target)}.`) : h('div', { class: 'muted' }, 'No host-scoped rules move.'),
        (pv.protected_hosts || []).length ? h('div', { class: 'warn' }, `Protected target: ${(pv.protected_hosts || []).map(x => hostText(pv.network_id, x)).join(', ')} — a second confirmation follows.`) : null,
        h('div', null, pv.summary || ''),
        section('Affected hosts', impactList(pv)),
        h('div', { class: 'muted small' }, 'Moves address bindings, baselines, reviews, flows, DNS and signals to the target, then deletes this host. Audited; cannot be undone.'),
        h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => done(false) }, 'Cancel'),
          h('button', { class: 'btn btn-primary', onclick: () => done(true) }, 'Merge')));
    });
  }
  // delete_host disclosure: exact impact counts + typed confirmation of the id.
  const DELETE_IMPACT_ROWS = [
    ['total_bindings', 'Address bindings'], ['open_bindings', '…of which open'], ['mac_aliases', 'MAC aliases'],
    ['cidr_bindings', 'CIDR bindings'], ['baselines', 'Baselines'], ['total_reviews', 'Reviews'], ['open_reviews', '…of which open'],
    ['flows', 'Flows'], ['dns_observations', 'DNS observations'], ['external_signals', 'External signals'], ['merge_tombstones', 'Merge tombstones'],
  ];
  function confirmDeleteHost(pv, host) {
    return new Promise(resolve => {
      const done = v => { closeModal(); resolve(v); };
      state.modalDone = done;
      const im = pv.delete_impact || {};
      const typed = h('input', { type: 'text', placeholder: host.id, 'aria-label': 'Type the host id to confirm' });
      const go = h('button', { class: 'btn btn-danger', disabled: true, onclick: () => done(true) }, 'Delete host permanently');
      typed.addEventListener('input', () => { go.disabled = typed.value.trim() !== host.id; });
      openModal(
        h('h3', null, `Delete host ${host.id}?`),
        h('div', { class: 'warn' }, 'This permanently deletes the host and every row it owns. It cannot be undone.'),
        host.protected ? h('div', { class: 'warn' }, 'This host is protected.') : null,
        h('div', { class: 'impact delete-impact' }, DELETE_IMPACT_ROWS.map(([k, label]) =>
          h('div', { class: 'impact-row', dataset: { k } }, h('b', null, fmtNum(im[k] || 0)), ' ' + label))),
        h('div', { class: 'muted small' }, `State version ${pv.state_version}. The confirmation is single-use and expires ${pv.confirmation_expires_at ? fmtRel(pv.confirmation_expires_at) : 'soon'}. A host still listed in server.yaml static_hosts is re-seeded on the next server start; a device that is still active reappears as a new observed host.`),
        h('label', { class: 'field' }, h('span', null, `Type ${host.id} to confirm`), typed),
        h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => done(false) }, 'Cancel'), go));
    });
  }
  // Delete Host: preview exact impact (409 when active host-scoped rules /
  // suppressions / exemptions remain), typed confirmation, then DELETE with
  // the single-use token and refresh Inventory.
  async function deleteHostFlow(netId, hostId, ctrl) {
    const cur = await freshHost(netId, hostId, ctrl);
    if (!cur) return null;
    const reason = 'console host delete';
    const spec = { host_id: cur.id, expected_updated_at: cur.updated_at };
    const conflictHint = err => err.code === 'host_in_use' ? ' — revoke or disable them first'
      : err.code === 'stale_host' || err.code === 'state_conflict' || err.code === 'confirmation_invalid' ? ' — reload and retry' : '';
    let pv;
    try {
      pv = await apiWrite('POST', '/api/v1/policies/preview', { operation: 'delete_host', network_id: netId, delete: spec, reason });
    } catch (err) {
      if (err instanceof AuthError) { logout(err.message); return null; }
      toast(err.message + conflictHint(err), true);
      return null;
    }
    if (ctrl.signal.aborted || !(await confirmDeleteHost(pv, cur))) return null;
    try {
      const res = await apiWrite('DELETE', hostPath(netId, cur.id),
        { expected_updated_at: cur.updated_at, reason, confirmation_token: pv.confirmation_token }, newKey());
      toast(res && res.summary ? `Host deleted: ${res.summary}` : 'Host deleted');
      refreshMeta();
      closeDrawer();
      render({ silent: true });
      return res;
    } catch (err) {
      if (err instanceof AuthError) { logout(err.message); return null; }
      toast(err.message + conflictHint(err), true);
      return null;
    }
  }
  // Bindings are edited as whitespace / comma separated lists.
  const splitList = v => String(v || '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean);
  const sameList = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  // Every host (static_hosts-seeded or observed) is DB-managed: edit its
  // profile and operator-managed IP / MAC / CIDR bindings; observed
  // unknown-* / mac-* hosts can additionally be merged into another host.
  function hostInventoryControl(netId, host, ctrl) {
    if (!can('mode_admin') || !canWrite()) return null;
    const base = hostPath(netId, host.id);
    const rename = h('button', { class: 'btn btn-sm', onclick: async () => {
      // Edit against the exact current record, not the (possibly stale) list row.
      const cur = await freshHost(netId, host.id, ctrl);
      if (!cur) return;
      const v = await promptModal({ title: `Edit host ${cur.id}`, submit: 'Save', fields: [
        { key: 'display_name', label: 'Display name', value: cur.display_name || '', required: true, max: 128 },
        { key: 'role', label: 'Role', type: 'select', value: cur.role || 'unknown', options: HOST_ROLES.map(r => [r, r]) },
        { key: 'protected', label: 'Protected (changes require two-step confirmation)', type: 'checkbox', value: !!cur.protected },
        { key: 'notes', label: 'Notes', value: cur.notes || '' },
      ], note: 'Operator edits are never overwritten by static_hosts seeding or DHCP lease hostnames.' });
      if (!v || ctrl.signal.aborted) return;
      const body = { expected_updated_at: cur.updated_at, reason: 'console host edit' };
      if (v.display_name.trim() !== (cur.display_name || '')) body.display_name = v.display_name;
      if (v.role !== (cur.role || 'unknown')) body.role = v.role;
      if (v.protected !== !!cur.protected) body.protected = v.protected;
      if (v.notes.trim() !== (cur.notes || '')) body.notes = v.notes;
      if (!('display_name' in body || 'role' in body || 'notes' in body || 'protected' in body)) {
        // Saving without edits still pins the current name as operator-owned.
        body.display_name = cur.display_name || cur.id;
      }
      const res = await policyWrite('POST', base + '/profile', body, { success: 'Host updated' });
      if (res) { render({ silent: true }); closeDrawer(); }
    } }, 'Edit host…');
    const bindings = h('button', { class: 'btn btn-sm', onclick: async () => {
      const cur = await freshHost(netId, host.id, ctrl);
      if (!cur) return;
      const curIPs = cur.static_ips || [], curMACs = cur.macs || [], curCIDRs = cur.cidrs || [];
      const v = await promptModal({ title: `Bindings of ${cur.id}`, submit: 'Save', fields: [
        { key: 'ips', label: 'Static IPs', type: 'textarea', rows: 3, value: curIPs.join('\n'), max: 20000, placeholder: '192.0.2.10 2001:db8::10' },
        { key: 'macs', label: 'MACs', type: 'textarea', rows: 2, value: curMACs.join('\n'), max: 20000, placeholder: '02:00:5e:00:00:10' },
        { key: 'cidrs', label: 'CIDR-mapped prefixes (every address inside belongs to this host)', type: 'textarea', rows: 2, value: curCIDRs.join('\n'), max: 20000, placeholder: '198.51.100.0/24' },
        { key: 'reason', label: 'Reason', value: 'console bindings change' },
      ], note: 'Separate entries with spaces, commas or new lines. Addresses owned by another host are rejected (merge it instead). Applies to the next ingest batch.' });
      if (!v || ctrl.signal.aborted) return;
      const body = { expected_updated_at: cur.updated_at, reason: v.reason };
      const ips = splitList(v.ips), macs = splitList(v.macs), cidrs = splitList(v.cidrs);
      if (!sameList(ips, curIPs)) body.ips = ips;
      if (!sameList(macs, curMACs)) body.macs = macs;
      if (!sameList(cidrs, curCIDRs)) body.cidrs = cidrs;
      if (!('ips' in body || 'macs' in body || 'cidrs' in body)) return toast('No binding changes');
      const res = await policyWrite('PUT', base + '/bindings', body, { success: 'Bindings updated' });
      if (res) { render({ silent: true }); closeDrawer(); }
    } }, 'Manage bindings…');
    const del = h('button', { class: 'btn btn-sm btn-danger', onclick: () => deleteHostFlow(netId, host.id, ctrl) }, 'Delete host…');
    if (!isObservedHost(host.id)) return section('Inventory', h('div', { class: 'action-bar' }, rename, bindings, del));
    const merge = h('button', { class: 'btn btn-sm', onclick: async () => {
      const cur = await freshHost(netId, host.id, ctrl);
      if (!cur) return;
      let hosts = [];
      try {
        const all = (await api('/api/v1/hosts', { network_id: netId, limit: PAGE_MAX }, ctrl.signal)).hosts || [];
        recordHosts(all);
        hosts = all
          .filter(x => x.network_id === netId && x.id !== cur.id)
          .sort((a, b) => Number(isObservedHost(a.id)) - Number(isObservedHost(b.id)) || a.id.localeCompare(b.id));
      } catch (err) {
        if (err.name === 'AbortError') return;
        if (err instanceof AuthError) return logout(err.message);
        return toast(err.message, true);
      }
      if (ctrl.signal.aborted) return;
      if (!hosts.length) return toast('No other hosts in this network', true);
      const v = await promptModal({ title: `Merge ${hostText(netId, cur.id)} into…`, submit: 'Preview', fields: [
        { key: 'target_host_id', label: 'Target host', type: 'select', value: hosts[0].id,
          options: hosts.map(x => [x.id, (x.display_name && x.display_name !== x.id ? `${x.display_name} (${x.id})` : x.id) + (x.protected ? ' [protected]' : '')]) },
        { key: 'reason', label: 'Reason', value: 'console host merge' },
      ] });
      if (!v || ctrl.signal.aborted) return;
      let pv;
      try {
        pv = await apiWrite('POST', '/api/v1/policies/preview', { operation: 'merge_host', network_id: netId,
          merge: { source_host_id: cur.id, target_host_id: v.target_host_id } });
      } catch (err) {
        if (err instanceof AuthError) return logout(err.message);
        return toast(err.message, true);
      }
      if (ctrl.signal.aborted || !(await confirmMerge(pv, cur.id, v.target_host_id))) return;
      const res = await policyWrite('POST', base + '/merge', v, { success: 'Host merged' });
      if (res) { refreshMeta(); render({ silent: true }); closeDrawer(); }
    } }, 'Merge into…');
    return section('Inventory', h('div', { class: 'action-bar' }, rename, bindings, merge, del));
  }

  function hostBootstrapControl(netId, host) {
    if (!can('policy_admin') || !canWrite()) return null;
    return section('Allowlist', h('div', { class: 'action-bar' },
      h('button', { class: 'btn btn-sm', onclick: () => bootstrapAllowlist(netId, host.id, !!host.protected) }, 'Bootstrap Allowlist…')));
  }

  // BEGIN bootstrapAllowlist
  function confirmBootstrap(pv, hostId, protectedHost) {
    return new Promise(resolve => {
      const done = v => { closeModal(); resolve(v); };
      state.modalDone = done;
      const ack = h('input', { type: 'checkbox' });
      const go = h('button', { class: 'btn btn-primary', disabled: true, onclick: () => done(true) }, 'Confirm change');
      ack.addEventListener('change', () => { go.disabled = !ack.checked; });
      const candidates = pv.candidates || [];
      const rawIP = candidates.some(c => c.rule?.match_type === 'ip_cidr');
      openModal(h('h3', null, `Confirm allowlist bootstrap for ${hostId}`),
        h('div', { class: 'warn' }, `${candidates.length} candidate allow rule${candidates.length === 1 ? '' : 's'} for host ${hostId}. ${protectedHost ? 'This host is protected. ' : ''}${rawIP ? 'Raw IP destinations are included. ' : ''}These rules will enter the desired policy.`),
        h('div', { class: 'bootstrap-table-wrap' }, h('table', { class: 'bootstrap-table' },
          h('thead', null, h('tr', null, h('th', null, 'Candidate key'), h('th', null, 'Match'))),
          h('tbody', null, candidates.map(c => h('tr', null, h('td', { class: 'mono small' }, c.key), h('td', null, c.rule?.match_type || '—')))))),
        h('div', { class: 'muted small' }, `Confirmation expires ${pv.confirmation_expires_at ? fmtRel(pv.confirmation_expires_at) : 'soon'}.`),
        h('label', { class: 'check' }, ack, ' I understand these allow rules'),
        h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => done(false) }, 'Cancel'), go));
    });
  }
  async function bootstrapAllowlist(netId, hostId, protectedHost = false) {
    const path = hostPath(netId, hostId) + '/bootstrap-allowlist';
    const base = { reason: 'console baseline bootstrap' };
    let preview;
    try { preview = await apiWrite('POST', path, { ...base, dry_run: true }); }
    catch (err) { if (err instanceof AuthError) return logout(err.message); return toast(err.message, true); }
    const selected = new Set((preview.candidates || []).map(c => c.key));
    return new Promise(resolve => {
      const done = () => { closeModal(); resolve(); };
      state.modalDone = done;
      const rows = (preview.candidates || []).map(c => {
        const check = h('input', { type: 'checkbox', checked: true, 'aria-label': 'Include ' + c.key });
        check.addEventListener('change', () => { if (check.checked) selected.add(c.key); else selected.delete(c.key); });
        return h('tr', null, h('td', null, check), h('td', { class: 'mono small' }, c.key), h('td', null, c.rule.match_type));
      });
      const skipped = h('div', { class: 'chips' }, Object.entries(preview.skipped || {}).filter(([, n]) => n).map(([name, n]) => badge(`${name.replaceAll('_', ' ')}: ${n}`, 'b-med')));
      const commit = h('button', { class: 'btn btn-primary', onclick: async () => {
        commit.disabled = true;
        try {
          const onlyKeys = [...selected].sort();
          if (!onlyKeys.length) { toast('Select at least one candidate'); return; }
          const body = { ...base, only_keys: onlyKeys, dry_run: true };
          const chosen = await apiWrite('POST', path, body);
          const write = { ...body, dry_run: false, expected_state_version: chosen.state_version,
            expected_candidate_digest: chosen.candidate_digest };
          const key = newKey();
          let result;
          try { result = await apiWrite('POST', path, write, key); }
          catch (err) {
            if (!(err instanceof ApiError) || err.status !== 428 || !err.data.preview) throw err;
            const conf = err.data.preview;
            if (!(await confirmBootstrap(conf, hostId, protectedHost))) { done(); return; }
            result = await apiWrite('POST', path, { ...write, confirmation_token: conf.confirmation_token }, key);
          }
          toast(result.summary || 'Allowlist created'); done(); refreshMeta(); render({ silent: true }); closeDrawer();
        } catch (err) { if (err instanceof AuthError) logout(err.message); else toast(err.message, true); }
        finally { commit.disabled = false; }
      } }, 'Create selected allow rules');
      openModal(h('h3', null, `Bootstrap Allowlist for ${hostId}`),
        h('div', { class: 'muted small' }, 'Candidate rules from observed baselines. Select destinations to allow before committing one signed revision.'),
        h('div', { class: 'bootstrap-table-wrap' }, h('table', { class: 'bootstrap-table' },
          h('thead', null, h('tr', null, h('th', null, 'Use'), h('th', null, 'Baseline key'), h('th', null, 'Match'))), h('tbody', null, rows))),
        skipped, h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: done }, 'Cancel'), commit));
    });
  }
  // END bootstrapAllowlist

  // New Host: create a DB-managed host (optionally CIDR-mapped, e.g. a pod network).
  async function newHostDialog(networks) {
    if (!networks.length) return toast('No network in scope', true);
    const v = await promptModal({ title: 'New host', submit: 'Create', fields: [
      { key: 'network_id', label: 'Network', type: 'select', value: state.net || networks[0], options: networks.map(n => [n, n]) },
      { key: 'host_id', label: 'Host ID (letters, digits, . _ -)', value: '', required: true, max: 64 },
      { key: 'display_name', label: 'Display name', value: '', max: 128 },
      { key: 'role', label: 'Role', type: 'select', value: 'unknown', options: HOST_ROLES.map(r => [r, r]) },
      { key: 'mode', label: 'Mode', type: 'select', value: 'observe', options: ['observe', 'warn', 'enforce_whitelist'].map(m => [m, m]) },
      { key: 'protected', label: 'Protected (requires two-step confirmation)', type: 'checkbox', value: false },
      { key: 'ips', label: 'Static IPs', type: 'textarea', rows: 2, value: '', max: 20000 },
      { key: 'macs', label: 'MACs', type: 'textarea', rows: 2, value: '', max: 20000 },
      { key: 'cidrs', label: 'CIDR-mapped prefixes', type: 'textarea', rows: 2, value: '', max: 20000, placeholder: '198.51.100.0/24' },
      { key: 'notes', label: 'Notes', value: '' },
      { key: 'reason', label: 'Reason', value: 'console host create' },
    ], note: 'The database is the source of truth for hosts; static_hosts in server.yaml is only an optional bootstrap seed.' });
    if (!v) return;
    const body = { network_id: v.network_id, host_id: v.host_id.trim(), role: v.role, mode: v.mode, reason: v.reason };
    if (v.display_name.trim()) body.display_name = v.display_name.trim();
    if (v.protected) body.protected = true;
    if (v.notes.trim()) body.notes = v.notes.trim();
    for (const k of ['ips', 'macs', 'cidrs']) { const list = splitList(v[k]); if (list.length) body[k] = list; }
    const res = await policyWrite('POST', '/api/v1/hosts', body, { success: 'Host created' });
    if (res) { refreshMeta(); render({ silent: true }); }
  }

  // ------------------------------------------------------------------ host context
  // Structured, advisory host context (summary, os, owner, tags, services,
  // expected_egress, triage_guidance). Editable on static and observed hosts
  // alike by triage / policy_admin tokens; never changes egress policy.
  const HOST_CTX_NOTE = 'Advisory documentation only: host context never creates or changes egress policy, state_version, or signed revisions.';
  const canEditHostContext = () => canWrite() && (can('triage') || can('policy_admin'));
  const ctxObj = host => (host && host.context && typeof host.context === 'object') ? host.context : {};
  const ctxEmpty = c => !c.summary && !c.os && !c.owner && !(c.tags || []).length && !(c.services || []).length && !(c.expected_egress || []).length && !c.triage_guidance;
  const ctxPorts = ports => (ports || []).join(',');
  function parsePorts(raw, where) {
    const out = [];
    for (const p of String(raw || '').split(/[\s,]+/).filter(Boolean)) {
      const n = Number(p);
      if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`${where}: invalid port "${p}"`);
      out.push(n);
    }
    return out;
  }
  function hostContextView(host) {
    const c = ctxObj(host);
    if (ctxEmpty(c)) return h('div', { class: 'muted' }, 'No structured context documented yet.');
    return kv([
      c.summary && ['Summary', h('div', { style: { whiteSpace: 'pre-wrap' } }, c.summary)],
      c.os && ['OS', c.os],
      c.owner && ['Owner', c.owner],
      (c.tags || []).length && ['Tags', h('div', null, c.tags.map(tag))],
      (c.services || []).length && ['Services', h('div', { style: { display: 'grid', gap: '4px' } }, c.services.map(sv =>
        h('div', null, h('b', null, sv.name), (sv.ports || []).length ? h('span', { class: 'mono muted' }, ' :' + ctxPorts(sv.ports)) : null,
          sv.description ? h('span', { class: 'muted' }, ' — ' + sv.description) : null)))],
      (c.expected_egress || []).length && ['Expected egress', h('div', { style: { display: 'grid', gap: '4px' } }, c.expected_egress.map(e =>
        h('div', null, h('span', { class: 'mono' }, e.target), ' ', badge(e.target_type || 'domain', 'b-mute'), ' ',
          h('span', { class: 'mono muted' }, `${e.proto || 'any'}${(e.ports || []).length ? '/' + ctxPorts(e.ports) : ''}`),
          e.purpose ? h('span', { class: 'muted' }, ' — ' + e.purpose) : null))), ],
      c.triage_guidance && ['Triage guidance', h('div', { style: { whiteSpace: 'pre-wrap' } }, c.triage_guidance)],
      ['Context version', `${host.context_version || 0}${host.context_updated_by ? ' · ' + host.context_updated_by : ''}${host.context_updated_at ? ' · ' + fmtRel(host.context_updated_at) : ''}`],
    ]);
  }
  // Expected-egress target types (canonical); legacy "ip" is shown as raw_ip.
  const CTX_TARGET_TYPES = ['domain', 'domain_suffix', 'raw_ip', 'cidr'];
  const CTX_PROTOS = ['any', 'tcp', 'udp', 'icmp', 'icmpv6'];
  const ctxSelect = (values, cur, cls) => {
    const opts = values.includes(cur) || !cur ? values : [...values, cur]; // never drop an unknown stored value
    const el = h('select', { class: cls }, opts.map(v => h('option', { value: v }, v)));
    el.value = cur || values[0];
    return el;
  };
  // Structured, row-based list editor: each row is a set of named inputs, so
  // values may contain any character (including "|") and every field —
  // notably expected_egress.target_type — round-trips exactly.
  function ctxRowEditor(kind, items, max, mkRow) {
    const list = h('div', { class: 'ctx-rows', dataset: { ctxRows: kind }, style: { display: 'grid', gap: '6px' } });
    const rows = [];
    const add = item => {
      if (rows.length >= max) return;
      const r = mkRow(item || {});
      const row = h('div', { class: 'ctx-row', dataset: { ctxRow: kind }, style: { display: 'flex', gap: '6px', flexWrap: 'wrap', alignItems: 'center' } },
        r.cells, h('button', { class: 'btn btn-sm', type: 'button', dataset: { ctxRemove: kind }, onclick: () => {
          const i = rows.indexOf(entry);
          if (i >= 0) rows.splice(i, 1);
          row.remove();
        } }, 'Remove'));
      const entry = { row, read: r.read };
      rows.push(entry);
      list.appendChild(row);
    };
    (items || []).forEach(add);
    const addBtn = h('button', { class: 'btn btn-sm', type: 'button', dataset: { ctxAdd: kind }, onclick: () => add() }, '+ Add');
    return { el: h('div', { style: { display: 'grid', gap: '6px' } }, list, h('div', null, addBtn)), read: () => rows.map((r, i) => r.read(i)).filter(Boolean) };
  }
  function ctxServiceRow(sv) {
    const name = h('input', { type: 'text', maxlength: 64, placeholder: 'name', dataset: { ctxField: 'name' } }); name.value = sv.name || '';
    const ports = h('input', { type: 'text', maxlength: 128, placeholder: 'ports (e.g. 443, 8443)', dataset: { ctxField: 'ports' }, style: { width: '9em' } }); ports.value = ctxPorts(sv.ports);
    const desc = h('input', { type: 'text', maxlength: 500, placeholder: 'description', dataset: { ctxField: 'description' }, style: { flex: '1' } }); desc.value = sv.description || '';
    return { cells: [name, ports, desc], read: i => {
      if (!name.value.trim() && !ports.value.trim() && !desc.value.trim()) return null;
      return { name: name.value.trim(), ports: parsePorts(ports.value, `service ${i + 1}`), description: desc.value.trim() };
    } };
  }
  function ctxEgressRow(e) {
    const tt = e.target_type === 'ip' ? 'raw_ip' : (e.target_type || 'domain');
    const target = h('input', { type: 'text', maxlength: 253, placeholder: 'target', dataset: { ctxField: 'target' } }); target.value = e.target || '';
    const type = ctxSelect(CTX_TARGET_TYPES, tt, 'ctx-target-type'); type.dataset.ctxField = 'target_type';
    const proto = ctxSelect(CTX_PROTOS, e.proto || 'any', 'ctx-proto'); proto.dataset.ctxField = 'proto';
    const ports = h('input', { type: 'text', maxlength: 128, placeholder: 'ports', dataset: { ctxField: 'ports' }, style: { width: '8em' } }); ports.value = ctxPorts(e.ports);
    const purpose = h('input', { type: 'text', maxlength: 500, placeholder: 'purpose', dataset: { ctxField: 'purpose' }, style: { flex: '1' } }); purpose.value = e.purpose || '';
    return { cells: [target, type, proto, ports, purpose], read: i => {
      if (!target.value.trim() && !ports.value.trim() && !purpose.value.trim()) return null;
      return { target: target.value.trim(), target_type: type.value, proto: proto.value || 'any', ports: parsePorts(ports.value, `expected egress ${i + 1}`), purpose: purpose.value.trim() };
    } };
  }
  // Edit modal: resolves the PUT body or null when cancelled. notes is sent
  // only when edited, so a context-only save never touches the shared notes
  // field (which update_host / the host profile also writes).
  function hostContextModal(host) {
    return new Promise(resolve => {
      const done = v => { closeModal(); resolve(v); };
      state.modalDone = done;
      const c = ctxObj(host);
      const ta = (val, rows = 3, max = 2000, field) => { const el = h('textarea', { rows, maxlength: max, dataset: { ctxField: field } }); el.value = val || ''; return el; };
      const inp = (val, max = 128, field) => { const el = h('input', { type: 'text', maxlength: max, dataset: { ctxField: field } }); el.value = val || ''; return el; };
      const origNotes = host.notes || '';
      const f = {
        summary: ta(c.summary, 3, 500, 'summary'), os: inp(c.os, 128, 'os'), owner: inp(c.owner, 128, 'owner'), tags: inp((c.tags || []).join(', '), 1600, 'tags'),
        services: ctxRowEditor('services', c.services, 32, ctxServiceRow),
        egress: ctxRowEditor('expected_egress', c.expected_egress, 64, ctxEgressRow),
        guidance: ta(c.triage_guidance, 4, 2000, 'triage_guidance'), notes: ta(origNotes, 3, 2000, 'notes'), reason: inp('console host context update', 1000, 'reason'),
      };
      const err = h('div', { class: 'error-box', hidden: true });
      const form = h('form', { style: { display: 'grid', gap: '10px' }, dataset: { ctxForm: '1' }, onsubmit: e => {
        e.preventDefault();
        try {
          const context = {
            summary: f.summary.value, os: f.os.value, owner: f.owner.value, triage_guidance: f.guidance.value,
            tags: f.tags.value.split(',').map(t => t.trim()).filter(Boolean),
            services: f.services.read(),
            expected_egress: f.egress.read(),
          };
          const body = { context, expected_context_version: host.context_version || 0, reason: f.reason.value };
          if (f.notes.value !== origNotes) body.notes = f.notes.value;
          done(body);
        } catch (ex) { err.hidden = false; err.textContent = ex.message; }
      } },
      h('label', { class: 'field' }, h('span', null, 'Summary (role / purpose)'), f.summary),
      h('div', { style: { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' } },
        h('label', { class: 'field' }, h('span', null, 'OS'), f.os), h('label', { class: 'field' }, h('span', null, 'Owner'), f.owner)),
      h('label', { class: 'field' }, h('span', null, 'Tags (comma-separated slugs)'), f.tags),
      h('div', { class: 'field' }, h('span', null, 'Services (name, ports, description)'), f.services.el),
      h('div', { class: 'field' }, h('span', null, 'Expected egress — advisory (target, type, proto, ports, purpose)'), f.egress.el),
      h('label', { class: 'field' }, h('span', null, 'Triage guidance'), f.guidance),
      h('label', { class: 'field' }, h('span', null, 'Notes (legacy free text; saved only when changed)'), f.notes),
      h('label', { class: 'field' }, h('span', null, 'Reason (audited)'), f.reason),
      err,
      h('div', { class: 'muted small' }, HOST_CTX_NOTE + ` Saving requires context version ${host.context_version || 0} to be current.`),
      h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => done(null) }, 'Cancel'), h('button', { class: 'btn btn-primary', type: 'submit' }, 'Save context')));
      openModal(h('h3', null, `Host context: ${host.display_name || host.id}`), form);
    });
  }
  // Context section for the Host Detail drawer and the Review Detail panel.
  function hostContextSection(netId, host, ctrl, onSaved) {
    const editBtn = canEditHostContext() ? h('button', { class: 'btn btn-sm', onclick: async () => {
      const cur = await freshHost(netId, host.id, ctrl);
      if (!cur) return;
      const body = await hostContextModal(cur);
      if (!body || ctrl.signal.aborted) return;
      const res = await policyWrite('PUT', hostPath(netId, host.id) + '/context', body, { success: 'Host context saved' });
      if (res && onSaved) onSaved(res);
    } }, 'Edit context…') : null;
    return section('Host context', hostContextView(host), editBtn ? h('div', { class: 'action-bar', style: { marginTop: '10px' } }, editBtn) : null,
      h('div', { class: 'muted small', style: { marginTop: '6px' } }, HOST_CTX_NOTE));
  }

  async function showHost(netId, hostId, knownHost) {
    setParams({ host: netId + '/' + hostId });
    if (state.drawerController) state.drawerController.abort();
    const ctrl = state.drawerController = new AbortController();
    // List rows omit the structured context: always load the full record.
    let host = knownHost && knownHost.context ? knownHost : null;
    if (!host) {
      try {
        host = (await api(hostPath(netId, hostId), null, ctrl.signal)).host;
        if (host) recordHosts([host]);
      } catch (err) {
        if (err.name === 'AbortError') return;
        if (err instanceof AuthError) return logout(err.message);
      }
      if (ctrl.signal.aborted) return;
    }
    host = host || knownHost || { id: hostId, network_id: netId };
    const title = h('div', null,
      h('h2', null, host.display_name && host.display_name !== host.id ? `${host.display_name}` : host.id),
      h('div', { class: 'chips' },
        badge(host.id, 'b-mute'), badge(netId, 'b-info'),
        host.role ? badge(host.role, 'b-info') : null, host.mode ? badge(host.mode, 'b-mute') : null,
        host.protected ? badge('protected', 'b-high') : null));

    const tabBody = h('div');
    const tabs = [
      ['baselines', 'Baselines', () => hostBaselines(netId, hostId, ctrl.signal)],
      ['reviews', 'Reviews', () => hostReviews(netId, hostId, ctrl.signal)],
      ['flows', 'Recent flows', () => hostFlows(netId, hostId, ctrl.signal)],
      ['signals', 'Signals', () => hostSignals(netId, hostId, ctrl.signal)],
    ];
    const tabBar = h('div', { class: 'tabs' });
    const select = async key => {
      tabBar.querySelectorAll('button').forEach(b => b.classList.toggle('active', b.dataset.k === key));
      tabBody.replaceChildren(loadingSkeleton(5));
      try {
        const node = await tabs.find(t => t[0] === key)[2]();
        if (!ctrl.signal.aborted) tabBody.replaceChildren(node);
      } catch (err) {
        if (err.name === 'AbortError') return;
        if (err instanceof AuthError) return logout(err.message);
        tabBody.replaceChildren(h('div', { class: 'error-box' }, err.message));
      }
    };
    tabs.forEach(([k, label]) => tabBar.appendChild(h('button', { dataset: { k }, onclick: () => select(k) }, label)));

    const body = h('div', { style: { display: 'grid', gap: '18px' } },
      hostGuidanceCard(host),
      section('Profile', kv([
        ['Active IPs', (host.active_ips || []).length ? h('div', null, host.active_ips.map(tag)) : '—'],
        ['Baselines', fmtNum(host.baseline_count)],
        ['Pending reviews', host.pending_reviews ? badge(String(host.pending_reviews), 'b-high') : '0'],
        ['Agent autonomy', host.agent_autonomy || '—'],
        host.notes && ['Notes', host.notes],
        (host.active_macs || []).length && ['Active MACs', h('div', null, host.active_macs.map(tag))],
        (host.static_ips || []).length && ['Static IPs', h('div', null, host.static_ips.map(tag))],
        (host.macs || []).length && ['Owned MACs', h('div', null, host.macs.map(tag))],
        (host.cidrs || []).length && ['CIDR-mapped', h('div', null, host.cidrs.map(tag))],
        ['Created', fmtAbs(host.created_at)],
        ['Updated', fmtAbs(host.updated_at)],
      ])),
      hostContextSection(netId, host, ctrl, () => { if (!ctrl.signal.aborted) showHost(netId, hostId); }),
      hostModeControl(netId, host),
      hostInventoryControl(netId, host, ctrl),
      hostBootstrapControl(netId, host),
      h('div', null, tabBar, tabBody));
    openDrawer(title, body);
    select('baselines');
  }

  // At-a-glance host context for the Host Detail drawer, in the Review
  // drawer's visual language; omitted when neither field is documented.
  function hostGuidanceCard(host) {
    const c = ctxObj(host);
    if (!c.summary && !c.triage_guidance) return null;
    return h('section', { class: 'context-card host-glance', dataset: { host: 'glance' } }, h('h4', null, 'At a glance'),
      c.summary ? h('div', { class: 'context-summary' }, c.summary) : null,
      c.triage_guidance ? h('div', { class: 'context-guidance' }, h('b', null, 'Triage guidance'), h('div', null, c.triage_guidance)) : null);
  }

  const backToHost = (netId, hostId) => ({ label: 'Back to host', fn: () => showHost(netId, hostId) });
  async function hostBaselines(netId, hostId, signal) {
    const wrap = h('div');
    const typeSel = h('select', null, ['', 'domain', 'raw_ip'].map(v => h('option', { value: v }, v || 'All types')));
    const search = h('input', { type: 'search', placeholder: 'Search target…', class: 'search' });
    const tableBox = h('div');
    const load = async () => {
      tableBox.replaceChildren(loadingSkeleton(4));
      const data = await api(`/api/v1/hosts/${encodeURIComponent(netId)}/${encodeURIComponent(hostId)}/baselines`,
        { limit: PAGE_MAX, target_type: typeSel.value, search: search.value.trim() }, signal);
      const rows = data.baselines || [];
      tableBox.replaceChildren(h('div', { class: 'card' }, dataTable({
        id: 'baselines', rows, empty: 'No baselines learned yet', onRow: r => showBaselineDetail(r, { back: backToHost(netId, hostId) }),
        columns: [
          { key: 'target', label: 'Target', sort: r => r.target, render: r => h('div', null, h('div', { class: 'primary trunc mono', title: r.target }, r.target), h('div', { class: 'secondary' }, r.etld_plus_one && r.etld_plus_one !== r.target ? r.etld_plus_one : r.target_type)) },
          { key: 'port', label: 'Port', sort: r => r.dst_port, render: r => tag(`${r.l4_proto}/${r.dst_port}`) },
          { key: 'sig', label: 'Signals', render: r => h('div', null, String(r.signal_sources || '').split(/[,\s]+/).filter(Boolean).map(tag)) },
          { key: 'hits', label: 'Hits', num: true, sort: r => r.hit_count, render: r => fmtNum(r.hit_count) },
          { key: 'out', label: 'Out', num: true, sort: r => r.bytes_out_total, render: r => fmtBytes(r.bytes_out_total) },
          { key: 'beacon', label: 'Beacon', num: true, sort: r => r.beacon_score, render: r => r.beacon_score ? r.beacon_score.toFixed(2) : '—' },
          { key: 'last', label: 'Last seen', sort: r => r.last_seen, render: r => timeEl(r.last_seen) },
        ],
      })));
    };
    typeSel.addEventListener('change', () => load().catch(handleInlineErr(tableBox)));
    search.addEventListener('input', debounce(() => load().catch(handleInlineErr(tableBox)), 300));
    wrap.append(h('div', { class: 'toolbar' }, search, typeSel), tableBox);
    await load();
    return wrap;
  }
  function handleInlineErr(box) {
    return err => {
      if (err.name === 'AbortError') return;
      if (err instanceof AuthError) return logout(err.message);
      box.replaceChildren(h('div', { class: 'error-box' }, err.message));
    };
  }
  async function hostReviews(netId, hostId, signal) {
    const data = await api('/api/v1/reviews', { network_id: netId, host_id: hostId, limit: PAGE_MAX }, signal);
    return h('div', { class: 'card' }, reviewTable(data.items || [], { compact: true }));
  }
  async function hostFlows(netId, hostId, signal) {
    const data = await api('/api/v1/flows', { network_id: netId, host_id: hostId, limit: 100 }, signal);
    return h('div', { class: 'card' }, flowTable(data.flows || [], { compact: true, back: backToHost(netId, hostId) }));
  }

  // ------------------------------------------------------------------ shared tables
  function reviewTable(rows, { compact, omit = [], selection } = {}) {
    const cols = [
      selection && {
        key: 'sel', cls: 'sel-cell',
        label: (() => {
          const eligible = rows.filter(selection.eligible);
          const all = h('input', {
            type: 'checkbox', title: 'Select all visible', 'aria-label': 'Select all visible',
            checked: eligible.length > 0 && eligible.every(r => selection.has(r.id)), disabled: !eligible.length,
            onclick: e => e.stopPropagation(),
            onchange: e => selection.setMany(eligible.map(r => r.id), e.target.checked),
          });
          return all;
        })(),
        render: r => selection.eligible(r) ? h('input', {
          type: 'checkbox', 'aria-label': 'Select review ' + r.id, checked: selection.has(r.id),
          onclick: e => e.stopPropagation(),
          onchange: e => selection.setMany([r.id], e.target.checked),
        }) : null,
      },
      { key: 'risk', label: 'Risk', sort: r => r.risk_score, render: r => riskMeter(r.risk_score) },
      { key: 'target', label: 'Target', sort: r => r.target, render: r => h('div', null, h('div', { class: 'primary trunc mono', title: r.target }, r.target), h('div', { class: 'secondary' }, `${r.target_type} · ${r.l4_proto}/${r.dst_port}`)) },
      !compact && { key: 'host', label: 'Host', sort: r => hostLabel(r.network_id, r.host_id), render: r => hostPrimarySecondary(r.network_id, r.host_id, { extra: r.network_id }) },
      { key: 'reasons', label: 'Reasons', render: r => h('div', { class: 'chips' }, (r.trigger_reasons || []).map(reasonBadge)) },
      { key: 'status', label: 'Status', sort: r => r.status, render: r => statusBadge(r.status) },
      { key: 'hits', label: 'Hits', num: true, sort: r => r.occurrence_count, render: r => fmtNum(r.occurrence_count) },
      { key: 'updated', label: 'Updated', sort: r => r.updated_at, render: r => timeEl(r.updated_at) },
    ].filter(c => c && !omit.includes(c.key));
    return dataTable({
      id: compact ? 'reviews-compact' : 'reviews', rows, columns: cols, empty: 'No review items match',
      onRow: r => showReview(r.id), selected: r => r.id === state.params.review,
    });
  }
  function flowTable(rows, { compact, back } = {}) {
    const cols = [
      { key: 'started', label: 'Started', sort: r => r.started_at, render: r => timeEl(r.started_at) },
      !compact && { key: 'host', label: 'Host', sort: r => hostLabel(r.network_id, r.host_id), render: r => r.host_id
        ? hostPrimarySecondary(r.network_id, r.host_id, { href: buildHash('hosts', { host: r.network_id + '/' + r.host_id }), extra: r.network_id })
        : h('div', null, h('div', { class: 'primary' }, '—'), h('div', { class: 'secondary trunc', title: r.network_id }, r.network_id)) },
      { key: 'dest', label: 'Destination', sort: r => r.matched_domain || r.sni || r.http_host || r.dst_ip, render: r => {
        const name = r.matched_domain || r.sni || r.http_host;
        return h('div', null,
          name ? h('div', { class: 'primary trunc mono', title: name }, name) : h('div', null, badge('raw IP', 'b-high')),
          h('div', { class: 'secondary mono trunc', title: `${r.src_ip}:${r.src_port} → ${r.dst_ip}:${r.dst_port}` }, `${r.src_ip}:${r.src_port} → ${r.dst_ip}:${r.dst_port}`));
      } },
      { key: 'proto', label: 'Proto', sort: r => r.app_proto || r.l4_proto, render: r => h('span', null, tag(r.l4_proto), r.app_proto ? tag(r.app_proto) : null) },
      { key: 'out', label: 'Out', num: true, sort: r => r.bytes_out, render: r => fmtBytes(r.bytes_out) },
      { key: 'in', label: 'In', num: true, sort: r => r.bytes_in, render: r => fmtBytes(r.bytes_in) },
      { key: 'dur', label: 'Duration', num: true, sort: r => r.duration_sec, render: r => fmtDur(r.duration_sec) },
      { key: 'state', label: 'State', sort: r => r.state, render: r => badge(r.state || '—', r.state === 'established' || r.state === 'closed' ? 'b-mute' : 'b-info') },
    ].filter(Boolean);
    return dataTable({ id: compact ? 'flows-compact' : 'flows', rows, columns: cols, empty: 'No flows recorded', onRow: r => showFlowDetail(r, { back }) });
  }

  // ------------------------------------------------------------------ overview: system stats (Issue #27)
  // Egress bytes · last 24h: the server's SQL-aggregated hourly buckets
  // (GET /api/v1/system/stats egress_24h); without them, the legacy estimate
  // from the most recent flow sample.
  function egressCard(stats, flows) {
    const series = stats && Array.isArray(stats.egress_24h) && stats.egress_24h.length ? stats.egress_24h : null;
    let buckets, caption;
    if (series) {
      buckets = series.map(b => Number(b.bytes_out) || 0);
      const out = buckets.reduce((a, b) => a + b, 0);
      const cnt = series.reduce((a, b) => a + (Number(b.flow_count) || 0), 0);
      caption = `${fmtBytes(out)} out · ${fmtNum(cnt)} flows in the last 24h (hourly, all matching flows).`;
    } else {
      const now = Date.now();
      buckets = new Array(24).fill(0);
      for (const f of flows) {
        const t = parseTs(f.started_at);
        if (!t) continue;
        const age = Math.floor((now - t) / 3600000);
        if (age >= 0 && age < 24) buckets[23 - age] += f.bytes_out || 0;
      }
      caption = `Estimated from the ${fmtNum(flows.length)} most recent flows (server stats unavailable).`;
    }
    const chart = sparkline(buckets, ['-24h', '-18h', '-12h', '-6h', 'now']);
    if (series) chart.setAttribute('title', `${fmtAbs(series[0].hour)} → ${fmtAbs(series[series.length - 1].hour)}`);
    return h('section', { class: 'card', id: 'egressCard' },
      h('div', { class: 'card-head' }, h('h3', null, 'Egress bytes · last 24h')),
      h('div', { class: 'card-body' }, chart,
        h('div', { class: 'muted small egress-caption', style: { marginTop: '6px' } }, caption)));
  }
  // Compact server / database card: driver + size (+WAL), Go memory,
  // goroutines, uptime and network-scoped row counts.
  function systemStatsCard(stats) {
    if (!stats || !stats.server || !stats.database) return card('System', emptyState('System stats unavailable'));
    const srv = stats.server, db = stats.database, c = db.counts || {};
    const size = h('span', null, h('b', null, db.driver || '—'), ' · ', fmtBytes(db.size_bytes),
      Number(db.wal_bytes) > 0 ? h('span', { class: 'muted' }, ` + ${fmtBytes(db.wal_bytes)} WAL`) : null);
    const mem = h('span', null, fmtBytes(srv.heap_alloc_bytes), h('span', { class: 'muted' }, ' heap · '), fmtBytes(srv.sys_bytes), h('span', { class: 'muted' }, ' sys'));
    const tile = (label, v) => h('div', { title: `${label}: ${fmtNum(v)}` }, h('b', null, fmtNum(v)), h('span', null, label));
    return h('section', { class: 'card sys-stats', id: 'sysStatsCard' },
      h('div', { class: 'card-head' }, h('h3', null, 'System'), h('span', { class: 'spacer' }),
        h('span', { class: 'muted small', title: srv.go_version || '' }, srv.go_version || '')),
      h('div', { class: 'card-body' },
        kv([
          ['Database', size],
          ['Memory', mem],
          ['Goroutines', fmtNum(srv.goroutines)],
          ['Uptime', h('span', { title: 'Started ' + fmtAbs(srv.started_at) }, fmtDur(srv.uptime_sec))],
        ]),
        h('div', { class: 'sys-counts' },
          tile('Hosts', c.hosts), tile('Baselines', c.baselines), tile('Flows', c.flows), tile('Open reviews', c.open_reviews))));
  }

  // ------------------------------------------------------------------ views
  async function viewOverview({ signal }) {
    const [reviews, hostsData, gwData, flows, stats] = await Promise.all([
      apiAll('/api/v1/reviews', 'items', netParam(), 1000, signal),
      api('/api/v1/hosts', { limit: PAGE_MAX }, signal),
      api('/api/v1/gateways', null, signal),
      apiAll('/api/v1/flows', 'flows', netParam(), 600, signal),
      // Optional: an older server (or a transient error) degrades to the
      // flow-sample chart; only an auth failure propagates.
      api('/api/v1/system/stats', netParam(), signal).catch(err => {
        if (err instanceof AuthError || (err && err.name === 'AbortError')) throw err;
        return null;
      }),
    ]);
    recordHosts(hostsData.hosts, { complete: true });
    const hosts = (hostsData.hosts || []).filter(inNet);
    const agents = (gwData.agents || []).filter(inNet);
    updateNetworks(hostsData.hosts, gwData.agents);

    const open = reviews.filter(r => OPEN_STATUSES.includes(r.status));
    const crit = open.filter(r => r.risk_score >= 75);
    const elev = open.filter(r => r.risk_score >= 45 && r.risk_score < 75);
    const low = open.length - crit.length - elev.length;
    const online = agents.filter(a => gwStatus(a).key === 'online').length;
    const bytesOut = flows.reduce((s, f) => s + (f.bytes_out || 0), 0);
    const rawIP = flows.filter(f => !(f.matched_domain || f.sni || f.http_host)).length;
    setPendingCount(open.length);

    const kpi = (label, value, sub, cls, onclick) => h('div', { class: `card kpi ${cls || ''} ${onclick ? 'clickable' : ''}`, onclick },
      h('div', { class: 'label' }, label), h('div', { class: 'value' }, value), h('div', { class: 'sub' }, sub));

    const kpis = h('div', { class: 'grid kpis' },
      kpi('Open reviews', fmtNum(open.length), `${fmtNum(reviews.length)} total in window`, open.length ? 'high' : 'ok', () => go('reviews')),
      kpi('Critical risk', fmtNum(crit.length), 'open items with score ≥ 75', crit.length ? 'crit' : 'ok', () => go('reviews', { min_risk: 75 })),
      kpi('Hosts observed', fmtNum(hosts.length), `${fmtNum(hosts.filter(x => x.pending_reviews > 0).length)} with pending reviews`, '', () => go('hosts')),
      kpi('Gateways online', `${online}/${agents.length}`, agents.length - online ? `${agents.length - online} stale or offline` : 'all reporting', agents.length && online === agents.length ? 'ok' : 'med', () => go('gateways')),
      kpi('Recent egress', fmtBytes(bytesOut), `${fmtNum(flows.length)} flows · ${fmtNum(rawIP)} raw-IP`, '', () => go('flows')),
    );

    // Risk distribution
    const tot = Math.max(open.length, 1);
    const riskCard = card('Open risk distribution', h('div', null,
      h('div', { class: 'stack' },
        h('i', { style: { width: crit.length / tot * 100 + '%', background: 'var(--crit)' } }),
        h('i', { style: { width: elev.length / tot * 100 + '%', background: 'var(--med)' } }),
        h('i', { style: { width: low / tot * 100 + '%', background: 'var(--ok)' } })),
      h('div', { class: 'legend' },
        h('span', { style: { '--c': 'var(--crit)' } }, `Critical ${crit.length}`),
        h('span', { style: { '--c': 'var(--med)' } }, `Elevated ${elev.length}`),
        h('span', { style: { '--c': 'var(--ok)' } }, `Low ${low}`)),
      h('div', { class: 'section-gap' }, h('h4', { class: 'muted small', style: { margin: '0 0 10px' } }, 'BY STATUS'),
        hbars(topN(countBy(reviews, r => r.status), 8).map(i => ({ ...i, label: statusLabel(i.name) })), { onClick: i => go('reviews', { status: i.name }) }))));

    const reasonCard = card('Trigger reasons (open)', hbars(
      topN(countBy(open, r => r.trigger_reasons || []), 8).map(i => ({ ...i, color: `var(--${(REASON_STYLE[i.name] || 'b-info').slice(2) === 'info' ? 'accent' : (REASON_STYLE[i.name] || 'b-info').slice(2)})` })),
      { onClick: i => go('reviews', { reason: i.name }) }));

    const activity = egressCard(stats, flows);
    const sysCard = systemStatsCard(stats);

    const destBytes = new Map();
    for (const f of flows) {
      const k = f.matched_domain || f.sni || f.http_host || f.dst_ip;
      destBytes.set(k, (destBytes.get(k) || 0) + (f.bytes_out || 0));
    }
    const topDest = card('Top destinations by bytes out', hbars(topN(destBytes, 8), { fmt: fmtBytes, onClick: i => go('flows', { target: i.name }) }));

    const hostPending = card('Hosts with most pending reviews', hbars(
      hosts.filter(x => x.pending_reviews > 0).sort((a, b) => b.pending_reviews - a.pending_reviews).slice(0, 8)
        .map(x => ({ name: x.network_id + '/' + x.id, label: x.display_name || x.id, title: `${x.id} @ ${x.network_id}`, value: x.pending_reviews, color: 'var(--high)', host: x })),
      { onClick: i => showHost(i.host.network_id, i.host.id, i.host) }));

    const topOpen = open.slice().sort((a, b) => b.risk_score - a.risk_score || (b.updated_at > a.updated_at ? 1 : -1)).slice(0, 8);
    const topCard = card('Highest-risk open items', reviewTable(topOpen, { omit: ['hits'] }), {
      flush: true, actions: h('a', { class: 'btn btn-sm', href: '#/reviews' }, 'Open inbox →'),
    });

    const gwCard = card('Gateway status', agents.length ? h('div', { style: { display: 'grid', gap: '10px' } }, agents.map(a => {
      const st = gwStatus(a);
      return h('div', { class: 'adapter', style: { cursor: 'pointer' }, onclick: () => go('gateways') },
        h('span', { class: 'status-dot', style: { '--c': st.color } }),
        h('b', null, a.name || a.id), h('span', { class: 'muted small' }, a.network_id),
        h('span', { class: 'muted small', style: { marginLeft: 'auto' } }, fmtRel(a.last_heartbeat_at)));
    })) : emptyState('No gateway agents have reported yet'));

    return h('div', null, kpis,
      h('div', { class: 'grid cols-3' }, topCard, h('div', { class: 'grid' }, riskCard, gwCard, sysCard)),
      h('div', { class: 'grid cols-2 section-gap' }, activity, reasonCard),
      h('div', { class: 'grid cols-2 section-gap' }, topDest, hostPending));
  }

  const BULK_MAX_IDS = 200;
  const BULK_MAX_LIMIT = 500;
  const BULK_NOTE = 'Bulk dismiss only closes review items as suppressed/dismissed. Egress policy, rules, and signed revisions are unchanged.';
  const canBulkDismiss = () => canWrite() && !!(state.me.features && state.me.features.bulk_review_dismiss) && (can('triage') || can('policy_admin'));
  // Network for a bulk filter action: the selected scope, or the token's only network.
  const bulkNetwork = () => state.net || (state.me && (state.me.networks || []).length === 1 ? state.me.networks[0] : '');
  // BEGIN bulkFilterRequest (pure; exercised by internal/console_e2e_test.go)
  // Server-side bulk filter body for the Reviews view. A single active status
  // chip (New, Needs Human, ...) is sent as filter.status so the dismissal never
  // broadens to every active review; only "Open" means all active statuses.
  function bulkFilterRequest(params, status, net, maxLimit) {
    const filter = {};
    if (status && status !== 'open') filter.status = status;
    if (params.host_id) filter.host_id = params.host_id;
    if (params.reason) filter.trigger_reason = params.reason;
    if (params.target_type) filter.target_type = params.target_type;
    const narrowed = Object.keys(filter).length > 0;
    const body = { network_id: net, limit: maxLimit };
    if (narrowed) body.filter = filter;
    else body.confirm_all_in_network = true;
    const desc = narrowed
      ? `All active reviews in ${net} matching ${Object.entries(filter).map(([k, v]) => `${k}=${v}`).join(', ')}.`
      : `EVERY active review in network ${net} (no narrowing filter).`;
    return { body, desc };
  }
  // END bulkFilterRequest

  // BEGIN reviewGroups (pure helpers; exercised by internal/web/review_groups_ui_test.mjs)
  const GROUP_BY_OPTIONS = [['', 'None'], ['host', 'Host'], ['role', 'Role'], ['target', 'Target'], ['domain', 'Domain (eTLD+1)'],
    ['port', 'Proto / Port'], ['trigger_reason', 'Trigger Reason'], ['ids_sid', 'IDS SID'], ['host_port', 'Host × Port'], ['host_sid', 'Host × SID']];
  const GROUP_SORT_OPTIONS = [['count', 'Count'], ['risk', 'Max Risk'], ['occurrences', 'Occurrences'], ['recent', 'Recent']];
  const GROUP_PAGE = 50;
  // Group filter keys (GET /api/v1/reviews/groups filter object -> list query).
  const DRILL_KEYS = ['network_id', 'host_id', 'role', 'target_type', 'target', 'domain', 'l4_proto', 'dst_port', 'trigger_reason', 'ids_sid'];
  // Drill-down route params the server-side bulk filter cannot express.
  const DRILL_ONLY = ['network_id', 'role', 'target', 'domain', 'l4_proto', 'dst_port', 'ids_sid'];
  // Inventory role sections, in display order.
  const ROLE_SECTIONS = ['server', 'infra', 'container', 'workstation', 'mobile', 'iot', 'vpn_client', 'unknown'];
  const present = v => v !== undefined && v !== null && v !== '';
  // Whether a route/drill param is set: l4_proto '' is an exact blank
  // protocol (absent = any), every other key treats '' as unset.
  const paramSet = (params, k) => k === 'l4_proto' ? params[k] !== undefined && params[k] !== null : present(params[k]);
  // Review list/group filters shared by the flat list, the group list and
  // every drill-down, from the Reviews route params.
  function reviewBaseQuery(params, status, net) {
    return {
      network_id: params.network_id || net || '',
      status: status || 'open',
      min_risk: params.min_risk || '',
      trigger_reason: params.reason || '',
      target_type: params.target_type || '',
      host_id: params.host_id || '',
      role: params.role || '',
      target: params.target || '',
      domain: params.domain || '',
      l4_proto: paramSet(params, 'l4_proto') ? String(params.l4_proto) : undefined,
      dst_port: present(params.dst_port) ? String(params.dst_port) : '',
      ids_sid: present(params.ids_sid) ? String(params.ids_sid) : '',
      search: params.q || '',
    };
  }
  // Comma-separated AND lists (trigger_reason, domain) as arrays.
  const splitAnd = v => String(v || '').split(',').map(x => x.trim()).filter(Boolean);
  // Union (intersection semantics: every value is required), base first.
  const unionList = (...lists) => [...new Set(lists.flat().filter(Boolean))];
  // The group's own value for each drill key, in query spelling.
  function drillValues(filter) {
    const out = {};
    if (!filter) return out;
    for (const k of DRILL_KEYS) {
      if (k === 'l4_proto') { if (filter.l4_proto !== undefined && filter.l4_proto !== null) out.l4_proto = String(filter.l4_proto); continue; }
      if (present(filter[k])) out[k] = String(filter[k]);
    }
    if (Array.isArray(filter.trigger_reasons)) out.trigger_reason = filter.trigger_reasons;
    if (Array.isArray(filter.domains)) out.domain = filter.domains;
    return out;
  }
  // The exact reviews of one group: its filter INTERSECTED with the base
  // query (list filters are unioned = every value required; a group never
  // replaces a narrower base filter).
  function groupDrillQuery(base, filter) {
    const q = { ...base };
    for (const [k, v] of Object.entries(drillValues(filter))) {
      if (k === 'trigger_reason' || k === 'domain') q[k] = unionList(splitAnd(base[k]), v).join(',');
      else q[k] = v;
    }
    return q;
  }
  // Flat-view route params selecting exactly one group (the Filter action).
  function groupFilterParams(params, filter) {
    const p = { ...params };
    for (const k of ['group_by', 'gsort', 'goffset', 'offset', 'review']) delete p[k];
    for (const [k, v] of Object.entries(drillValues(filter))) {
      if (k === 'trigger_reason') p.reason = unionList(splitAnd(params.reason), v).join(',');
      else if (k === 'domain') p.domain = unionList(splitAnd(params.domain), v).join(',');
      else p[k] = v;
    }
    return p;
  }
  // END reviewGroups

  async function viewReviews({ signal, params, alive }) {
    const status = params.status || 'open';
    const offset = Number(params.offset) || 0;
    const limit = PAGE_MAX;
    if (params.group_by) return viewReviewGroups();
    const base = reviewBaseQuery(params, status, state.net);
    // status (incl. the open/all aliases) and text search are server-side, so
    // a page is never re-filtered client-side into a partial view.
    const [data] = await Promise.all([api('/api/v1/reviews', { ...base, limit, offset }, signal), ensureHostNames(signal)]);
    const fetched = data.items || [];
    const rows = fetched;
    const bulk = canBulkDismiss();

    // Multi-select state (active reviews only; cleared on every re-render).
    const selected = new Set();
    let shown = rows;
    const selection = bulk ? {
      eligible: r => OPEN_STATUSES.includes(r.status),
      has: id => selected.has(id),
      setMany: (ids, on) => { for (const id of ids) { if (on) selected.add(id); else selected.delete(id); } redraw(); },
    } : null;

    const tableBox = h('div');
    const selBtn = h('button', { class: 'btn btn-sm btn-primary', id: 'bulkDismissSelected', disabled: true, onclick: () => dismissSelected() }, 'Dismiss selected (0)');
    const filterBtn = h('button', { class: 'btn btn-sm', id: 'bulkDismissFilter', onclick: () => dismissMatching() }, 'Dismiss matching filter…');
    const search = h('input', { type: 'search', class: 'search', placeholder: 'Search target, host, name, reason… (Enter)  ( / )', value: params.q || '', id: 'viewSearch' });
    const filterBlocker = () => {
      if (!bulkNetwork()) return 'Select a single network first';
      if (search.value.trim() || params.q) return 'Text search is not a bulk-filter field; clear it or use explicit selection';
      if (splitAnd(params.reason).length > 1) return 'Multiple required reasons are not a bulk-filter field; use explicit selection or Dismiss group…';
      if (params.min_risk) return 'Minimum-risk filter cannot be used for bulk dismiss (use explicit selection)';
      if (DRILL_ONLY.some(k => paramSet(params, k))) return 'Drill-down filters (network, role, target, domain, port, SID) are not bulk-filter fields; use explicit selection or Dismiss group…';
      if (status !== 'open' && !OPEN_STATUSES.includes(status)) return 'Switch to Open to dismiss active reviews';
      return '';
    };
    const redraw = () => {
      shown = rows;
      for (const id of [...selected]) if (!shown.some(r => r.id === id)) selected.delete(id);
      tableBox.replaceChildren(reviewTable(shown, { selection }), pager({ offset, count: fetched.length, limit, onPage: o => go('reviews', { ...params, offset: o }) }));
      selBtn.textContent = `Dismiss selected (${selected.size})`;
      selBtn.disabled = selected.size === 0;
      const blocker = filterBlocker();
      filterBtn.disabled = !!blocker;
      filterBtn.title = blocker || 'Preview (dry run) then dismiss every active review matching the server-side filters';
    };
    search.addEventListener('change', () => { if (alive()) go('reviews', { ...params, q: search.value.trim(), offset: '' }); });

    // Confirmation modal driven by a dry-run preview. Resolves {reason, token} or null.
    function bulkConfirmModal(pv, describe) {
      return new Promise(resolve => {
        const done = v => { closeModal(); resolve(v); };
        state.modalDone = done;
        const reason = h('textarea', { maxlength: 1000, required: true, placeholder: 'Why are these reviews benign/noise?', id: 'bulkReason' });
        const prot = pv.protected_hosts || [];
        const ack = prot.length ? h('input', { type: 'checkbox', id: 'bulkAck' }) : null;
        const goBtn = h('button', { class: 'btn btn-primary', id: 'bulkConfirm', disabled: true }, `Dismiss ${pv.selected_count} review${pv.selected_count === 1 ? '' : 's'}`);
        const sync = () => { goBtn.disabled = !reason.value.trim() || (ack && !ack.checked) || !pv.selected_count; };
        reason.addEventListener('input', sync);
        if (ack) ack.addEventListener('change', sync);
        goBtn.addEventListener('click', () => done({ reason: reason.value.trim(), token: pv.confirmation_token || '' }));
        openModal(
          h('h3', null, 'Dismiss reviews'),
          h('div', null, describe),
          h('div', { class: 'bulk-count' },
            h('b', null, fmtNum(pv.selected_count)), ` active review${pv.selected_count === 1 ? '' : 's'} will be dismissed`,
            pv.has_more ? h('span', { class: 'muted' }, ` (${fmtNum(pv.matched_count)} match; capped at this request's limit — repeat to continue)`) : null),
          (pv.skipped_ids || []).length ? h('div', { class: 'muted small' }, `${pv.skipped_ids.length} selected id(s) are no longer active and will be skipped.`) : null,
          (pv.sample_ids || []).length ? section('Sample', h('div', { class: 'mono small bulk-sample' }, pv.sample_ids.slice(0, 10).map(id => h('div', null, id)))) : null,
          prot.length ? h('div', { class: 'warn' }, `Includes reviews on protected host(s): ${prot.join(', ')}. Confirmation is single-use and bound to this exact selection.`) : null,
          h('label', { class: 'field' }, h('span', null, 'Reason (required, audited)'), reason),
          ack ? h('label', { class: 'check' }, ack, ' I understand this dismisses reviews on protected hosts') : null,
          h('div', { class: 'muted small' }, BULK_NOTE),
          h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => done(null) }, 'Cancel'), goBtn));
        setTimeout(() => reason.focus(), 0);
      });
    }

    // dry run -> modal -> execute (expected_count guards against drift).
    async function runBulk(body, describe) {
      let pv;
      try {
        pv = await apiWrite('POST', '/api/v1/reviews/bulk-dismiss', { ...body, dry_run: true }, '', signal);
      } catch (err) {
        if (err.name === 'AbortError' || !alive()) return null;
        if (err instanceof AuthError) { logout(err.message); return null; }
        toast(err.message, true); return null;
      }
      if (!alive()) return null;
      if (!pv.selected_count) { toast('No active reviews match'); return null; }
      const choice = await bulkConfirmModal(pv, describe);
      if (!choice || !alive()) { if (!choice) toast('Cancelled'); return null; }
      // expected_selection_digest binds execution to the exact previewed rows
      // (id, host, version, evidence); drift returns 409 and needs a new preview.
      const req = { ...body, reason: choice.reason, expected_count: pv.selected_count, expected_selection_digest: pv.selection_digest || '' };
      if (choice.token) req.confirmation_token = choice.token;
      return policyWrite('POST', '/api/v1/reviews/bulk-dismiss', req, { success: 'Dismissed' });
    }

    async function dismissSelected() {
      const byNet = new Map();
      for (const r of shown) if (selected.has(r.id)) {
        if (!byNet.has(r.network_id)) byNet.set(r.network_id, []);
        byNet.get(r.network_id).push(r.id);
      }
      let changed = false;
      for (const [net, ids] of byNet) {
        for (let i = 0; i < ids.length; i += BULK_MAX_IDS) {
          const chunk = ids.slice(i, i + BULK_MAX_IDS);
          const res = await runBulk({ network_id: net, review_ids: chunk }, `Explicit selection of ${chunk.length} review(s) in network ${net}.`);
          if (!res) { if (changed) render({ silent: true }); return; }
          changed = true;
        }
      }
      if (changed && alive()) render({ silent: true });
    }

    async function dismissMatching() {
      if (filterBlocker()) return;
      const { body, desc } = bulkFilterRequest(params, status, bulkNetwork(), BULK_MAX_LIMIT);
      const res = await runBulk(body, desc);
      if (res && alive()) render({ silent: true });
    }

    const chipFor = (val, label) => h('button', {
      class: 'chip' + (status === val ? ' active' : ''), onclick: () => go('reviews', { ...params, status: val, offset: '' }),
    }, label);
    const riskSel = h('select', { title: 'Minimum risk', onchange: e => go('reviews', { ...params, min_risk: e.target.value, offset: '' }) },
      [['', 'Any risk'], ['25', 'Risk ≥ 25'], ['45', 'Risk ≥ 45'], ['75', 'Risk ≥ 75']].map(([v, l]) => h('option', { value: v, selected: (params.min_risk || '') === v }, l)));
    const reasons = [...new Set([...KNOWN_REASONS, ...fetched.flatMap(r => r.trigger_reasons || [])])];
    const reasonSel = h('select', { title: 'Trigger reason', id: 'filterReason', onchange: e => go('reviews', { ...params, reason: e.target.value, offset: '' }) },
      h('option', { value: '' }, 'Any reason'), reasons.map(r => h('option', { value: r, selected: params.reason === r }, r)));
    const typeSel = h('select', { title: 'Target type', id: 'filterTargetType', onchange: e => go('reviews', { ...params, target_type: e.target.value, offset: '' }) },
      [['', 'Any target'], ['domain', 'Domain'], ['raw_ip', 'Raw IP']].map(([v, l]) => h('option', { value: v, selected: (params.target_type || '') === v }, l)));
    const hostIn = h('input', { type: 'text', placeholder: 'Host ID', id: 'filterHost', value: params.host_id || '', style: { width: '140px' } });
    hostIn.addEventListener('change', () => go('reviews', { ...params, host_id: hostIn.value.trim(), offset: '' }));

    const toolbar = h('div', null,
      h('div', { class: 'toolbar' }, h('div', { class: 'chips' },
        chipFor('open', 'Open'), ALL_STATUSES.map(s => chipFor(s, statusLabel(s))), chipFor('all', 'All'))),
      h('div', { class: 'toolbar filter-bar' }, search, hostIn, reasonSel, typeSel, riskSel, ...groupControls(),
        hasFilters() ? h('button', { class: 'btn btn-ghost btn-sm', onclick: () => go('reviews', { status }) }, 'Clear filters') : null,
        h('span', { class: 'spacer' }), h('span', { class: 'muted small' }, `${rows.length} item${rows.length === 1 ? '' : 's'}`)),
      drillBar(),
      bulk ? h('div', { class: 'toolbar bulk-bar' }, selBtn, filterBtn, h('span', { class: 'muted small' }, 'Dismiss only — never creates allow/deny rules.')) : null);

    redraw();
    if (params.review) setTimeout(() => $('#drawer').hidden && showReview(params.review), 0);
    return h('div', null, toolbar, h('div', { class: 'card' }, tableBox));

    // ---- shared by the flat and grouped views (hoisted; params/status only)
    function hasFilters() {
      return ['min_risk', 'reason', 'host_id', 'target_type', 'q', ...DRILL_ONLY].some(k => paramSet(params, k));
    }
    function groupControls() {
      const groupSel = h('select', { title: 'Group by', id: 'groupBy', onchange: e => go('reviews', { ...params, group_by: e.target.value, goffset: '', offset: '' }) },
        GROUP_BY_OPTIONS.map(([v, l]) => h('option', { value: v, selected: (params.group_by || '') === v }, v ? 'Group: ' + l : 'Group: None')));
      const sortSel = params.group_by ? h('select', { title: 'Group sort', id: 'groupSort', onchange: e => go('reviews', { ...params, gsort: e.target.value, goffset: '' }) },
        GROUP_SORT_OPTIONS.map(([v, l]) => h('option', { value: v, selected: (params.gsort || 'count') === v }, 'Sort: ' + l))) : null;
      return [groupSel, sortSel];
    }
    // Active drill-down filters (from a group's Filter action) as removable chips.
    function drillBar() {
      const active = DRILL_ONLY.filter(k => paramSet(params, k));
      if (splitAnd(params.reason).length > 1) active.push('reason');
      if (!active.length) return null;
      const show = k => k === 'l4_proto' && params[k] === '' ? '(blank)' : k === 'reason' ? splitAnd(params.reason).join(' & ') : params[k];
      return h('div', { class: 'toolbar drill-bar', id: 'drillBar' }, h('span', { class: 'muted small' }, 'Drill-down:'),
        active.map(k => h('button', { class: 'chip active', title: 'Remove filter', dataset: { drill: k }, onclick: () => go('reviews', { ...params, [k]: undefined, offset: '', goffset: '' }) },
          `${k === 'reason' ? 'trigger_reason' : k}=${show(k)} ×`)));
    }

    // ---- grouped Review Inbox (GET /api/v1/reviews/groups)
    async function viewReviewGroups() {
      const goffset = Number(params.goffset) || 0;
      const base = reviewBaseQuery(params, status, state.net);
      const dim = params.group_by;
      const dimLabel = (GROUP_BY_OPTIONS.find(([v]) => v === dim) || [dim, dim])[1];
      const data = await api('/api/v1/reviews/groups', { ...base, group_by: dim, sort: params.gsort || 'count', limit: GROUP_PAGE, offset: goffset }, signal);
      const groups = data.groups || [];
      const bulkOK = canBulkDismiss();
      const activeView = status === 'open' || OPEN_STATUSES.includes(status);

      const gsearch = h('input', { type: 'search', class: 'search', placeholder: 'Search target, host, reason… (Enter)', value: params.q || '', id: 'viewSearch' });
      gsearch.addEventListener('change', () => go('reviews', { ...params, q: gsearch.value.trim(), goffset: '' }));
      const hostIn = h('input', { type: 'text', placeholder: 'Host ID', id: 'filterHost', value: params.host_id || '', style: { width: '140px' } });
      hostIn.addEventListener('change', () => go('reviews', { ...params, host_id: hostIn.value.trim(), goffset: '' }));
      const reasonSel = h('select', { title: 'Trigger reason', id: 'filterReason', onchange: e => go('reviews', { ...params, reason: e.target.value, goffset: '' }) },
        h('option', { value: '' }, 'Any reason'), KNOWN_REASONS.map(r => h('option', { value: r, selected: params.reason === r }, r)));
      const typeSel = h('select', { title: 'Target type', id: 'filterTargetType', onchange: e => go('reviews', { ...params, target_type: e.target.value, goffset: '' }) },
        [['', 'Any target'], ['domain', 'Domain'], ['raw_ip', 'Raw IP']].map(([v, l]) => h('option', { value: v, selected: (params.target_type || '') === v }, l)));
      const riskSel = h('select', { title: 'Minimum risk', onchange: e => go('reviews', { ...params, min_risk: e.target.value, goffset: '' }) },
        [['', 'Any risk'], ['25', 'Risk ≥ 25'], ['45', 'Risk ≥ 45'], ['75', 'Risk ≥ 75']].map(([v, l]) => h('option', { value: v, selected: (params.min_risk || '') === v }, l)));
      const chip = (val, label) => h('button', { class: 'chip' + (status === val ? ' active' : ''), onclick: () => go('reviews', { ...params, status: val, goffset: '' }) }, label);

      const stat = (v, l) => h('span', { class: 'rg-stat' }, h('b', null, fmtNum(v)), ' ', l);
      const cards = groups.map(g => {
        const body = h('div', { class: 'rg-body', hidden: true });
        let ctrl = null, loaded = false;
        const expandBtn = h('button', { class: 'btn btn-sm', 'aria-expanded': 'false', dataset: { act: 'expand' } }, 'Expand');
        // Lazy inline drill-down; aborted with the view (stale-render guard).
        expandBtn.addEventListener('click', async () => {
          const open = body.hidden;
          body.hidden = !open;
          expandBtn.textContent = open ? 'Collapse' : 'Expand';
          expandBtn.setAttribute('aria-expanded', String(open));
          if (!open) { if (ctrl && !loaded) { ctrl.abort(); ctrl = null; } return; }
          if (loaded || ctrl) return;
          const c = ctrl = new AbortController();
          signal.addEventListener('abort', () => c.abort(), { once: true });
          body.replaceChildren(h('div', { class: 'muted small rg-loading' }, 'Loading reviews…'));
          try {
            const d = await api('/api/v1/reviews', { ...groupDrillQuery(base, g.filter), limit: PAGE_MAX, with_total: 1 }, c.signal);
            if (!alive() || c.signal.aborted || ctrl !== c) return;
            loaded = true;
            const items = d.items || [];
            const total = d.total_count ?? items.length;
            body.replaceChildren(...[reviewTable(items, {}),
              total > items.length ? h('div', { class: 'muted small rg-more' }, `Showing ${items.length} of ${fmtNum(total)} — use Filter to page through all.`) : null].filter(Boolean));
          } catch (err) {
            if (ctrl === c) ctrl = null;
            if (err.name === 'AbortError' || !alive()) return;
            handleInlineErr(body)(err);
          }
        });
        const filterBtn = h('button', { class: 'btn btn-sm', dataset: { act: 'filter' }, title: 'Show exactly this group in the flat list',
          onclick: () => go('reviews', groupFilterParams(params, g.filter)) }, 'Filter');
        const dismissBtn = bulkOK ? h('button', {
          class: 'btn btn-sm', dataset: { act: 'dismiss' }, disabled: !activeView,
          title: activeView ? 'Preview (dry run) then dismiss this group\'s active reviews' : 'Switch to Open to dismiss active reviews',
          onclick: () => dismissGroup(g),
        }, 'Dismiss group…') : null;
        return h('div', { class: 'rg-card', dataset: { key: g.key } },
          h('div', { class: 'rg-head' },
            h('div', { class: 'rg-title' }, h('div', { class: 'primary trunc', title: g.label }, g.label), g.subtitle ? h('div', { class: 'secondary trunc', title: g.subtitle }, g.subtitle) : null),
            h('div', { class: 'rg-stats' }, stat(g.review_count, g.review_count === 1 ? 'review' : 'reviews'), stat(g.total_occurrences, 'hits'),
              stat(g.host_count, g.host_count === 1 ? 'host' : 'hosts'), riskMeter(g.max_risk), timeEl(g.newest_updated_at)),
            h('div', { class: 'rg-actions' }, expandBtn, filterBtn, dismissBtn)),
          (g.sample_targets || []).length ? h('div', { class: 'rg-samples' }, (g.sample_targets || []).map(tag)) : null,
          body);
      });

      // Dismiss group…: load the group's active review ids (capped at the
      // bulk id limit), then the shared dry-run preview + confirmation modal.
      async function dismissGroup(g) {
        const net = (g.filter && g.filter.network_id) || base.network_id || bulkNetwork();
        if (!net) { toast('Select a single network first', true); return null; }
        let d;
        try {
          d = await api('/api/v1/reviews', { ...groupDrillQuery(base, g.filter), network_id: net, limit: BULK_MAX_IDS, with_total: 1 }, signal);
        } catch (err) {
          if (err.name === 'AbortError' || !alive()) return null;
          if (err instanceof AuthError) { logout(err.message); return null; }
          toast(err.message, true); return null;
        }
        if (!alive()) return null;
        const ids = (d.items || []).filter(r => OPEN_STATUSES.includes(r.status)).map(r => r.id);
        if (!ids.length) { toast('No active reviews in this group'); return null; }
        const fetched = (d.items || []).length;
        const total = Math.max(d.total_count ?? fetched, fetched);
        const capped = total > fetched;
        const desc = h('div', null,
          h('div', null, `${dimLabel} group “${g.label}” in network ${net}: ${fmtNum(ids.length)} of ${fmtNum(total)} matching review(s) loaded for dismissal.`),
          capped ? h('div', { class: 'warn', id: 'groupCapNote' }, `Capped at the ${BULK_MAX_IDS}-review bulk limit; dismiss the group again to continue with the remaining ${fmtNum(total - fetched)}.`) : null);
        const res = await runBulk({ network_id: net, review_ids: ids }, desc);
        if (res && alive()) render({ silent: true });
        return res;
      }

      const toolbar = h('div', null,
        h('div', { class: 'toolbar' }, h('div', { class: 'chips' }, chip('open', 'Open'), ALL_STATUSES.map(s => chip(s, statusLabel(s))), chip('all', 'All'))),
        h('div', { class: 'toolbar filter-bar' }, gsearch, hostIn, reasonSel, typeSel, riskSel, ...groupControls(),
          hasFilters() ? h('button', { class: 'btn btn-ghost btn-sm', onclick: () => go('reviews', { status, group_by: dim, gsort: params.gsort || '' }) }, 'Clear filters') : null,
          h('span', { class: 'spacer' }),
          h('span', { class: 'muted small', id: 'groupTotals' }, `${fmtNum(data.total_groups)} group${data.total_groups === 1 ? '' : 's'} · ${fmtNum(data.total_reviews)} review${data.total_reviews === 1 ? '' : 's'}`)),
        drillBar(),
        data.note ? h('div', { class: 'muted small rg-note' }, data.note) : null);
      const list = groups.length ? h('div', { class: 'rg-list', id: 'reviewGroups' }, cards) : emptyState('No review items match');
      return h('div', null, toolbar, h('div', { class: 'card' }, list,
        pager({ offset: goffset, count: groups.length, limit: GROUP_PAGE, hasMore: !!data.has_more, onPage: o => go('reviews', { ...params, goffset: o }) })));
    }
  }

  async function viewHosts({ signal, params }) {
    const data = await api('/api/v1/hosts', { ...netParam(), limit: PAGE_MAX }, signal);
    recordHosts(data.hosts, { complete: !state.net });
    updateNetworks(data.hosts, null);
    const all = (data.hosts || []).filter(inNet);
    // The hosts endpoint returns at most PAGE_MAX rows: never present a
    // capped list (or its role counts) as totals.
    const capped = (data.hosts || []).length >= PAGE_MAX;
    const capNote = capped ? h('span', { class: 'warn-text small', id: 'hostsCapNote', title: 'Counts cover only the hosts loaded' },
      `showing first ${PAGE_MAX} hosts — counts are partial`) : null;
    const roles = [...new Set(all.map(x => x.role).filter(Boolean))].sort();

    const tableBox = h('div');
    const search = h('input', { type: 'search', class: 'search', placeholder: 'Search host, name, IP…  ( / )', value: params.q || '', id: 'viewSearch' });
    const roleSel = h('select', null, h('option', { value: '' }, 'All roles'), roles.map(r => h('option', { value: r, selected: params.role === r }, r)));
    const pendingOnly = h('input', { type: 'checkbox', checked: params.pending === '1' });
    const byRole = h('input', { type: 'checkbox', id: 'hostsGroupRole', checked: params.group === 'role' });
    const redraw = () => {
      const q = search.value.trim().toLowerCase();
      const rows = all.filter(x => (!roleSel.value || x.role === roleSel.value)
        && (!pendingOnly.checked || x.pending_reviews > 0)
        && (!q || [x.id, x.display_name, x.network_id, x.role, x.mode, ...(x.active_ips || [])].join(' ').toLowerCase().includes(q)));
      if (byRole.checked) { tableBox.replaceChildren(roleSections(rows)); return; }
      tableBox.replaceChildren(hostTable('hosts', rows));
    };
    // Collapsible per-role sections (Group by Role); collapse state survives redraws.
    const roleSections = rows => {
      const roleOf = x => x.role || 'unknown';
      const order = [...ROLE_SECTIONS, ...[...new Set(rows.map(roleOf))].filter(r => !ROLE_SECTIONS.includes(r)).sort()];
      state.hostRoleCollapsed = state.hostRoleCollapsed || new Set();
      return h('div', { class: 'role-sections', id: 'hostRoleSections' }, order.map(role => {
        const rr = rows.filter(x => roleOf(x) === role);
        const collapsed = !rr.length || state.hostRoleCollapsed.has(role);
        const body = h('div', { class: 'role-body', hidden: collapsed }, rr.length ? hostTable('hosts-' + role, rr) : null);
        const head = h('button', {
          class: 'role-head' + (rr.length ? '' : ' empty'), type: 'button', 'aria-expanded': String(!collapsed), dataset: { role }, disabled: !rr.length,
          onclick: () => {
            const open = body.hidden;
            body.hidden = !open;
            head.setAttribute('aria-expanded', String(open));
            caret.textContent = open ? '▾' : '▸';
            if (open) state.hostRoleCollapsed.delete(role); else state.hostRoleCollapsed.add(role);
          },
        });
        const caret = h('span', { class: 'caret' }, collapsed ? '▸' : '▾');
        appendChildren(head, [caret, h('span', { class: 'role-name' }, role), h('span', { class: 'count-pill', title: capped ? 'partial: first ' + PAGE_MAX + ' hosts' : '' }, capped && rr.length ? rr.length + '+' : String(rr.length)),
          rr.some(x => x.pending_reviews > 0) ? badge(`${fmtNum(rr.reduce((a, x) => a + (x.pending_reviews || 0), 0))} pending`, 'b-high') : null]);
        return h('section', { class: 'role-section', dataset: { role } }, head, body);
      }));
    };
    const hostTable = (id, rows) => dataTable({
        id, rows, empty: 'No hosts match',
        onRow: x => showHost(x.network_id, x.id, x),
        selected: x => state.params.host === x.network_id + '/' + x.id,
        columns: [
          { key: 'host', label: 'Host', sort: x => x.display_name || x.id, render: x => h('div', null, h('div', { class: 'primary trunc', title: x.display_name || x.id }, x.display_name || x.id), h('div', { class: 'secondary mono trunc', title: x.id }, x.id)) },
          { key: 'net', label: 'Network', sort: x => x.network_id, render: x => badge(x.network_id, 'b-info') },
          { key: 'role', label: 'Role / mode', sort: x => x.role, render: x => h('span', { class: 'chips' }, badge(x.role || '—', 'b-mute'), badge(x.mode || '—', x.mode === 'enforce' ? 'b-high' : x.mode === 'warn' ? 'b-med' : 'b-mute'), x.protected ? badge('protected', 'b-high') : null) },
          { key: 'ips', label: 'Active IPs', render: x => (x.active_ips || []).length ? h('div', null, x.active_ips.slice(0, 3).map(tag), x.active_ips.length > 3 ? h('span', { class: 'muted small' }, `+${x.active_ips.length - 3}`) : null) : h('span', { class: 'muted' }, '—') },
          { key: 'baselines', label: 'Baselines', num: true, sort: x => x.baseline_count, render: x => fmtNum(x.baseline_count) },
          { key: 'pending', label: 'Pending', num: true, sort: x => x.pending_reviews, render: x => x.pending_reviews ? h('a', { href: buildHash('reviews', { host_id: x.id }), onclick: e => e.stopPropagation() }, badge(String(x.pending_reviews), 'b-high')) : h('span', { class: 'muted' }, '0') },
          { key: 'updated', label: 'Updated', sort: x => x.updated_at, render: x => timeEl(x.updated_at) },
        ],
      });
    const sync = () => { setParams({ q: search.value.trim(), role: roleSel.value, pending: pendingOnly.checked ? '1' : '', group: byRole.checked ? 'role' : '' }); redraw(); };
    search.addEventListener('input', debounce(sync, 150));
    roleSel.addEventListener('change', sync);
    pendingOnly.addEventListener('change', sync);
    byRole.addEventListener('change', sync);
    redraw();

    if (params.host) {
      const [n, ...rest] = params.host.split('/');
      const id = rest.join('/');
      const known = all.find(x => x.network_id === n && x.id === id) || (data.hosts || []).find(x => x.network_id === n && x.id === id);
      setTimeout(() => $('#drawer').hidden && showHost(n, id, known), 0);
    }
    const writableNets = () => ((state.me && state.me.networks) || state.networks).filter(Boolean);
    const newHost = can('mode_admin') && canWrite()
      ? h('button', { class: 'btn btn-sm btn-primary', onclick: () => newHostDialog(writableNets()) }, 'New host…') : null;
    return h('div', null,
      h('div', { class: 'toolbar' }, search, roleSel, h('label', { class: 'toggle' }, pendingOnly, 'Pending only'), h('label', { class: 'toggle' }, byRole, 'Group by Role'),
        h('span', { class: 'spacer' }), newHost, capNote, h('span', { class: 'muted small' }, capped ? `${all.length}+ hosts` : `${all.length} hosts`)),
      h('div', { class: 'card' }, tableBox));
  }

  async function viewFlows({ signal, params }) {
    const limit = Number(params.limit) || 100;
    const offset = Number(params.offset) || 0;
    const net = params.net || state.net;
    const [data] = await Promise.all([api('/api/v1/flows', {
      network_id: net || '', host_id: params.host || '', target: params.target || '', limit, offset,
    }, signal), ensureHostNames(signal)]);
    const rows = data.flows || [];
    const hostIn = h('input', { type: 'text', placeholder: 'Host ID', value: params.host || '', style: { width: '150px' } });
    const targetIn = h('input', { type: 'search', class: 'search', placeholder: 'Exact domain / SNI / IP', value: params.target || '', id: 'viewSearch' });
    const apply = () => go('flows', { ...params, host: hostIn.value.trim(), target: targetIn.value.trim(), offset: '' });
    hostIn.addEventListener('change', apply);
    targetIn.addEventListener('change', apply);
    const sizeSel = h('select', { onchange: e => go('flows', { ...params, limit: e.target.value, offset: '' }) },
      ['50', '100', '200'].map(v => h('option', { value: v, selected: String(limit) === v }, v + ' / page')));

    const out = rows.reduce((s, f) => s + (f.bytes_out || 0), 0);
    const inn = rows.reduce((s, f) => s + (f.bytes_in || 0), 0);
    return h('div', null,
      h('div', { class: 'toolbar' }, targetIn, hostIn, sizeSel,
        (params.host || params.target || params.net) ? h('button', { class: 'btn btn-ghost btn-sm', onclick: () => go('flows') }, 'Clear filters') : null,
        h('span', { class: 'spacer' }),
        h('span', { class: 'muted small' }, `↑ ${fmtBytes(out)}  ↓ ${fmtBytes(inn)} on this page`)),
      h('div', { class: 'card' }, flowTable(rows), pager({ offset, count: rows.length, limit, onPage: o => go('flows', { ...params, offset: o }) })));
  }

  function gwStatus(a) {
    const t = parseTs(a.last_heartbeat_at);
    const age = t ? Date.now() - t : Infinity;
    if (age < ONLINE_MS) return { key: 'online', label: 'Online', color: 'var(--ok)', cls: 'b-ok' };
    if (age < STALE_MS) return { key: 'stale', label: 'Stale', color: 'var(--med)', cls: 'b-med' };
    return { key: 'offline', label: 'Offline', color: 'var(--crit)', cls: 'b-crit' };
  }

  async function viewGateways({ signal }) {
    const data = await api('/api/v1/gateways', null, signal);
    updateNetworks(null, data.agents);
    const agents = (data.agents || []).filter(inNet);
    if (!agents.length) return card(null, emptyState('No gateway agents have reported yet. Start exitward-agent with an agent token.', '📡'));

    const metric = (k, v, level) => h('div', { class: 'metric' }, h('div', { class: 'k' }, k), h('div', { class: 'v ' + (level || '') }, v));
    return h('div', { class: 'grid gw-grid' }, agents.map(a => {
      const st = gwStatus(a);
      const hl = tryParse(a.health_json) || {};
      const synced = a.desired_revision === a.installed_revision && a.installed_revision === a.acked_revision;
      return h('section', { class: 'card gw' },
        h('div', { class: 'card-head clickable', title: 'Show gateway details', onclick: e => { if (!fromInteractive(e)) showGatewayDetail(a); } },
          h('span', { class: 'status-dot', style: { '--c': st.color } }),
          h('div', { style: { minWidth: 0 } }, h('h3', { class: 'trunc', title: a.name || a.id }, a.name || a.id), h('div', { class: 'muted small mono trunc', title: a.id }, a.id)),
          h('span', { class: 'spacer' }), badge(st.label, st.cls),
          h('button', { class: 'btn btn-sm', onclick: e => { e.stopPropagation(); showGatewayDetail(a); } }, 'Details')),
        h('div', { class: 'card-body', style: { display: 'grid', gap: '12px' } },
          kv([
            ['Network', badge(a.network_id, 'b-info')],
            ['Role', a.role || '—'],
            ['Version', hl.agent_version || '—'],
            ['Last heartbeat', h('span', { title: fmtAbs(a.last_heartbeat_at) }, fmtRel(a.last_heartbeat_at))],
            ['Policy sync', hl.policy_status ? h('span', { class: 'chips' }, badge(hl.policy_status, hl.policy_status === 'ok' ? 'b-ok' : hl.policy_status === 'degraded' ? 'b-med' : 'b-crit'), h('span', { class: 'mono small' }, `r${hl.policy_revision || 0} · ${String(hl.policy_bundle_sha256 || '').slice(0, 12)}`), h('span', { class: 'muted small' }, hl.policy_valid_until ? `valid until ${fmtAbs(hl.policy_valid_until)}` : '')) : 'Disabled'],
            ['Policy revision', h('span', { class: 'chips' },
              h('span', { class: 'mono small', title: 'desired / installed / acked' }, `${a.desired_revision} / ${a.installed_revision} / ${a.acked_revision}`),
              badge(synced ? 'in sync' : 'drift', synced ? 'b-ok' : 'b-med'))],
          ]),
          h('div', { class: 'metrics' },
            metric('Spool', fmtBytes(hl.spool_bytes)),
            metric('Evictions', fmtNum(hl.spool_evictions || 0), hl.spool_evictions ? 'bad' : ''),
            metric('Quarantined', fmtNum(hl.quarantined_batches || 0), hl.quarantined_batches ? 'warn' : ''),
            metric('Parse errors', fmtNum(hl.parse_errors || 0), hl.parse_errors ? 'warn' : ''),
            metric('Capture drops', fmtNum(hl.capture_drops || 0), hl.capture_drops ? 'bad' : ''),
            metric('Collector lag', hl.collector_lag_ms != null ? (hl.collector_lag_ms >= 1000 ? (hl.collector_lag_ms / 1000).toFixed(1) + ' s' : hl.collector_lag_ms + ' ms') : '—', hl.collector_lag_ms > 10000 ? 'warn' : '')),
          (hl.adapters || []).length ? h('div', null,
            h('div', { class: 'muted small', style: { marginBottom: '6px', textTransform: 'uppercase', letterSpacing: '.05em' } }, 'Adapters'),
            h('div', { class: 'adapters' }, hl.adapters.map(ad => h('div', { class: 'adapter' },
              h('span', { class: 'status-dot', style: { '--c': ad.status === 'ok' ? 'var(--ok)' : ad.status === 'degraded' ? 'var(--med)' : 'var(--crit)' } }),
              h('b', null, ad.name), h('span', { class: 'muted small' }, fmtNum(ad.events_read) + ' events'),
              ad.last_error ? h('span', { class: 'err', title: ad.last_error }, ad.last_error) : null)))) : null,
          h('details', null, h('summary', { class: 'muted small', style: { cursor: 'pointer' } }, 'Raw health report'), jsonView(a.health_json || '{}'))));
    }));
  }

  async function viewPolicies({ signal, params }) {
    const [data] = await Promise.all([api('/api/v1/policies', null, signal), ensureHostNames(signal)]);
    const all = (data.rules || []).filter(inNet);
    const actions = [...new Set(all.map(r => r.action))].sort();
    const tableBox = h('div');
    const search = h('input', { type: 'search', class: 'search', placeholder: 'Search pattern, scope, reason…  ( / )', value: params.q || '', id: 'viewSearch' });
    let action = params.action || '';
    const chips = h('div', { class: 'chips' });
    const drawChips = () => chips.replaceChildren(
      ...[['', 'All'], ...actions.map(a => [a, a])].map(([v, l]) => h('button', {
        class: 'chip' + (action === v ? ' active' : ''), onclick: () => { action = v; setParams({ action: v }); drawChips(); redraw(); },
      }, l, h('span', { class: 'n' }, v ? all.filter(r => r.action === v).length : all.length))));
    const ruleState = r => r.revoked_at ? badge('revoked', 'b-mute')
      : r.expired_at ? badge('expired', 'b-mute')
      : !r.enabled ? badge('disabled', 'b-mute')
        : r.expires_at && parseTs(r.expires_at) < Date.now() ? badge('expired', 'b-mute')
          : r.expires_at ? badge('expires ' + fmtRel(r.expires_at), 'b-med') : badge('active', 'b-ok');
    const isActive = r => !r.revoked_at && !r.expired_at && r.enabled && !(r.expires_at && parseTs(r.expires_at) < Date.now());
    const canRevoke = () => canWrite() && can('policy_admin');
    const redraw = () => {
      const q = search.value.trim().toLowerCase();
      const rows = all.filter(r => (!action || r.action === action) && (!q || [r.pattern, r.scope_type, r.scope_id, scopeText(r), r.reason, r.created_by, r.network_id].join(' ').toLowerCase().includes(q)));
      tableBox.replaceChildren(dataTable({
        id: 'policies', rows, empty: 'No policy rules. Approve or grant from the Review Inbox to create desired-policy rules.', onRow: r => showPolicyDetail(r, ruleState),
        columns: [
          { key: 'action', label: 'Action', sort: r => r.action, render: r => actionBadge(r.action) },
          { key: 'pattern', label: 'Match', sort: r => r.pattern, render: r => h('div', null, h('div', { class: 'primary mono trunc', title: r.pattern }, r.pattern), h('div', { class: 'secondary' }, r.match_type + (r.dst_port ? ` · ${r.l4_proto || 'any'}/${r.dst_port}` : r.l4_proto ? ` · ${r.l4_proto}` : ''))) },
          { key: 'scope', label: 'Scope', sort: r => r.scope_type + scopeText(r), render: scopeCell },
          { key: 'state', label: 'State', render: ruleState },
          { key: 'by', label: 'Created', sort: r => r.created_at, render: r => h('div', null, timeEl(r.created_at), h('div', { class: 'secondary' }, r.created_by)) },
          { key: 'reason', label: 'Reason', render: r => h('div', { class: 'trunc', title: r.reason }, r.reason || '—') },
          { key: 'ops', label: '', render: r => isActive(r) && canRevoke(r) ? h('button', { class: 'btn btn-sm btn-danger', onclick: async e => {
            e.stopPropagation();
            const v = await promptModal({ title: `Revoke ${r.action} rule`, submit: 'Revoke', fields: [{ key: 'reason', label: 'Reason', type: 'textarea' }], note: `${r.pattern} · ${r.scope_type} ${scopeText(r)} @ ${r.network_id}. ${DESIRED_NOTE}.` });
            if (!v) return;
            const res = await policyWrite('DELETE', `/api/v1/policies/${encodeURIComponent(r.id)}?network_id=${encodeURIComponent(r.network_id)}`, { reason: v.reason }, { success: 'Revoked' });
            if (res) render({ silent: true });
          } }, 'Revoke') : null },
        ],
      }));
    };
    search.addEventListener('input', debounce(() => { setParams({ q: search.value.trim() }); redraw(); }, 150));
    drawChips();
    redraw();
    const revBox = h('div');
    const revNet = state.net || (state.me && (state.me.networks || []).length === 1 ? state.me.networks[0] : '') || (all[0] && all[0].network_id) || '';
    if (revNet && state.me && state.me.features && state.me.features.policy_writes) {
      try {
        const rv = await api('/api/v1/revisions/latest', { network_id: revNet }, signal);
        const rev = rv.revision;
        revBox.appendChild(h('div', { class: 'card' }, h('div', { class: 'card-body rev-card' },
          badge(rev ? `Signed Policy Revision #${rev.revision}` : 'No signed revision yet', rev ? 'b-ok' : 'b-mute'),
          badge(DESIRED_NOTE, 'b-info'),
          h('span', { class: 'muted small' }, `network ${revNet}`),
          rev ? h('span', { class: 'muted small' }, `issued ${fmtRel(rev.issued_at)} · valid until ${fmtAbs(rev.valid_until)}`) : null,
          h('span', { class: 'muted small mono' }, `ed25519 key ${rv.key_id}`),
          rev ? copyable(rev.content_sha256, 'sha256 ' + String(rev.content_sha256 || '').slice(0, 12) + '…') : null)));
      } catch (err) {
        if (err.name === 'AbortError') throw err;
        if (err instanceof AuthError) throw err;
      }
    }
    return h('div', { style: { display: 'grid', gap: '14px' } }, revBox,
      h('div', null, h('div', { class: 'toolbar' }, chips, h('span', { class: 'spacer' }), search), h('div', { class: 'card' }, tableBox)));
  }

  // ------------------------------------------------------------------ signal suppressions
  const canSuppress = () => canWrite() && !!(state.me.features && state.me.features.signal_suppressions) && (can('triage') || can('policy_admin'));
  const canRevokeSuppression = r => canWrite() && (can('policy_admin') || (can('triage') && r.scope_type === 'host' && NARROW_TARGETS.includes(r.target_type)));
  function signalSID(s) {
    const raw = tryParse(s.raw_summary_json || '') || {};
    const meta = raw.metadata || {};
    const fromMeta = parseInt(meta.sid, 10);
    if (fromMeta > 0) return fromMeta;
    const m = /^\s*SID:(\d+)/.exec(s.signature_or_scenario || '');
    return m ? parseInt(m[1], 10) : 0;
  }
  // Resolves the SID for this review in strict priority order: a signal for the
  // same target, then the review's own evidence.signature. Never falls back to
  // an unrelated host signal (that could pre-fill the wrong SID).
  function reviewSID(it, signals, evidence) {
    const isIP = v => /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || (v.includes(':') && /^[0-9a-fA-F:.]+$/.test(v));
    const hit = signals.map(s => ({ s, sid: signalSID(s) })).find(x => x.sid > 0 && (x.s.domain === it.target || x.s.indicator === it.target));
    if (hit) {
      const ind = hit.s.indicator || '';
      return { sid: hit.sid, source: hit.s.source || 'suricata', ip: isIP(ind) ? ind : '', signature: hit.s.signature_or_scenario || (evidence && evidence.signature) || '' };
    }
    const m = evidence && /^\s*SID:(\d+)/.exec(evidence.signature || '');
    if (!m) return null;
    const ip = [evidence.indicator, evidence.dst_ip].find(v => v && isIP(v)) || '';
    return { sid: parseInt(m[1], 10), source: evidence.source || 'suricata', ip, signature: evidence.signature || '' };
  }
  function signalCard(s) {
    const sc = sevClass(s.severity);
    const sup = s.suppressed_by || '';
    return h('div', { class: 'signal' + (sup ? ' suppressed' : ''), style: { '--c': `var(--${sc === 'info' ? 'accent' : sc})` } },
      h('div', { class: 'chips' }, badge(s.signal_type, 'b-' + sc), badge('sev ' + s.severity, 'b-mute'),
        sup ? badge(sup.startsWith('config:') ? 'suppressed · config SID' : 'suppressed', 'b-mute', 'Suppressed by ' + sup) : null,
        h('span', { class: 'muted small' }, s.source + ' · ' + fmtAbs(s.observed_at))),
      h('div', null, h('b', null, s.signature_or_scenario || '—')),
      s.domain ? h('div', { class: 'mono small' }, s.domain + (s.domain_source ? ` · ${s.domain_source}` : '')) : null,
      s.indicator ? h('div', { class: 'mono small muted' }, s.indicator) : null,
      s.raw_summary_json && s.raw_summary_json !== '{}' ? h('details', null, h('summary', { class: 'muted small' }, 'Raw summary'), jsonView(s.raw_summary_json)) : null);
  }
  const SIG_PREFIX_MIN = 4;
  // The server ignores a leading "SID:<n> " on signals; mirror it so the
  // pre-filled prefix and the length check match what will be stored.
  const stripSIDPrefix = v => String(v || '').replace(/^\s*SID:\d+\s*/i, '').trim();
  // Inline form defaulting to the narrowest safe scope: host + exact domain (or IP).
  function suppressSIDModal(it, host, info) {
    return new Promise(resolve => {
      const done = v => { closeModal(); resolve(v); };
      state.modalDone = done;
      const admin = can('policy_admin');
      const isDomain = it.target_type === 'domain';
      const ipDefault = isDomain ? (info.ip || '') : it.target;
      const scopeSel = h('select', null, [
        ['host', `Host ${hostText(it.network_id, it.host_id)}`],
        admin && host && host.role ? ['role', `Role ${host.role}`] : null,
        admin ? ['network', `Network ${it.network_id}`] : null,
      ].filter(Boolean).map(([v, l]) => h('option', { value: v }, l)));
      const targetSel = h('select', null, [
        isDomain ? ['domain_exact', 'Exact domain'] : null,
        isDomain ? ['domain_suffix', 'Domain suffix (whole DNS labels)'] : null,
        ['ip', 'IP address'],
        admin ? ['any', 'Any destination'] : null,
      ].filter(Boolean).map(([v, l]) => h('option', { value: v, selected: v === (isDomain ? 'domain_exact' : 'ip') }, l)));
      const valueIn = h('input', { type: 'text', value: isDomain ? it.target : ipDefault, required: true });
      // Match: the exact SID, or (Issue #26) a case-insensitive signature
      // prefix that also covers a rotating-SID family.
      const sigDefault = stripSIDPrefix(info.signature || '');
      const matchSel = h('select', null, [['sid', `SID ${info.sid} (exact)`], ['signature_prefix', 'Signature prefix (case-insensitive)']]
        .map(([v, l]) => h('option', { value: v, selected: v === 'sid' }, l)));
      const prefixIn = h('input', { type: 'text', value: sigDefault, minlength: SIG_PREFIX_MIN, maxlength: 512,
        placeholder: 'e.g. ET POLICY Example Family (min 4 chars)' });
      const prefixField = h('label', { class: 'field' }, h('span', null, 'Signature prefix'), prefixIn,
        h('span', { class: 'muted small' }, `Literal prefix, at least ${SIG_PREFIX_MIN} characters; a leading "SID:n " is ignored. No regex.`));
      const ttlSel = h('select', null, SUPPRESS_TTLS.map(([v, l]) => h('option', { value: String(v), selected: v === 24 * 3600 }, l)));
      const reasonIn = h('textarea', { maxlength: 1000, required: true, placeholder: 'Why is this alert benign for this scope?' });
      const open = OPEN_STATUSES.includes(it.status);
      const dismissCb = h('input', { type: 'checkbox', checked: open, disabled: !open });
      const summary = h('div', { class: 'muted small mono' });
      const update = () => {
        const tt = targetSel.value;
        valueIn.disabled = tt === 'any';
        valueIn.required = tt !== 'any';
        if (tt === 'any') valueIn.value = '';
        else if (tt === 'ip' && (!valueIn.value || valueIn.value === it.target) && ipDefault) valueIn.value = ipDefault;
        else if (tt !== 'ip' && isDomain && (!valueIn.value || valueIn.value === ipDefault)) valueIn.value = it.target;
        const scopeID = scopeSel.value === 'host' ? it.host_id : scopeSel.value === 'role' ? host.role : it.network_id;
        const byPrefix = matchSel.value === 'signature_prefix';
        prefixField.hidden = !byPrefix;
        prefixIn.required = byPrefix;
        const match = byPrefix ? `prefix "${stripSIDPrefix(prefixIn.value)}"` : `SID ${info.sid}`;
        summary.textContent = `${info.source} ${match} · ${scopeSel.value}:${scopeID} · ${tt}${valueIn.value ? ' ' + valueIn.value : ''}`;
      };
      matchSel.addEventListener('change', update);
      prefixIn.addEventListener('input', update);
      scopeSel.addEventListener('change', update);
      targetSel.addEventListener('change', update);
      valueIn.addEventListener('input', update);
      update();
      const field = (label, el) => h('label', { class: 'field' }, h('span', null, label), el);
      const form = h('form', { style: { display: 'grid', gap: '12px' }, onsubmit: e => {
        e.preventDefault();
        const scope = scopeSel.value;
        const byPrefix = matchSel.value === 'signature_prefix';
        const prefix = stripSIDPrefix(prefixIn.value);
        if (byPrefix && prefix.length < SIG_PREFIX_MIN) { toast(`Signature prefix must be at least ${SIG_PREFIX_MIN} characters (excluding a leading SID:n).`, true); return; }
        const body = {
          network_id: it.network_id, source: info.source, match_kind: byPrefix ? 'signature_prefix' : 'sid', match_value: byPrefix ? prefix : String(info.sid),
          scope_type: scope, scope_id: scope === 'host' ? it.host_id : scope === 'role' ? host.role : it.network_id,
          target_type: targetSel.value, target_value: targetSel.value === 'any' ? '' : valueIn.value.trim(),
          ttl_sec: Number(ttlSel.value), reason: reasonIn.value.trim(),
        };
        if (dismissCb.checked && open) body.dismiss_review_id = it.id;
        done(body);
      } },
      h('div', { class: 'chips' }, badge(info.source, 'b-info'), badge('SID ' + info.sid, 'b-crit'), host && host.protected ? badge('protected host', 'b-high') : null),
      field('Match', matchSel), prefixField,
      field('Scope', scopeSel), field('Target', targetSel), field('Target value', valueIn), field('Duration', ttlSel), field('Reason', reasonIn),
      h('label', { class: 'check' }, dismissCb, ' Dismiss this review'),
      summary,
      h('div', { class: 'muted small' }, (admin ? '' : 'Triage tokens may only create host-scoped domain / IP suppressions. ') +
        'Protected hosts, network scope and infra/iot/server roles require two-step confirmation. ' + SUPPRESS_NOTE),
      h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onclick: () => done(null) }, 'Cancel'), h('button', { class: 'btn btn-primary', type: 'submit' }, 'Suppress')));
      openModal(h('h3', null, 'Suppress SID'), form);
    });
  }
  async function hostSignals(netId, hostId, signal) {
    const toggle = h('input', { type: 'checkbox' });
    const box = h('div');
    const load = async () => {
      box.replaceChildren(loadingSkeleton(3));
      const data = await api(`/api/v1/hosts/${encodeURIComponent(netId)}/${encodeURIComponent(hostId)}/signals`,
        { limit: 100, include_suppressed: toggle.checked ? 'true' : '' }, signal);
      const rows = data.signals || [];
      box.replaceChildren(rows.length
        ? h('div', { class: 'card' }, h('div', { class: 'card-body', style: { display: 'grid', gap: '10px' } }, rows.map(signalCard)))
        : emptyState(toggle.checked ? 'No IDS / TI signals recorded' : 'No unsuppressed IDS / TI signals'));
    };
    toggle.addEventListener('change', () => load().catch(handleInlineErr(box)));
    const wrap = h('div', null, h('div', { class: 'toolbar' }, h('label', { class: 'check' }, toggle, ' Show suppressed')), box);
    await load();
    return wrap;
  }
  function suppressionState(r) {
    if (r.revoked_at) return r.revoked_by === 'expiry-reaper' ? badge('expired', 'b-mute') : badge('revoked', 'b-mute', r.revoked_by ? 'by ' + r.revoked_by : undefined);
    if (r.expires_at && parseTs(r.expires_at) < Date.now()) return badge('expired', 'b-mute');
    if (r.expires_at) return badge('expires ' + fmtRel(r.expires_at), 'b-med');
    return badge('permanent', 'b-ok');
  }
  async function viewSuppressions({ signal, params }) {
    const inactive = params.inactive === '1';
    const [data] = await Promise.all([api('/api/v1/suppressions', { ...netParam(), include_inactive: inactive ? 'true' : '' }, signal), ensureHostNames(signal)]);
    const all = (data.suppressions || []).filter(inNet);
    const tableBox = h('div');
    const search = h('input', { type: 'search', class: 'search', placeholder: 'Search SID, scope, target, reason…  ( / )', value: params.q || '', id: 'viewSearch' });
    const toggle = h('input', { type: 'checkbox', checked: inactive });
    toggle.addEventListener('change', () => { setParams({ inactive: toggle.checked ? '1' : '' }); render({ silent: true }); });
    const redraw = () => {
      const q = search.value.trim().toLowerCase();
      const rows = all.filter(r => !q || [r.source, r.match_kind, r.match_value, r.scope_type, r.scope_id, scopeText(r), r.target_type, r.target_value, r.reason, r.created_by, r.network_id].join(' ').toLowerCase().includes(q));
      tableBox.replaceChildren(dataTable({
        id: 'suppressions', rows, onRow: showSuppressionDetail, empty: inactive ? 'No signal suppressions.' : 'No active signal suppressions. Use “Suppress SID” on an IDS review to create one.',
        columns: [
          { key: 'match', label: 'Match', sort: r => r.match_value, render: r => h('div', null, h('div', { class: 'primary mono trunc', title: r.match_value }, (r.match_kind === 'sid' ? 'SID ' : '') + r.match_value), h('div', { class: 'secondary' }, r.source + ' · ' + r.match_kind)) },
          { key: 'scope', label: 'Scope', sort: r => r.scope_type + scopeText(r), render: scopeCell },
          { key: 'target', label: 'Target', sort: r => r.target_value, render: r => h('div', null, h('div', { class: 'primary mono trunc', title: r.target_value }, r.target_value || 'any'), h('div', { class: 'secondary' }, r.target_type + (r.l4_proto || r.dst_port ? ` · ${r.l4_proto || 'any'}/${r.dst_port || '*'}` : ''))) },
          { key: 'state', label: 'State', render: suppressionState },
          { key: 'hits', label: 'Hits', num: true, sort: r => r.hit_count, render: r => fmtNum(r.hit_count) },
          { key: 'last', label: 'Last hit', sort: r => r.last_hit_at || '', render: r => r.last_hit_at ? timeEl(r.last_hit_at) : '—' },
          { key: 'reason', label: 'Reason', render: r => h('div', { class: 'trunc', title: r.reason }, r.reason || '—') },
          { key: 'by', label: 'Created', sort: r => r.created_at, render: r => h('div', null, timeEl(r.created_at), h('div', { class: 'secondary' }, r.created_by)) },
          { key: 'ops', label: '', render: r => !r.revoked_at && canRevokeSuppression(r) ? h('button', { class: 'btn btn-sm btn-danger', onclick: async e => {
            e.stopPropagation();
            const v = await promptModal({ title: 'Revoke signal suppression', submit: 'Revoke', fields: [{ key: 'reason', label: 'Reason', type: 'textarea' }],
              note: `${r.source} ${r.match_kind} ${r.match_value} · ${r.scope_type} ${scopeText(r)} · ${r.target_type} ${r.target_value || ''}. Matching signals will raise reviews again.` });
            if (!v) return;
            const res = await policyWrite('POST', `/api/v1/suppressions/${encodeURIComponent(r.id)}/revoke`, { network_id: r.network_id, reason: v.reason }, { success: 'Revoked' });
            if (res) render({ silent: true });
          } }, 'Revoke') : null },
        ],
      }));
    };
    search.addEventListener('input', debounce(() => { setParams({ q: search.value.trim() }); redraw(); }, 150));
    redraw();
    return h('div', { style: { display: 'grid', gap: '14px' } },
      h('div', { class: 'card' }, h('div', { class: 'card-body rev-card' }, badge(SUPPRESS_NOTE, 'b-info'))),
      h('div', null, h('div', { class: 'toolbar' }, h('label', { class: 'check' }, toggle, ' Show inactive / revoked'), h('span', { class: 'spacer' }), search),
        h('div', { class: 'card' }, tableBox)));
  }

  // ------------------------------------------------------------------ dynamic triage rules (migration 0007)
  const TRIAGE_NOTE = 'Triage rules shape review / alert creation only. Egress policy is unchanged (no state version bump, no signed revision).';
  const EXEMPT_TTLS = [[0, 'Permanent'], [24 * 3600, '24 hours'], [7 * 24 * 3600, '7 days'], [30 * 24 * 3600, '30 days']];
  const PROTOS = [['any', 'any'], ['tcp', 'tcp'], ['udp', 'udp'], ['icmp', 'icmp'], ['icmpv6', 'icmpv6']];
  const canTriageAdmin = () => canWrite() && !!(state.me.features && state.me.features.dynamic_triage) && can('policy_admin');
  const csvList = v => String(v || '').split(',').map(x => x.trim()).filter(Boolean);
  const csvInts = v => csvList(v).map(x => parseInt(x, 10)).filter(n => Number.isFinite(n));
  const cidrList = v => [...new Set(String(v || '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean))];
  const triageNets = () => (state.net ? [state.net] : (state.me && state.me.networks) || state.networks.slice());
  const portsText = (list, ranges) => [...(list || []).map(String), ...(ranges || [])].join(', ') || 'any';
  function activeState(r) {
    if (r.revoked_at) return r.revoked_by === 'expiry-reaper' ? badge('expired', 'b-mute') : badge('revoked', 'b-mute', r.revoked_by ? 'by ' + r.revoked_by : undefined);
    if (r.expires_at && parseTs(r.expires_at) < Date.now()) return badge('expired', 'b-mute');
    if (r.expires_at) return badge('expires ' + fmtRel(r.expires_at), 'b-med');
    return badge('active', 'b-ok');
  }
  function revokeButton(label, path, r, note) {
    return h('button', { class: 'btn btn-sm btn-danger', onclick: async e => {
      e.stopPropagation();
      const v = await promptModal({ title: label, submit: 'Revoke', fields: [{ key: 'reason', label: 'Reason', type: 'textarea' }], note });
      if (!v) return;
      const res = await policyWrite('POST', path, { network_id: r.network_id, reason: v.reason }, { success: 'Revoked' });
      if (res) render({ silent: true });
    } }, 'Revoke');
  }
  async function exemptionsCard(signal, inactive) {
    const [data] = await Promise.all([api('/api/v1/exemptions', { ...netParam(), include_inactive: inactive ? 'true' : '' }, signal), ensureHostNames(signal)]);
    const rows = (data.exemptions || []).filter(inNet);
    const create = async () => {
      const nets = triageNets();
      const v = await promptModal({ title: 'New flow exemption', submit: 'Create', note: 'At least one port or port range is required. Protected hosts, network scope and infra / iot / server roles require two-step confirmation. ' + TRIAGE_NOTE, fields: [
        { key: 'network_id', label: 'Network', type: 'select', options: nets.map(n => [n, n]), value: nets[0] },
        { key: 'scope_type', label: 'Scope', type: 'select', options: [['host', 'Host'], ['role', 'Role'], ['network', 'Whole network']], value: 'host' },
        { key: 'scope_id', label: 'Scope ID (host id / role; empty for network)' },
        { key: 'proto', label: 'Protocol', type: 'select', options: PROTOS, value: 'udp' },
        { key: 'src_ports', label: 'Source ports (comma separated)' },
        { key: 'dst_ports', label: 'Destination ports (comma separated)' },
        { key: 'src_port_ranges', label: 'Source port ranges (e.g. 30300-30599)' },
        { key: 'dst_port_ranges', label: 'Destination port ranges' },
        { key: 'dst_cidrs', label: 'Destination CIDRs (optional; comma or newline separated)', type: 'textarea', rows: 2, max: 4000,
          placeholder: 'e.g. 192.0.2.0/24, 2001:db8::/32 — empty matches any destination' },
        { key: 'skip_baseline', label: 'Baseline', type: 'select', options: [['true', 'Skip baseline entirely (P2P / high cardinality)'], ['false', 'Record baseline, never raise reviews']], value: 'true' },
        { key: 'ttl_sec', label: 'Duration', type: 'select', options: EXEMPT_TTLS.map(([s, l]) => [String(s), l]), value: '0' },
        { key: 'reason', label: 'Reason', type: 'textarea', required: true },
      ] });
      if (!v) return;
      const body = { network_id: v.network_id, scope_type: v.scope_type, scope_id: v.scope_id.trim(), proto: v.proto,
        src_ports: csvInts(v.src_ports), dst_ports: csvInts(v.dst_ports), src_port_ranges: csvList(v.src_port_ranges), dst_port_ranges: csvList(v.dst_port_ranges),
        skip_baseline: v.skip_baseline === 'true', ttl_sec: Number(v.ttl_sec), reason: v.reason.trim() };
      // Sent only when non-empty so older servers keep accepting the body.
      const cidrs = cidrList(v.dst_cidrs);
      if (cidrs.length) body.dst_cidrs = cidrs;
      if (await policyWrite('POST', '/api/v1/exemptions', body, { success: 'Exemption created' })) render({ silent: true });
    };
    const table = dataTable({
      id: 'exemptions', rows, onRow: showExemptionDetail, empty: inactive ? 'No flow exemptions.' : 'No active DB flow exemptions.' + (data.static_exempt_flows ? ` ${data.static_exempt_flows} static YAML exempt_flows also apply.` : ''),
      columns: [
        { key: 'scope', label: 'Scope', sort: r => r.scope_type + scopeText(r), render: scopeCell },
        { key: 'proto', label: 'Proto', sort: r => r.proto, render: r => h('span', { class: 'mono' }, r.proto) },
        { key: 'src', label: 'Src ports', render: r => h('span', { class: 'mono' }, portsText(r.src_ports, r.src_port_ranges)) },
        { key: 'dst', label: 'Dst ports', render: r => h('span', { class: 'mono' }, portsText(r.dst_ports, r.dst_port_ranges)) },
        { key: 'base', label: 'Baseline', render: r => r.skip_baseline ? badge('skipped', 'b-mute') : badge('recorded', 'b-info') },
        { key: 'state', label: 'State', render: activeState },
        { key: 'reason', label: 'Reason', render: r => h('div', { class: 'trunc', title: r.reason }, r.reason || '—') },
        { key: 'by', label: 'Created', sort: r => r.created_at, render: r => h('div', null, timeEl(r.created_at), h('div', { class: 'secondary' }, r.created_by)) },
        { key: 'ops', label: '', render: r => !r.revoked_at && canTriageAdmin() ? revokeButton('Revoke flow exemption', `/api/v1/exemptions/${encodeURIComponent(r.id)}/revoke`, r,
          `${r.scope_type} ${scopeText(r)} · ${r.proto} src ${portsText(r.src_ports, r.src_port_ranges)} dst ${portsText(r.dst_ports, r.dst_port_ranges)}. Matching flows will raise reviews again.`) : null },
      ],
    });
    return card('Flow exemptions', table, { flush: true, actions: canTriageAdmin() ? h('button', { class: 'btn btn-sm btn-primary', onclick: create }, 'New exemption') : null });
  }
  async function triageSettingsCard(signal, netId) {
    if (!netId) return card('Triage settings', emptyState('Select a network to view its triage settings.'));
    const data = await api(`/api/v1/networks/${encodeURIComponent(netId)}/triage-settings`, null, signal);
    const v = data.triage_settings || {};
    const eff = v.effective || {}, def = v.defaults || {}, ov = v.overrides || {};
    const ob = ov.beacon || {};
    const boolText = b => (b ? 'yes' : 'no');
    const portRules = list => (list || []).map(r => `${r.proto || 'any'}/${r.dst_port}`).join(', ') || '—';
    const row = (label, effVal, defVal, overridden) => h('tr', null, h('td', null, label), h('td', { class: 'mono' }, effVal),
      h('td', { class: 'mono muted' }, defVal), h('td', null, overridden ? badge('db override', 'b-info') : badge('yaml', 'b-mute')));
    const eb = eff.beacon || {}, db = def.beacon || {};
    const table = h('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'triage settings table' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Setting'), h('th', null, 'Effective'), h('th', null, 'YAML default'), h('th', null, 'Source'))),
      h('tbody', null,
        row('raw_ip_low_risk_ports', portRules(eff.raw_ip_low_risk_ports), portRules(def.raw_ip_low_risk_ports), ov.raw_ip_low_risk_ports !== undefined),
        row('suppress_zero_reply_raw_ip', boolText(eff.suppress_zero_reply_raw_ip), boolText(def.suppress_zero_reply_raw_ip), ov.suppress_zero_reply_raw_ip !== undefined),
        row('suppress_quic_no_sni', boolText(eff.suppress_quic_no_sni), boolText(def.suppress_quic_no_sni), ov.suppress_quic_no_sni !== undefined),
        row('review_first_seen_in_observe', boolText(eff.review_first_seen_in_observe), boolText(def.review_first_seen_in_observe), ov.review_first_seen_in_observe !== undefined),
        ...['enabled', 'min_samples', 'min_interval_sec', 'max_cv', 'score_threshold', 'long_tunnel_sec'].map(k =>
          row('beacon.' + k, String(eb[k]), String(db[k]), ob[k] !== undefined)))));
    const triBool = (key, cur) => ({ key, label: key, type: 'select', value: cur === undefined ? '' : String(cur),
      options: [['', 'Inherit YAML default'], ['true', 'Enabled'], ['false', 'Disabled']] });
    const edit = async () => {
      const r = await promptModal({ title: `Triage settings · ${netId}`, submit: 'Save', note: 'Empty / “Inherit” fields fall back to the YAML triage defaults. ' + TRIAGE_NOTE, fields: [
        { key: 'raw_ip_low_risk_ports', label: 'raw_ip_low_risk_ports (proto/port, comma separated; empty = inherit; "none" = empty list)',
          value: ov.raw_ip_low_risk_ports === undefined ? '' : (ov.raw_ip_low_risk_ports.length ? portRules(ov.raw_ip_low_risk_ports) : 'none') },
        triBool('suppress_zero_reply_raw_ip', ov.suppress_zero_reply_raw_ip),
        triBool('suppress_quic_no_sni', ov.suppress_quic_no_sni),
        triBool('review_first_seen_in_observe', ov.review_first_seen_in_observe),
        triBool('beacon.enabled', ob.enabled),
        ...['min_samples', 'min_interval_sec', 'max_cv', 'score_threshold', 'long_tunnel_sec'].map(k =>
          ({ key: 'beacon.' + k, label: `beacon.${k} (empty = inherit ${db[k]})`, value: ob[k] === undefined ? '' : String(ob[k]) })),
        { key: 'reason', label: 'Reason', type: 'textarea', required: true },
      ] });
      if (!r) return;
      const settings = {};
      const lr = r.raw_ip_low_risk_ports.trim();
      if (lr === 'none') settings.raw_ip_low_risk_ports = [];
      else if (lr) settings.raw_ip_low_risk_ports = csvList(lr).map(x => { const [p, port] = x.includes('/') ? x.split('/') : ['any', x]; return { proto: p.trim(), dst_port: parseInt(port, 10) }; });
      for (const k of ['suppress_zero_reply_raw_ip', 'suppress_quic_no_sni', 'review_first_seen_in_observe']) if (r[k] !== '') settings[k] = r[k] === 'true';
      const beacon = {};
      if (r['beacon.enabled'] !== '') beacon.enabled = r['beacon.enabled'] === 'true';
      for (const k of ['min_samples', 'min_interval_sec', 'long_tunnel_sec']) if (String(r['beacon.' + k]).trim() !== '') beacon[k] = parseInt(r['beacon.' + k], 10);
      for (const k of ['max_cv', 'score_threshold']) if (String(r['beacon.' + k]).trim() !== '') beacon[k] = parseFloat(r['beacon.' + k]);
      if (Object.keys(beacon).length) settings.beacon = beacon;
      if (await policyWrite('PUT', `/api/v1/networks/${encodeURIComponent(netId)}/triage-settings`, { settings, reason: r.reason.trim() }, { success: 'Triage settings saved' })) render({ silent: true });
    };
    const meta = h('div', { class: 'muted small' }, v.source === 'db' ? `DB overrides · updated ${v.updated_at ? fmtRel(v.updated_at) : ''} by ${v.updated_by || '—'}` : 'No DB overrides: YAML defaults apply.');
    return card(`Triage settings · ${netId}`, h('div', { style: { display: 'grid', gap: '10px' } }, meta, table),
      { actions: canTriageAdmin() ? h('button', { class: 'btn btn-sm btn-primary', onclick: edit }, 'Edit') : null });
  }
  async function agentFiltersCard(signal, inactive) {
    const data = await api('/api/v1/agent-filters', { ...netParam(), include_inactive: inactive ? 'true' : '' }, signal);
    const rows = (data.filters || []).filter(inNet);
    const matchText = r => [r.sid ? 'SID ' + r.sid : '', r.signature_exact, r.domain_exact, r.domain_suffix ? '*.' + r.domain_suffix : ''].filter(Boolean).join(' · ');
    const create = async () => {
      const nets = triageNets();
      const v = await promptModal({ title: 'New agent alert filter', submit: 'Create', note: 'Needs a SID, exact signature, or domain. Filters without narrow source CIDRs (≤ /24 IPv4, ≤ /64 IPv6) require two-step confirmation. Agents apply these after their static alert_control.filters when alert_control.sync_from_server is enabled.', fields: [
        { key: 'network_id', label: 'Network', type: 'select', options: nets.map(n => [n, n]), value: nets[0] },
        { key: 'name', label: 'Name' },
        { key: 'action', label: 'Action', type: 'select', options: [['coalesce', 'Coalesce bursts'], ['drop', 'Drop at the edge']], value: 'coalesce' },
        { key: 'sid', label: 'SID' },
        { key: 'signature_exact', label: 'Exact signature' },
        { key: 'domain_exact', label: 'Exact domain' },
        { key: 'domain_suffix', label: 'Domain suffix (whole DNS labels)' },
        { key: 'src_cidrs', label: 'Source CIDRs (comma separated)' },
        { key: 'dst_ports', label: 'Destination ports (comma separated)' },
        { key: 'l4_proto', label: 'Protocol', type: 'select', options: [['', 'any'], ...PROTOS.slice(1)], value: '' },
        { key: 'window_sec', label: 'Coalesce window seconds (coalesce only; empty = default)' },
        { key: 'reason', label: 'Reason', type: 'textarea', required: true },
      ] });
      if (!v) return;
      const body = { network_id: v.network_id, name: v.name.trim(), action: v.action, sid: parseInt(v.sid, 10) || 0,
        signature_exact: v.signature_exact.trim(), domain_exact: v.domain_exact.trim(), domain_suffix: v.domain_suffix.trim(),
        src_cidrs: csvList(v.src_cidrs), dst_ports: csvInts(v.dst_ports), l4_proto: v.l4_proto,
        window_sec: v.action === 'coalesce' ? (parseInt(v.window_sec, 10) || 0) : 0, reason: v.reason.trim() };
      if (await policyWrite('POST', '/api/v1/agent-filters', body, { success: 'Agent filter created' })) render({ silent: true });
    };
    const table = dataTable({
      id: 'agentFilters', rows, empty: inactive ? 'No agent alert filters.' : 'No active server-managed agent alert filters.',
      columns: [
        { key: 'name', label: 'Name', sort: r => r.name, render: r => h('div', null, h('div', { class: 'primary' }, r.name || '—'), h('div', { class: 'secondary' }, r.network_id)) },
        { key: 'action', label: 'Action', sort: r => r.action, render: r => badge(r.action, r.action === 'drop' ? 'b-high' : 'b-info') },
        { key: 'match', label: 'Match', render: r => h('div', { class: 'mono trunc', title: matchText(r) }, matchText(r) || '—') },
        { key: 'src', label: 'Source', render: r => h('span', { class: 'mono' }, (r.src_cidrs || []).join(', ') || 'any') },
        { key: 'dst', label: 'Dst', render: r => h('span', { class: 'mono' }, `${r.l4_proto || 'any'}/${(r.dst_ports || []).join(',') || '*'}`) },
        { key: 'state', label: 'State', render: activeState },
        { key: 'reason', label: 'Reason', render: r => h('div', { class: 'trunc', title: r.reason }, r.reason || '—') },
        { key: 'by', label: 'Created', sort: r => r.created_at, render: r => h('div', null, timeEl(r.created_at), h('div', { class: 'secondary' }, r.created_by)) },
        { key: 'ops', label: '', render: r => !r.revoked_at && canTriageAdmin() ? revokeButton('Revoke agent alert filter', `/api/v1/agent-filters/${encodeURIComponent(r.id)}/revoke`, r,
          `${r.action} ${matchText(r)}. Agents stop applying it on their next sync.`) : null },
      ],
    });
    return card('Agent alert filters', table, { flush: true, actions: canTriageAdmin() ? h('button', { class: 'btn btn-sm btn-primary', onclick: create }, 'New filter') : null });
  }
  async function viewTriageRules({ signal, params }) {
    const inactive = params.inactive === '1';
    const nets = triageNets();
    const netId = params.tnet && nets.includes(params.tnet) ? params.tnet : nets[0] || '';
    const toggle = h('input', { type: 'checkbox', checked: inactive });
    toggle.addEventListener('change', () => { setParams({ inactive: toggle.checked ? '1' : '' }); render({ silent: true }); });
    const netSel = nets.length > 1 ? h('select', { onchange: e => { setParams({ tnet: e.target.value }); render({ silent: true }); } },
      nets.map(n => h('option', { value: n, selected: n === netId }, n))) : null;
    const [ex, ts, af] = await Promise.all([exemptionsCard(signal, inactive), triageSettingsCard(signal, netId), agentFiltersCard(signal, inactive)]);
    return h('div', { style: { display: 'grid', gap: '14px' } },
      h('div', { class: 'card' }, h('div', { class: 'card-body rev-card' }, badge(TRIAGE_NOTE, 'b-info'))),
      h('div', { class: 'toolbar' }, h('label', { class: 'check' }, toggle, ' Show inactive / revoked'), h('span', { class: 'spacer' }),
        netSel ? h('label', { class: 'check' }, 'Settings network ', netSel) : null),
      ex, ts, af);
  }

  async function viewAudit({ signal, params }) {
    const data = await api('/api/v1/audit', { limit: PAGE_MAX }, signal);
    const all = (data.audit || []).filter(inNet);
    const tableBox = h('div');
    const search = h('input', { type: 'search', class: 'search', placeholder: 'Search actor, action, target…  ( / )', value: params.q || '', id: 'viewSearch' });
    const redraw = () => {
      const q = search.value.trim().toLowerCase();
      const rows = all.filter(e => !q || [e.actor_type, e.actor_id, e.action, e.target_ref, e.reason, e.network_id].join(' ').toLowerCase().includes(q));
      tableBox.replaceChildren(dataTable({
        id: 'audit', rows, empty: 'Audit log is empty. Policy writes are recorded here once enabled.', onRow: showAuditDetail,
        columns: [
          { key: 'time', label: 'Time', sort: e => e.created_at, render: e => timeEl(e.created_at) },
          { key: 'actor', label: 'Actor', sort: e => e.actor_id, render: e => h('div', null, h('div', { class: 'primary trunc', title: e.actor_id }, e.actor_id), h('div', { class: 'secondary' }, e.actor_type)) },
          { key: 'action', label: 'Action', sort: e => e.action, render: e => actionBadge(e.action) },
          { key: 'target', label: 'Target', render: e => h('div', { class: 'mono trunc', title: e.target_ref || null }, e.target_ref || '—') },
          { key: 'net', label: 'Network', sort: e => e.network_id, render: e => e.network_id },
          { key: 'rev', label: 'Rev', num: true, sort: e => e.revision, render: e => String(e.revision) },
          { key: 'reason', label: 'Reason', render: e => h('div', { class: 'trunc', title: e.reason }, e.reason || '—') },
        ],
      }));
    };
    search.addEventListener('input', debounce(() => { setParams({ q: search.value.trim() }); redraw(); }, 150));
    redraw();
    return h('div', null, h('div', { class: 'toolbar' }, search, h('span', { class: 'spacer' }), h('span', { class: 'muted small' }, `${all.length} entries (latest ${PAGE_MAX})`)), h('div', { class: 'card' }, tableBox));
  }

  // ------------------------------------------------------------------ meta
  // Top network selector: the new scope wins over any network_id pinned by a
  // group drill-down (route params), so the next fetch queries the new network.
  function onNetworkChange(net) {
    state.net = net;
    localStorage.setItem('exitward_net', state.net);
    if (state.params && present(state.params.network_id)) {
      delete state.params.network_id;
      delete state.params.offset;
      delete state.params.goffset;
      history.replaceState(null, '', buildHash(state.route, state.params));
    }
    refreshMeta();
    return render();
  }
  function updateNetworks(hosts, agents) {
    const set = new Set(state.networks);
    for (const r of [...(hosts || []), ...(agents || [])]) if (r.network_id) set.add(r.network_id);
    if (state.net) set.add(state.net);
    const list = [...set].sort();
    if (list.join('|') === state.networks.join('|')) return;
    state.networks = list;
    const sel = $('#netFilter');
    sel.replaceChildren(h('option', { value: '' }, 'All networks'), list.map(n => h('option', { value: n, selected: n === state.net }, n)));
  }
  function setPendingCount(n) {
    const el = $('#navPending');
    el.hidden = !n;
    el.textContent = n > 999 ? '999+' : String(n);
  }
  async function refreshMeta() {
    try {
      const [hosts, gws] = await Promise.all([api('/api/v1/hosts', { limit: PAGE_MAX }), api('/api/v1/gateways')]);
      recordHosts(hosts.hosts, { complete: true });
      updateNetworks(hosts.hosts, gws.agents);
      setPendingCount((hosts.hosts || []).filter(inNet).reduce((s, x) => s + (x.pending_reviews || 0), 0));
    } catch (err) {
      if (err instanceof AuthError) logout(err.message);
    }
  }
  async function loadServerInfo() {
    try {
      const res = await fetch('/api/v1/health');
      const d = await res.json();
      const ver = $('#appVersion');
      if (ver) { ver.textContent = d.version ? 'v' + d.version : ''; ver.hidden = !d.version; }
      $('#serverInfo').replaceChildren(h('span', { class: 'status-dot', style: { '--c': d.status === 'ok' ? 'var(--ok)' : 'var(--crit)', display: 'inline-block', width: '7px', height: '7px', marginRight: '8px' } }), `Server ${d.status} · ${d.driver}`);
    } catch {
      $('#serverInfo').textContent = 'Server unreachable';
    }
  }

  // ------------------------------------------------------------------ auth
  function showLogin(msg) {
    $('#shell').hidden = true;
    $('#login').hidden = false;
    $('#loginError').hidden = !msg;
    $('#loginError').textContent = msg || '';
    $('#loginToken').value = '';
    setTimeout(() => $('#loginToken').focus(), 0);
  }
  function logout(msg) {
    state.token = '';
    sessionStorage.removeItem('exitward_token');
    localStorage.removeItem('exitward_token');
    stopAutoRefresh();
    closeDrawer();
    if (state.controller) state.controller.abort();
    showLogin(msg);
  }
  async function enterApp() {
    try { await loadWhoAmI(); } catch (err) { return logout(err.message); }
    $('#login').hidden = true;
    $('#shell').hidden = false;
    loadServerInfo();
    refreshMeta();
    onRoute();
    if (localStorage.getItem('exitward_live') === '1') { $('#autoRefresh').checked = true; startAutoRefresh(); }
  }

  $('#loginForm').addEventListener('submit', async e => {
    e.preventDefault();
    const tok = $('#loginToken').value.trim();
    if (!tok) return;
    const btn = e.submitter || $('#loginForm button');
    btn.disabled = true;
    state.token = tok;
    try {
      await api('/api/v1/gateways');
      (($('#loginRemember').checked) ? localStorage : sessionStorage).setItem('exitward_token', tok);
      enterApp();
    } catch (err) {
      state.token = '';
      $('#loginError').hidden = false;
      $('#loginError').textContent = err instanceof AuthError ? 'Invalid or expired token.' : err.message;
    } finally {
      btn.disabled = false;
    }
  });

  // ------------------------------------------------------------------ chrome wiring
  function onRoute() {
    const { name, params } = parseHash();
    const routeChanged = name !== state.route;
    state.route = name;
    state.params = params;
    if (routeChanged || (!params.review && !params.host)) {
      $('#drawer').hidden = true;
      $('#drawerBackdrop').hidden = true;
    }
    $('#shell').classList.remove('nav-open');
    if (state.token) render();
  }
  window.addEventListener('hashchange', onRoute);

  function startAutoRefresh() {
    stopAutoRefresh();
    state.refreshTimer = setInterval(() => {
      if (document.hidden) return;
      const ae = document.activeElement;
      if (ae && $('#view').contains(ae) && ae.matches('input, select')) return; // don't clobber typing
      render({ silent: true });
      refreshMeta();
    }, REFRESH_MS);
  }
  function stopAutoRefresh() { if (state.refreshTimer) clearInterval(state.refreshTimer); state.refreshTimer = null; }

  $('#autoRefresh').addEventListener('change', e => {
    localStorage.setItem('exitward_live', e.target.checked ? '1' : '0');
    e.target.checked ? startAutoRefresh() : stopAutoRefresh();
  });
  $('#refreshBtn').addEventListener('click', () => { render({ silent: true }); refreshMeta(); });
  $('#logoutBtn').addEventListener('click', () => logout());
  $('#netFilter').addEventListener('change', e => onNetworkChange(e.target.value));
  $('#menuBtn').addEventListener('click', () => $('#shell').classList.toggle('nav-open'));
  $('#drawerClose').addEventListener('click', closeDrawer);
  $('#drawerBackdrop').addEventListener('click', closeDrawer);
  $('#modalBackdrop').addEventListener('click', dismissModal);

  // Collapsible sidebar (desktop icon rail); persisted per device.
  const SIDEBAR_KEY = 'exitward_sidebar_collapsed';
  function applySidebarCollapsed(on, { persist = true } = {}) {
    $('#shell').classList.toggle('sidebar-collapsed', !!on);
    const btn = $('#sidebarToggle');
    const label = on ? 'Expand sidebar' : 'Collapse sidebar';
    btn.textContent = on ? '»' : '«';
    btn.setAttribute('title', label + ' ([)');
    btn.setAttribute('aria-label', label);
    btn.setAttribute('aria-expanded', on ? 'false' : 'true');
    if (persist) localStorage.setItem(SIDEBAR_KEY, on ? '1' : '0');
  }
  const toggleSidebar = () => applySidebarCollapsed(!$('#shell').classList.contains('sidebar-collapsed'));
  applySidebarCollapsed(localStorage.getItem(SIDEBAR_KEY) === '1', { persist: false });
  $('#sidebarToggle').addEventListener('click', toggleSidebar);

  function applyTheme(t) {
    document.documentElement.dataset.theme = t;
    localStorage.setItem('exitward_theme', t);
  }
  applyTheme(localStorage.getItem('exitward_theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));
  $('#themeBtn').addEventListener('click', () => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));

  const KEY_ROUTES = { '1': 'overview', '2': 'reviews', '3': 'hosts', '4': 'flows', '5': 'gateways', '6': 'policies', '7': 'audit' };
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') { if (!$('#modal').hidden) { dismissModal(); return; } closeDrawer(); return; }
    const typing = e.target.matches('input, select, textarea');
    if (typing || e.metaKey || e.ctrlKey || e.altKey || !state.token) return;
    if (e.key === '/') { const s = $('#viewSearch'); if (s) { e.preventDefault(); s.focus(); s.select?.(); } }
    else if (e.key === 'r') { render({ silent: true }); refreshMeta(); }
    else if (e.key === '[') toggleSidebar();
    else if (KEY_ROUTES[e.key]) go(KEY_ROUTES[e.key]);
  });
  setInterval(updateLastUpdated, 15000);

  // Test hook: a headless harness (internal/web/hostctx_form_test.mjs) may
  // pre-define this object to reach the host context editor; browsers never do.
  if (globalThis.__exitwardConsoleTest && typeof globalThis.__exitwardConsoleTest === 'object') {
    Object.assign(globalThis.__exitwardConsoleTest, {
      hostContextModal, hostContextView, viewReviews, viewHosts, reviewBaseQuery, groupDrillQuery, groupFilterParams, bulkFilterRequest, state, onNetworkChange,
      setParams, buildHash, showReview, closeDrawer, hostInventoryControl, deleteHostFlow, confirmDeleteHost, hostBootstrapControl, bootstrapAllowlist, viewGateways,
      recordHosts, ensureHostNames, hostLabel, hostText, hostPrimarySecondary, scopeCell, reviewTable, flowTable, impactList, confirmMerge, confirmProtected,
      viewFlows, viewPolicies, viewSuppressions, viewOverview, suppressSIDModal, egressCard, systemStatsCard, applySidebarCollapsed, toggleSidebar,
      reviewEvidenceCard, hostGuidanceCard, showHost, endpoint, resolvedDomains, stripSIDPrefix, cidrList,
      showRecordDrawer, showFlowDetail, showBaselineDetail, hostBaselines, hostFlows, exemptionsCard, viewAudit, viewTriageRules, dataTable, fromInteractive,
    });
  }

  // ------------------------------------------------------------------ boot
  state.route = parseHash().name;
  if (state.token) enterApp();
  else showLogin();
})();
