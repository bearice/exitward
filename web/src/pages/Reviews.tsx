// Review Inbox: filter bar, flat table with multi-select bulk dismiss, and
// the grouped view (GET /api/v1/reviews/groups) with Expand / Filter /
// Dismiss group… (dry-run preview + 428 confirmation for protected hosts).
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, apiWrite, errMessage, isAbort, AuthError } from '../api/client';
import { CommitInput } from '../components/CommitInput';
import { ReviewTable, type Selection } from '../components/Tables';
import { EmptyState, ErrorBox, Pager, RiskMeter, Section, Skeleton, Tag, TimeAgo } from '../components/ui';
import { useConsole, type ConsoleApi } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { useLoad } from '../hooks/useLoad';
import {
  ALL_STATUSES, BULK_MAX_IDS, BULK_MAX_LIMIT, BULK_NOTE, DRILL_ONLY, GROUP_BY_OPTIONS, GROUP_PAGE, GROUP_SORT_OPTIONS,
  KNOWN_REASONS, OPEN_STATUSES, PAGE_MAX, RISK_OPTIONS, TARGET_TYPE_OPTIONS,
} from '../lib/constants';
import { fmtNum, statusLabel } from '../lib/format';
import { bulkFilterRequest, groupDrillQuery, groupFilterParams, paramSet, reviewBaseQuery, splitAnd, type ReviewQuery } from '../lib/review';
import type { ParamPatch } from '../lib/route';
import type { BulkPreview, Params, ReviewGroup, ReviewItem, WriteResult } from '../types/api';

// Network for a bulk filter action: the selected scope, or the token's only network.
const bulkNetwork = (c: ConsoleApi) => c.net || (c.me && (c.me.networks || []).length === 1 ? (c.me.networks || [])[0] : '');
const canBulkDismiss = (c: ConsoleApi) => c.canWrite() && c.feature('bulk_review_dismiss') && (c.can('triage') || c.can('policy_admin'));

// Confirmation modal driven by a dry-run preview. Resolves {reason, token} or null.
export function BulkConfirmModal({ pv, describe, done }: { pv: BulkPreview; describe: ReactNode; done: (v: { reason: string; token: string } | null) => void }) {
  const [reason, setReason] = useState('');
  const prot = pv.protected_hosts || [];
  const [ack, setAck] = useState(false);
  const disabled = !reason.trim() || (prot.length > 0 && !ack) || !pv.selected_count;
  const n = pv.selected_count;
  return (
    <>
      <h3>Dismiss reviews</h3>
      <div>{describe}</div>
      <div className="bulk-count">
        <b>{fmtNum(n)}</b>{` active review${n === 1 ? '' : 's'} will be dismissed`}
        {pv.has_more ? <span className="muted">{` (${fmtNum(pv.matched_count)} match; capped at this request's limit — repeat to continue)`}</span> : null}
      </div>
      {(pv.skipped_ids || []).length ? <div className="muted small">{`${(pv.skipped_ids || []).length} selected id(s) are no longer active and will be skipped.`}</div> : null}
      {(pv.sample_ids || []).length ? <Section title="Sample"><div className="mono small bulk-sample">{(pv.sample_ids || []).slice(0, 10).map(id => <div key={id}>{id}</div>)}</div></Section> : null}
      {prot.length ? <div className="warn">{`Includes reviews on protected host(s): ${prot.join(', ')}. Confirmation is single-use and bound to this exact selection.`}</div> : null}
      <label className="field"><span>Reason (required, audited)</span>
        <textarea id="bulkReason" maxLength={1000} required autoFocus placeholder="Why are these reviews benign/noise?" value={reason} onChange={e => setReason(e.target.value)} />
      </label>
      {prot.length ? <label className="check"><input type="checkbox" id="bulkAck" checked={ack} onChange={e => setAck(e.target.checked)} /> I understand this dismisses reviews on protected hosts</label> : null}
      <div className="muted small">{BULK_NOTE}</div>
      <div className="actions">
        <button className="btn" onClick={() => done(null)}>Cancel</button>
        <button className="btn btn-primary" id="bulkConfirm" disabled={disabled} onClick={() => done({ reason: reason.trim(), token: pv.confirmation_token || '' })}>
          {`Dismiss ${n} review${n === 1 ? '' : 's'}`}
        </button>
      </div>
    </>
  );
}

// dry run -> modal -> execute (expected_count + expected_selection_digest
// bind execution to the exact previewed rows; drift returns 409).
async function runBulk(c: ConsoleApi, body: Record<string, unknown>, describe: ReactNode): Promise<WriteResult | null> {
  let pv: BulkPreview;
  try {
    pv = await apiWrite<BulkPreview>('POST', '/api/v1/reviews/bulk-dismiss', { ...body, dry_run: true });
  } catch (err) { c.handleError(err); return null; }
  if (!pv.selected_count) { c.toast('No active reviews match'); return null; }
  const choice = await c.openModal<{ reason: string; token: string }>(done => <BulkConfirmModal pv={pv} describe={describe} done={done} />);
  if (!choice) { c.toast('Cancelled'); return null; }
  const req: Record<string, unknown> = { ...body, reason: choice.reason, expected_count: pv.selected_count, expected_selection_digest: pv.selection_digest || '' };
  if (choice.token) req.confirmation_token = choice.token;
  return c.policyWrite('POST', '/api/v1/reviews/bulk-dismiss', req, { success: 'Dismissed' });
}

export function ReviewsPage() {
  const c = useConsole();
  const { params, net, drawerOpen } = c;
  const { showReview } = useDrawers();
  // Every param except the open drawer drives the fetch.
  const { review, ...query } = params;
  const status = params.status || 'open';
  const grouped = !!params.group_by;
  useEffect(() => {
    // Bookmarked / linked review (#/reviews?review=<id>).
    if (review && !drawerOpen) showReview(review);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [review]);
  const go = (patch: ParamPatch) => c.navigate('reviews', { ...params, ...patch });
  return (
    <div>
      <ReviewFilters params={params} status={status} go={go} />
      {grouped ? <GroupList query={query} status={status} net={net} /> : <FlatList query={query} status={status} net={net} />}
    </div>
  );
}

function hasFilters(params: Params) {
  return ['min_risk', 'reason', 'host_id', 'target_type', 'q', ...DRILL_ONLY].some(k => paramSet(params, k));
}

function ReviewFilters({ params, status, go }: { params: Params; status: string; go: (p: ParamPatch) => void }) {
  const c = useConsole();
  const grouped = !!params.group_by;
  const reset = grouped ? { offset: '', goffset: '' } : { offset: '' };
  const reasons = [...new Set([...KNOWN_REASONS, ...splitAnd(params.reason).length === 1 ? [params.reason] : []])];
  const chip = (val: string, label: string) => (
    <button key={val} className={'chip' + (status === val ? ' active' : '')} onClick={() => go({ status: val, ...reset })}>{label}</button>
  );
  // Active drill-down filters (from a group's Filter action) as removable chips.
  const active = DRILL_ONLY.filter(k => paramSet(params, k));
  if (splitAnd(params.reason).length > 1) active.push('reason');
  const show = (k: string) => (k === 'l4_proto' && params[k] === '' ? '(blank)' : k === 'reason' ? splitAnd(params.reason).join(' & ') : params[k]);
  return (
    <div>
      <div className="toolbar"><div className="chips">{chip('open', 'Open')}{ALL_STATUSES.map(s => chip(s, statusLabel(s)))}{chip('all', 'All')}</div></div>
      <div className="toolbar filter-bar">
        <CommitInput type="search" className="search" id="viewSearch" aria-label="Search reviews"
          placeholder={grouped ? 'Search target, host, reason… (Enter)' : 'Search target, host, name, reason… (Enter)  ( / )'}
          value={params.q || ''} onCommit={v => go({ q: v, ...reset })} />
        <CommitInput type="text" placeholder="Host ID" id="filterHost" aria-label="Host ID" style={{ width: '140px' }} value={params.host_id || ''} onCommit={v => go({ host_id: v, ...reset })} />
        <select title="Trigger reason" id="filterReason" aria-label="Trigger reason" value={splitAnd(params.reason).length > 1 ? '' : params.reason || ''} onChange={e => go({ reason: e.target.value, ...reset })}>
          <option value="">Any reason</option>{reasons.map(r => <option key={r} value={r}>{r}</option>)}
        </select>
        <select title="Target type" id="filterTargetType" aria-label="Target type" value={params.target_type || ''} onChange={e => go({ target_type: e.target.value, ...reset })}>
          {TARGET_TYPE_OPTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select title="Minimum risk" aria-label="Minimum risk" value={params.min_risk || ''} onChange={e => go({ min_risk: e.target.value, ...reset })}>
          {RISK_OPTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <select title="Group by" id="groupBy" aria-label="Group by" value={params.group_by || ''} onChange={e => go({ group_by: e.target.value, goffset: '', offset: '' })}>
          {GROUP_BY_OPTIONS.map(([v, l]) => <option key={v} value={v}>{'Group: ' + l}</option>)}
        </select>
        {grouped ? (
          <select title="Group sort" id="groupSort" aria-label="Group sort" value={params.gsort || 'count'} onChange={e => go({ gsort: e.target.value, goffset: '' })}>
            {GROUP_SORT_OPTIONS.map(([v, l]) => <option key={v} value={v}>{'Sort: ' + l}</option>)}
          </select>
        ) : null}
        {hasFilters(params) ? (
          <button className="btn btn-ghost btn-sm" onClick={() => c.navigate('reviews', grouped ? { status, group_by: params.group_by, gsort: params.gsort || '' } : { status })}>Clear filters</button>
        ) : null}
      </div>
      {active.length ? (
        <div className="toolbar drill-bar" id="drillBar">
          <span className="muted small">Drill-down:</span>
          {active.map(k => (
            <button key={k} className="chip active" title="Remove filter" data-drill={k} onClick={() => go({ [k]: undefined, offset: '', goffset: '' })}>
              {`${k === 'reason' ? 'trigger_reason' : k}=${show(k)} ×`}
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function FlatList({ query, status, net }: { query: Params; status: string; net: string }) {
  const c = useConsole();
  const offset = Number(query.offset) || 0;
  const limit = PAGE_MAX;
  const { data, error } = useLoad(async signal => {
    const base = reviewBaseQuery(query, status, net);
    const [d] = await Promise.all([api<{ items?: ReviewItem[] }>('/api/v1/reviews', { ...base, limit, offset }, signal), c.ensureHostNames(signal)]);
    return d.items || [];
  }, [query, status, net]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  // Selection is scoped to the rows on screen (cleared on every reload).
  useEffect(() => setSelected(new Set()), [data]);
  const rows = useMemo(() => data || [], [data]);
  const bulk = canBulkDismiss(c);
  const selection: Selection | null = bulk ? {
    eligible: r => OPEN_STATUSES.includes(r.status),
    has: id => selected.has(id),
    setMany: (ids, on) => setSelected(s => { const n = new Set(s); for (const id of ids) { if (on) n.add(id); else n.delete(id); } return n; }),
  } : null;
  if (error) return <ErrorBox>{'Failed to load: ' + error}</ErrorBox>;
  if (!data) return <Skeleton />;

  const blocker = (() => {
    if (!bulkNetwork(c)) return 'Select a single network first';
    if (query.q) return 'Text search is not a bulk-filter field; clear it or use explicit selection';
    if (splitAnd(query.reason).length > 1) return 'Multiple required reasons are not a bulk-filter field; use explicit selection or Dismiss group…';
    if (query.min_risk) return 'Minimum-risk filter cannot be used for bulk dismiss (use explicit selection)';
    if (DRILL_ONLY.some(k => paramSet(query, k))) return 'Drill-down filters (network, role, target, domain, port, SID) are not bulk-filter fields; use explicit selection or Dismiss group…';
    if (status !== 'open' && !OPEN_STATUSES.includes(status)) return 'Switch to Open to dismiss active reviews';
    return '';
  })();

  const dismissSelected = async () => {
    const byNet = new Map<string, string[]>();
    for (const r of rows) if (selected.has(r.id)) {
      if (!byNet.has(r.network_id)) byNet.set(r.network_id, []);
      byNet.get(r.network_id)!.push(r.id);
    }
    let changed = false;
    for (const [n, ids] of byNet) {
      for (let i = 0; i < ids.length; i += BULK_MAX_IDS) {
        const chunk = ids.slice(i, i + BULK_MAX_IDS);
        const res = await runBulk(c, { network_id: n, review_ids: chunk }, `Explicit selection of ${chunk.length} review(s) in network ${n}.`);
        if (!res) { if (changed) c.refresh(); return; }
        changed = true;
      }
    }
    if (changed) c.refresh();
  };
  const dismissMatching = async () => {
    if (blocker) return;
    const { body, desc } = bulkFilterRequest(query, status, bulkNetwork(c), BULK_MAX_LIMIT);
    if (await runBulk(c, body, desc)) c.refresh();
  };

  return (
    <>
      <div className="toolbar">
        <span className="spacer" /><span className="muted small">{`${rows.length} item${rows.length === 1 ? '' : 's'}`}</span>
      </div>
      {bulk ? (
        <div className="toolbar bulk-bar">
          <button className="btn btn-sm btn-primary" id="bulkDismissSelected" disabled={selected.size === 0} onClick={() => void dismissSelected()}>{`Dismiss selected (${selected.size})`}</button>
          <button className="btn btn-sm" id="bulkDismissFilter" disabled={!!blocker} title={blocker || 'Preview (dry run) then dismiss every active review matching the server-side filters'} onClick={() => void dismissMatching()}>Dismiss matching filter…</button>
          <span className="muted small">Dismiss only — never creates allow/deny rules.</span>
        </div>
      ) : null}
      <div className="card">
        <ReviewTable rows={rows} selection={selection} />
        <Pager offset={offset} count={rows.length} limit={limit} onPage={o => c.navigate('reviews', { ...query, offset: o })} />
      </div>
    </>
  );
}

interface GroupsResponse { groups?: ReviewGroup[]; total_groups?: number; total_reviews?: number; has_more?: boolean; note?: string }

function GroupList({ query, status, net }: { query: Params; status: string; net: string }) {
  const c = useConsole();
  const goffset = Number(query.goffset) || 0;
  const dim = query.group_by;
  const dimLabel = (GROUP_BY_OPTIONS.find(([v]) => v === dim) || [dim, dim])[1];
  const base = reviewBaseQuery(query, status, net);
  const { data, error } = useLoad(signal => api<GroupsResponse>('/api/v1/reviews/groups',
    { ...reviewBaseQuery(query, status, net), group_by: dim, sort: query.gsort || 'count', limit: GROUP_PAGE, offset: goffset }, signal), [query, status, net]);
  if (error) return <ErrorBox>{'Failed to load: ' + error}</ErrorBox>;
  if (!data) return <Skeleton />;
  const groups = data.groups || [];
  const bulkOK = canBulkDismiss(c);
  const activeView = status === 'open' || OPEN_STATUSES.includes(status);

  // Dismiss group…: load the group's active review ids (capped at the bulk
  // id limit), then the shared dry-run preview + confirmation modal.
  const dismissGroup = async (g: ReviewGroup) => {
    const n = (g.filter && typeof g.filter.network_id === 'string' && g.filter.network_id) || base.network_id || bulkNetwork(c);
    if (!n) { c.toast('Select a single network first', true); return; }
    let d: { items?: ReviewItem[]; total_count?: number };
    try {
      d = await api('/api/v1/reviews', { ...groupDrillQuery(base, g.filter), network_id: n, limit: BULK_MAX_IDS, with_total: 1 });
    } catch (err) { c.handleError(err); return; }
    const ids = (d.items || []).filter(r => OPEN_STATUSES.includes(r.status)).map(r => r.id);
    if (!ids.length) { c.toast('No active reviews in this group'); return; }
    const fetched = (d.items || []).length;
    const total = Math.max(d.total_count ?? fetched, fetched);
    const desc = (
      <div>
        <div>{`${dimLabel} group “${g.label}” in network ${n}: ${fmtNum(ids.length)} of ${fmtNum(total)} matching review(s) loaded for dismissal.`}</div>
        {total > fetched ? <div className="warn" id="groupCapNote">{`Capped at the ${BULK_MAX_IDS}-review bulk limit; dismiss the group again to continue with the remaining ${fmtNum(total - fetched)}.`}</div> : null}
      </div>
    );
    if (await runBulk(c, { network_id: n, review_ids: ids }, desc)) c.refresh();
  };

  return (
    <>
      <div className="toolbar">
        <span className="spacer" />
        <span className="muted small" id="groupTotals">{`${fmtNum(data.total_groups)} group${data.total_groups === 1 ? '' : 's'} · ${fmtNum(data.total_reviews)} review${data.total_reviews === 1 ? '' : 's'}`}</span>
      </div>
      {data.note ? <div className="muted small rg-note">{data.note}</div> : null}
      <div className="card">
        {groups.length ? (
          <div className="rg-list" id="reviewGroups">
            {groups.map(g => (
              <GroupCard key={g.key} g={g} base={base} bulkOK={bulkOK} activeView={activeView}
                onFilter={() => c.navigate('reviews', groupFilterParams(query, g.filter))} onDismiss={() => void dismissGroup(g)} />
            ))}
          </div>
        ) : <EmptyState message="No review items match" />}
        <Pager offset={goffset} count={groups.length} limit={GROUP_PAGE} hasMore={!!data.has_more} onPage={o => c.navigate('reviews', { ...query, goffset: o })} />
      </div>
    </>
  );
}

function GroupCard({ g, base, bulkOK, activeView, onFilter, onDismiss }: { g: ReviewGroup; base: ReviewQuery; bulkOK: boolean; activeView: boolean; onFilter: () => void; onDismiss: () => void }) {
  const [open, setOpen] = useState(false);
  const stat = (v: number, l: string) => <span className="rg-stat"><b>{fmtNum(v)}</b> {l}</span>;
  return (
    <div className="rg-card" data-key={g.key}>
      <div className="rg-head">
        <div className="rg-title">
          <div className="primary trunc" title={g.label}>{g.label}</div>
          {g.subtitle ? <div className="secondary trunc" title={g.subtitle}>{g.subtitle}</div> : null}
        </div>
        <div className="rg-stats">
          {stat(g.review_count, g.review_count === 1 ? 'review' : 'reviews')}
          {stat(g.total_occurrences, 'hits')}
          {stat(g.host_count, g.host_count === 1 ? 'host' : 'hosts')}
          <RiskMeter score={g.max_risk} />
          <TimeAgo ts={g.newest_updated_at} />
        </div>
        <div className="rg-actions">
          <button className="btn btn-sm" aria-expanded={open} data-act="expand" onClick={() => setOpen(o => !o)}>{open ? 'Collapse' : 'Expand'}</button>
          <button className="btn btn-sm" data-act="filter" title="Show exactly this group in the flat list" onClick={onFilter}>Filter</button>
          {bulkOK ? (
            <button className="btn btn-sm" data-act="dismiss" disabled={!activeView} onClick={onDismiss}
              title={activeView ? 'Preview (dry run) then dismiss this group\'s active reviews' : 'Switch to Open to dismiss active reviews'}>Dismiss group…</button>
          ) : null}
        </div>
      </div>
      {(g.sample_targets || []).length ? <div className="rg-samples">{(g.sample_targets || []).map(t => <Tag key={t}>{t}</Tag>)}</div> : null}
      {open ? <div className="rg-body"><GroupBody base={base} filter={g.filter} /></div> : null}
    </div>
  );
}

// Lazy inline drill-down; aborted on collapse / unmount (stale-render guard).
function GroupBody({ base, filter }: { base: ReviewQuery; filter: ReviewGroup['filter'] }) {
  const { handleError } = useConsole();
  const [state, setState] = useState<{ items?: ReviewItem[]; total?: number; error?: string }>({});
  const q = JSON.stringify(groupDrillQuery(base, filter));
  useEffect(() => {
    const ctrl = new AbortController();
    api<{ items?: ReviewItem[]; total_count?: number }>('/api/v1/reviews', { ...JSON.parse(q), limit: PAGE_MAX, with_total: 1 }, ctrl.signal).then(
      d => { if (!ctrl.signal.aborted) setState({ items: d.items || [], total: d.total_count ?? (d.items || []).length }); },
      err => {
        if (ctrl.signal.aborted || isAbort(err)) return;
        if (err instanceof AuthError) { handleError(err); return; }
        setState({ error: errMessage(err) });
      });
    return () => ctrl.abort();
  }, [q, handleError]);
  if (state.error) return <ErrorBox>{state.error}</ErrorBox>;
  if (!state.items) return <div className="muted small rg-loading">Loading reviews…</div>;
  return (
    <>
      <ReviewTable rows={state.items} />
      {(state.total || 0) > state.items.length ? <div className="muted small rg-more">{`Showing ${state.items.length} of ${fmtNum(state.total)} — use Filter to page through all.`}</div> : null}
    </>
  );
}

