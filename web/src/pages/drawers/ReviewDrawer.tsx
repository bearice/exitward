// Review Detail drawer (Issue #24 / #29): what happened (header), how to
// resolve it (triage bar), why it was flagged (evidence) and whose traffic
// it is (host context) sit above the fold; enrichment / metadata / raw JSON
// live in closed <details>.
import type { ReactNode } from 'react';
import { api, apiWrite } from '../../api/client';
import { DrawerLayout } from '../../components/Drawer';
import { ctxEmpty, ctxObj, HostContextSection } from '../../components/HostContext';
import { SignalCard } from '../../components/SignalCard';
import { ActionBadge, Badge, Copyable, DMono, DTime, ErrorBox, JsonView, KV, ReasonBadge, RiskMeter, Section, Skeleton, StatusBadge, TimeAgo, dText, riskLevel, type KVRow } from '../../components/ui';
import { useConsole } from '../../hooks/useConsole';
import { useDrawers } from '../../hooks/useDrawers';
import { useLoad } from '../../hooks/useLoad';
import { DESIRED_NOTE, DIRECTION_HINT, OPEN_STATUSES, REASON_TEXT, RESOLVED_MAX, TEMP_TTLS } from '../../lib/constants';
import { blank, fmtAbs, fmtBytes, fmtDur, fmtRel, parseTs, plural, tryParse } from '../../lib/format';
import { endpoint, parseTIMatches, resolvedDomains, reviewSID } from '../../lib/review';
import { buildHash, hostHref } from '../../lib/route';
import type { Enrichment, ExternalSignal, Host, ReviewDetail, ReviewItem } from '../../types/api';
import { SuppressSIDModal } from './SuppressSIDModal';

type Ev = Record<string, unknown>;
const evObj = (v: unknown): Ev => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Ev) : {});
const nz = (v: unknown) => !blank(v) && v !== 0;
const str = (v: unknown) => String(v);

export function ReviewDrawer({ id }: { id: string }) {
  const { recordHosts } = useConsole();
  const { showReview } = useDrawers();
  const { data, error } = useLoad(async signal => {
    const d = await api<ReviewDetail>('/api/v1/reviews/' + encodeURIComponent(id), null, signal);
    if (d.host) recordHosts([d.host]);
    return d;
  }, [id], { global: false });
  if (error) return <DrawerLayout title={<h2>Review</h2>}><ErrorBox>{error}</ErrorBox></DrawerLayout>;
  if (!data) return <DrawerLayout title={<h2>Loading review…</h2>}><Skeleton rows={8} /></DrawerLayout>;
  const it = data.item;
  const evidence = tryParse<unknown>(it.evidence_json);
  return (
    <DrawerLayout title={<ReviewHeader it={it} enrichment={data.enrichment} />}>
      <div className="review-drawer" style={{ display: 'grid', gap: '16px' }}>
        <ReviewActions it={it} host={data.host} signals={data.external_signals || []} evidence={evObj(evidence)} />
        {it.resolution ? (
          <Section title="Resolution"><KV rows={[
            ['Outcome', <ActionBadge action={it.resolution} />], ['Note', it.resolution_note || '—'],
            !!it.resolved_at && ['Resolved', `${fmtAbs(it.resolved_at)} by ${it.resolved_by || '—'}`],
          ]} /></Section>
        ) : null}
        <EvidenceCard it={it} ev={evObj(evidence)} d={data} />
        <ContextCard it={it} host={data.host} onSaved={() => showReview(id)} />
        <EnrichmentDetails e={data.enrichment} it={it} />
        <MetadataDetails it={it} host={data.host} />
      </div>
    </DrawerLayout>
  );
}

// Headline verdict chips from fresh enrichment: TI hits, NRD age, org / ASN.
function EnrichmentHeadline({ e }: { e?: Enrichment | null }) {
  if (!e || e.status !== 'fresh') return null;
  const out: ReactNode[] = parseTIMatches(e.ti_matches_json).map((m, i) => (
    <Badge key={'ti' + i} text={`TI: ${m.indicator}`} cls="b-crit" title={`${m.kind || 'indicator'}${m.feed ? ' · feed ' + m.feed : ''}`} />
  ));
  if (e.domain_age_days != null && e.domain_age_days < 30) out.push(<Badge key="nrd" text={`NRD · ${e.domain_age_days}d old`} cls="b-high" title="Newly registered domain (RDAP registration date)" />);
  const org = e.org || e.asn;
  if (org) out.push(<Badge key="org" text={org} cls="b-info" className="enrich-chip" title={[e.org && 'Organization: ' + e.org, e.asn && 'ASN: ' + e.asn].filter(Boolean).join(' · ')} />);
  return <>{out}</>;
}

export function ReviewHeader({ it, enrichment }: { it: ReviewItem; enrichment?: Enrichment | null }) {
  const { hostLabel } = useConsole();
  const lv = riskLevel(it.risk_score);
  const label = hostLabel(it.network_id, it.host_id) || '—';
  const dest = it.target + (it.dst_port > 0 ? ':' + it.dst_port : '');
  const proto = it.l4_proto ? (it.dst_port > 0 ? `${it.l4_proto}/${it.dst_port}` : it.l4_proto) : '';
  const n = Number(it.occurrence_count) || 0;
  const when = n > 1 ? 'updated ' + fmtRel(it.updated_at) : fmtRel(it.created_at || it.updated_at);
  return (
    <div className="review-head">
      <h2 className="review-title" title={label !== it.host_id ? it.host_id : undefined}>{`${label} → ${dest}`}</h2>
      <div className="chips review-pills">
        <Badge text={`${lv.label} · ${it.risk_score}`} cls={'b-' + lv.cls} />
        <StatusBadge status={it.status} />
        {proto || it.target_type === 'raw_ip' ? <Badge text={it.target_type === 'raw_ip' ? ['raw_ip', proto].filter(Boolean).join(' · ') : proto} /> : null}
        {(it.trigger_reasons || []).map(r => <ReasonBadge key={r} reason={r} />)}
        <EnrichmentHeadline e={enrichment} />
        <span className="muted small review-when" title={`First raised ${fmtAbs(it.created_at)} · last updated ${fmtAbs(it.updated_at)}`}>
          {`${plural(n || 1, 'hit', 'hits')} · ${when}`}
        </span>
      </div>
    </div>
  );
}

// Review-scoped writes. Every action is bound to the evidence digest the
// operator is looking at (compare-and-set on the server). Primary decisions
// are grouped on the left; navigation / utility actions are a quieter group.
function ReviewActions({ it, host, signals, evidence }: { it: ReviewItem; host?: Host | null; signals: ExternalSignal[]; evidence: Ev }) {
  const c = useConsole();
  const { me, can, canWrite, feature, prompt, openModal, policyWrite, toast, handleError, refresh, refreshMeta, hostText } = c;
  const { showReview } = useDrawers();
  const open = OPEN_STATUSES.includes(it.status);
  const after = () => { showReview(it.id); refresh(); refreshMeta(); };
  const base = { expected_version: it.version, expected_evidence_digest: it.evidence_digest };
  const resolve = async (action: string, extra: Record<string, unknown>, label: string) => {
    const res = await policyWrite('POST', `/api/v1/reviews/${encodeURIComponent(it.id)}/resolve`, { action, ...base, ...extra }, { success: label });
    if (res) after();
  };
  const overflow = (it.trigger_reasons || []).includes('cardinality_overflow');
  const primary: ReactNode[] = [];
  const secondary: ReactNode[] = [
    <a key="flows" className="btn btn-sm btn-ghost" href={buildHash('flows', { target: it.target, host: it.host_id, net: it.network_id })} title="Flows to this target">Flows</a>,
    <a key="host" className="btn btn-sm btn-ghost" href={buildHash('hosts', { host: it.network_id + '/' + it.host_id })} title="Host details">Host</a>,
    <a key="all" className="btn btn-sm btn-ghost" href={buildHash('reviews', { host_id: it.host_id, status: 'all' })} title="All reviews for this host">All reviews</a>,
  ];
  if (me) {
    const reasonField = [{ key: 'note', label: 'Reason', type: 'textarea' as const }];
    if (open && canWrite()) {
      if (can('policy_admin') && !overflow) {
        primary.push(<button key="approve" className="btn btn-ok" onClick={async () => {
          const v = await prompt({ title: 'Approve (permanent host allow)', submit: 'Approve', fields: reasonField, note: DESIRED_NOTE });
          if (v) void resolve('approve', { note: v.note, reason: v.note }, 'Approved');
        }}>Approve</button>);
      }
      if ((can('grant_temp') || can('policy_admin')) && it.target_type === 'domain' && !overflow && !(host && host.protected)) {
        primary.push(<button key="temp" className="btn" onClick={async () => {
          const v = await prompt({
            title: 'Grant temporary allow', submit: 'Grant', fields: [
              { key: 'ttl', label: 'Duration', type: 'select', options: TEMP_TTLS.map(([s, l]) => [String(s), l]), value: '3600' },
              ...reasonField],
            note: `Exact domain ${it.target} · ${it.l4_proto}/${it.dst_port} on ${hostText(it.network_id, it.host_id)}. Cannot shadow deny rules. ${DESIRED_NOTE}.`,
          });
          if (v) void resolve('approve_temp', { ttl_sec: Number(v.ttl), note: v.note, reason: v.note }, 'Temporary grant');
        }}>Temp Allow</button>);
      }
      if (can('policy_admin') && !overflow) {
        primary.push(<button key="deny" className="btn btn-danger" onClick={async () => {
          const v = await prompt({ title: 'Deny (permanent host deny)', submit: 'Deny', fields: reasonField, note: DESIRED_NOTE });
          if (v) void resolve('deny', { note: v.note, reason: v.note }, 'Denied');
        }}>Deny</button>);
      }
      if (can('grant_temp') || can('policy_admin')) {
        primary.push(<button key="dismiss" className="btn" onClick={async () => {
          const v = await prompt({ title: 'Dismiss review', submit: 'Dismiss', fields: reasonField });
          if (v) void resolve('dismiss', { note: v.note, reason: v.note }, 'Dismissed');
        }}>Dismiss</button>);
      }
    }
    const sidInfo = (it.trigger_reasons || []).includes('ids_alert') ? reviewSID(it, signals, evidence) : null;
    const canSuppress = canWrite() && feature('signal_suppressions') && (can('triage') || can('policy_admin'));
    if (sidInfo && canSuppress) {
      primary.push(<button key="sid" className="btn" title={`Silence future ${sidInfo.source} SID ${sidInfo.sid} alerts (egress policy unchanged)`} onClick={async () => {
        const body = await openModal<Record<string, unknown>>(done => <SuppressSIDModal it={it} host={host} info={sidInfo} done={done} />);
        if (!body) return;
        const res = await policyWrite('POST', '/api/v1/suppressions', body, { success: 'Suppressed' });
        if (res) after();
      }}>Suppress SID</button>);
    }
    if (can('triage')) {
      secondary.push(<button key="note" className="btn btn-sm btn-ghost" title="Add a triage note (recommendation only)" onClick={async () => {
        const v = await prompt({
          title: 'Add triage note (recommendation only)', submit: 'Save note', fields: [
            { key: 'recommended_action', label: 'Recommendation', type: 'select', options: ['approve', 'approve_temp', 'deny', 'block', 'escalate'].map(a => [a, a]), value: 'escalate' },
            { key: 'risk_score', label: 'Risk score (0–100)', type: 'number', min: 0, max: 100, value: it.risk_score },
            { key: 'confidence', label: 'Confidence (0–1)', type: 'number', min: 0, max: 1, step: 0.05, value: 0.5 },
            { key: 'reasoning', label: 'Reasoning', type: 'textarea', required: true }],
          note: 'Notes are bound to the current evidence digest and never change live policy.',
        });
        if (!v) return;
        try {
          await apiWrite('POST', `/api/v1/reviews/${encodeURIComponent(it.id)}/triage`, { action: 'note', expected_evidence_digest: it.evidence_digest, ...v });
          toast('Triage note saved');
          showReview(it.id);
        } catch (err) { handleError(err); }
      }}>Add Note</button>);
      if (feature('enrichment') && (it.target_type === 'domain' || it.target_type === 'raw_ip')) {
        secondary.push(<button key="enrich" className="btn btn-sm btn-ghost" title="Queue a fresh RDAP / ASN / TI enrichment" onClick={async () => {
          try {
            const r = await apiWrite<{ queued?: boolean }>('POST', `/api/v1/reviews/${encodeURIComponent(it.id)}/triage`, { action: 'enrich', expected_evidence_digest: it.evidence_digest });
            toast(r.queued ? 'Enrichment queued' : 'Enrichment not queued (rate limited or queue full)');
          } catch (err) { handleError(err); }
        }}>Re-enrich</button>);
      }
    }
  }
  return (
    <div className="triage-bar" data-testid="triage-bar">
      <div className="triage-primary" data-testid="triage-primary">{primary}</div>
      <div className="triage-secondary" data-testid="triage-secondary">{secondary}</div>
      {primary.length ? <div className="triage-note muted small">{DESIRED_NOTE}</div> : null}
    </div>
  );
}

function DirectionBadge({ dir }: { dir: string }) {
  if (dir === 'response_normalized') return <Badge text="response normalized" cls="b-med" title={'Remote port normalized from IDS response alert. ' + DIRECTION_HINT} />;
  return <Badge text={'direction: ' + dir} title="Flow direction reported in the evidence" />;
}

// Why flagged: trigger explanations plus the structured event evidence.
// Empty sub-sections are omitted.
export function EvidenceCard({ it, ev, d }: { it: ReviewItem; ev: Ev; d: Partial<ReviewDetail> }) {
  const reasons = (it.trigger_reasons || []).filter(r => REASON_TEXT[r]);
  const src = endpoint(ev.src_ip, ev.src_port);
  const dst = endpoint(ev.dst_ip, ev.dst_port || it.dst_port);
  const name = ev.matched_domain || ev.sni || ev.domain;
  const dir = blank(ev.direction) ? '' : String(ev.direction);
  const n = Number(it.occurrence_count) || 0;
  // Optional on older servers: omitted when absent.
  const last = [it.last_occurrence_at, d.last_occurrence_at, ev.last_occurrence_at].find(v => typeof v === 'string' && parseTs(v)) as string | undefined;
  const resolved = resolvedDomains(d.resolved_domains || it.resolved_domains);
  const factRows: KVRow[] = [
    ['Occurrences', (
      <span data-evidence="occurrences">{plural(n || 1, 'hit', 'hits')}
        {parseTs(it.created_at) ? <> · first raised <TimeAgo ts={it.created_at} /></> : null}
        {last ? <span data-evidence="last-occurrence"> · last seen <TimeAgo ts={last} /></span> : null}
      </span>
    )],
    !!dst && ['Destination', <span className="mono">{dst}</span>],
    !!name && name !== it.target && ['Name', <span className="mono">{str(name)}</span>],
    !blank(ev.etld_plus_one) && ev.etld_plus_one !== it.target && ['Registrable domain', <span className="mono">{str(ev.etld_plus_one)}</span>],
    !blank(ev.app_proto) && ['App protocol', str(ev.app_proto)],
    (nz(ev.bytes_out) || nz(ev.bytes_in)) && ['Bytes out / in', `${fmtBytes(ev.bytes_out)} / ${fmtBytes(ev.bytes_in)}`],
    nz(ev.duration_sec) && ['Duration', fmtDur(ev.duration_sec) + (ev.long_tunnel ? ' (long tunnel)' : '')],
    !blank(ev.signal) && ['Seen via', str(ev.signal)],
    !blank(ev.matched_rule_id) && ['Matched rule', <span className="mono">{str(ev.matched_rule_id) + (ev.matched_scope ? ' · ' + str(ev.matched_scope) : '')}</span>],
    (!!ev.would_block || !blank(ev.policy_verdict)) && ['Policy verdict', (
      <span className="chips">
        {!blank(ev.policy_verdict) ? <ActionBadge action={str(ev.policy_verdict)} /> : null}
        {ev.would_block ? <Badge text="would block" cls="b-high" /> : null}
        {!blank(ev.host_mode) ? <Badge text={str(ev.host_mode)} /> : null}
      </span>
    )],
    !blank(ev.signature) && ['Signature', <span>{str(ev.signature)}{ev.source ? <span className="muted small">{' · ' + str(ev.source)}</span> : null}</span>],
    !blank(ev.category) && ['Category', str(ev.category)],
    !blank(ev.indicator) && ev.indicator !== it.target && ['Indicator', <span className="mono">{str(ev.indicator)}</span>],
    nz(ev.beacon_score) && ['Beacon', `score ${str(ev.beacon_score)}` + (nz(ev.samples) ? ` · ${str(ev.samples)} samples` : '')
      + (nz(ev.mean_interval_sec) ? ` · every ~${str(ev.mean_interval_sec)}s` : '') + (ev.cv != null ? ` · cv ${str(ev.cv)}` : '')],
  ];
  const facts = factRows.filter(Boolean);
  const signals = d.external_signals || [];
  const assessments = d.assessments || [];
  const ti = d.enrichment ? parseTIMatches(d.enrichment.ti_matches_json) : [];
  return (
    <section className="evidence-card" data-testid="evidence-card">
      <h4>Why flagged</h4>
      {src || dir ? (
        <div className="evidence-origin" data-evidence="origin">
          {src ? <><span className="evidence-label">Origin</span><span className="mono evidence-origin-ep" title="Internal source endpoint of the flagged flow">{src}</span></> : null}
          {dir ? <DirectionBadge dir={dir} /> : null}
          {dir === 'response_normalized' ? <div className="muted small evidence-hint">{DIRECTION_HINT}</div> : null}
        </div>
      ) : null}
      {reasons.length ? (
        <ul className="why-list">{reasons.map(r => <li key={r}><ReasonBadge reason={r} /> {REASON_TEXT[r]}</li>)}</ul>
      ) : null}
      {facts.length ? <KV rows={facts} /> : null}
      {resolved.length ? (
        <div className="evidence-sub" data-evidence="resolved-domains">
          <h5>{`Resolved domains (${resolved.length})`}</h5>
          <div className="muted small">Domains observed resolving to this address. Many unrelated names usually mean a shared CDN / service IP.</div>
          <div className="chips domain-chips">
            {resolved.slice(0, RESOLVED_MAX).map(dn => <span key={dn} className="tag" title={dn}>{dn}</span>)}
            {resolved.length > RESOLVED_MAX ? <Badge text={`+${resolved.length - RESOLVED_MAX} more`} title={resolved.slice(RESOLVED_MAX).join(', ')} /> : null}
          </div>
        </div>
      ) : null}
      {ti.length ? (
        <div className="evidence-sub"><h5>{`Threat intel (${ti.length})`}</h5>
          <div className="chips">{ti.map((m, i) => <Badge key={i} text={`${m.kind || 'indicator'}: ${m.indicator}`} cls="b-crit" title={m.feed ? 'feed ' + m.feed : undefined} />)}</div>
        </div>
      ) : null}
      {signals.length ? (
        <div className="evidence-sub"><h5>{`External signals (${signals.length})`}</h5>
          {d.external_signals_match && d.external_signals_match !== 'none'
            ? <div className="muted small">{`Correlated by ${d.external_signals_match === 'target' ? 'review target' : 'sensor flow'} within the review window.`}</div> : null}
          <div style={{ display: 'grid', gap: '10px' }}>{signals.map((s, i) => <SignalCard key={s.id || i} s={s} />)}</div>
        </div>
      ) : null}
      {assessments.length ? (
        <div className="evidence-sub"><h5>{`Assessments (${assessments.length})`}</h5>
          <div style={{ display: 'grid', gap: '10px' }}>{assessments.map((a, i) => (
            <div className="assessment" key={i}>
              <div className="row">
                <ActionBadge action={a.recommended_action} />
                <Badge text={'risk ' + a.risk_score} cls={'b-' + riskLevel(a.risk_score).cls} />
                <Badge text={Math.round((a.confidence || 0) * 100) + '% confidence'} />
                <span className="muted small" style={{ marginLeft: 'auto' }}>{`${a.actor_type}:${a.actor_id} · ${fmtRel(a.created_at)}`}</span>
              </div>
              <div className="muted small">{[a.provider, a.model_name, a.prompt_version && 'prompt ' + a.prompt_version].filter(Boolean).join(' · ')}</div>
              {a.reasoning ? <p>{a.reasoning}</p> : null}
              {a.evidence_digest && a.evidence_digest !== it.evidence_digest ? <Badge text="stale: evidence changed since assessment" cls="b-med" /> : null}
            </div>
          ))}</div>
        </div>
      ) : null}
      {!src && !dir && !reasons.length && !facts.length && !resolved.length && !ti.length && !signals.length && !assessments.length
        ? <div className="muted">No structured evidence fields; see Metadata &amp; raw evidence below.</div> : null}
    </section>
  );
}

// Compact host card: who is talking, and whether this is expected for it.
function ContextCard({ it, host, onSaved }: { it: ReviewItem; host?: Host | null; onSaved: () => void }) {
  const { hostLabel } = useConsole();
  const label = hostLabel(it.network_id, it.host_id) || '—';
  const c = ctxObj(host);
  return (
    <section className="context-card" data-testid="context-card">
      <h4>Host context</h4>
      <div className="context-host">
        <a className="context-name" href={hostHref(it.network_id, it.host_id)} title={it.host_id}>{label}</a>
        {label !== it.host_id ? <span className="mono muted small">{it.host_id}</span> : null}
        <span className="chips">
          {host ? <Badge text={host.role || 'unknown'} cls="b-info" /> : null}
          {host ? <Badge text={host.mode || '—'} /> : null}
          {host && host.protected ? <Badge text="protected" cls="b-high" /> : null}
          <Badge text={it.network_id} />
        </span>
      </div>
      {c.summary ? <div className="context-summary">{c.summary}</div> : null}
      {c.triage_guidance ? <div className="context-guidance" data-testid="triage-guidance"><b>Triage guidance</b><div>{c.triage_guidance}</div></div> : null}
      {!host ? <div className="muted small">Host record unavailable.</div>
        : ctxEmpty(c) ? <div className="muted small">No structured context documented yet.</div> : null}
      {host ? (
        <details className="drawer-details nested"><summary>Full host context</summary>
          <div className="details-body">
            {host.notes ? <KV rows={[['Notes', host.notes]]} /> : null}
            <HostContextSection netId={it.network_id} host={host} onSaved={onSaved} />
          </div>
        </details>
      ) : null}
    </section>
  );
}

// Enrichment / RDAP technical details (closed by default; omitted when no
// enrichment row exists — the headline chips carry the verdict).
function EnrichmentDetails({ e, it }: { e?: Enrichment | null; it: ReviewItem }) {
  if (!e) return null;
  const ti = parseTIMatches(e.ti_matches_json);
  const isDomain = e.target_type === 'domain';
  const cls = e.status === 'fresh' ? 'b-ok' : e.status === 'unavailable' || e.status === 'failed' ? 'b-med' : 'b-mute';
  return (
    <details className="drawer-details" data-details="enrichment">
      <summary>Enrichment / RDAP <Badge text={e.status} cls={cls} /></summary>
      <div className="details-body"><KV rows={[
        ['Status', <Badge text={e.status} cls={cls} />],
        [isDomain ? 'Registrable domain' : 'Address', <span className="mono">{e.target || it.target}</span>],
        ['Organization', dText(e.org)],
        ['ASN', <DMono v={e.asn} />],
        isDomain && ['Domain created', e.registered_at ? `${fmtAbs(e.registered_at)}${e.domain_age_days != null ? ` (${e.domain_age_days} days old)` : ''}` : '—'],
        !!e.registrar && ['Registrar', e.registrar],
        ['RDAP server', e.rdap_server ? <span className="mono small">{e.rdap_server}</span> : '—'],
        !!e.last_error && ['Last error', <span className="muted">{e.last_error}</span>],
        ['Fetched', fmtAbs(e.fetched_at)],
        ['Expires', fmtAbs(e.expires_at)],
        ['TI matches', ti.length ? <div className="chips">{ti.map((m, i) => <span key={i} className="tag" title={m.feed ? 'feed ' + m.feed : ''}>{`${m.kind || 'indicator'}: ${m.indicator}`}</span>)}</div> : 'none'],
      ]} /></div>
    </details>
  );
}

function MetadataDetails({ it, host }: { it: ReviewItem; host?: Host | null }) {
  return (
    <details className="drawer-details" data-details="metadata">
      <summary>Metadata &amp; raw evidence</summary>
      <div className="details-body">
        <KV rows={[
          ['Network ID', <DMono v={it.network_id} />],
          ['Host ID', <DMono v={it.host_id} />],
          ['Target', <span className="mono">{`${it.target} · ${it.target_type} · ${it.l4_proto}/${it.dst_port}`}</span>],
          ['Risk score', <RiskMeter score={it.risk_score} />],
          ['First raised', <DTime ts={it.created_at} />],
          ['Last updated', <DTime ts={it.updated_at} />],
          !!it.resolved_at && ['Resolved', `${fmtAbs(it.resolved_at)} by ${it.resolved_by || '—'}`],
          ['Version', String(it.version)],
          ['Review ID', <Copyable text={it.id} />],
          ['Evidence digest', it.evidence_digest ? <Copyable text={it.evidence_digest} display={it.evidence_digest.slice(0, 16) + '…'} /> : '—'],
          ['Agent autonomy', (host && host.agent_autonomy) || '—'],
        ]} />
        <div className="section"><h4>Raw evidence</h4>
          {it.evidence_json ? <JsonView value={it.evidence_json} /> : <div className="muted">No evidence payload.</div>}
        </div>
      </div>
    </details>
  );
}
