// Host Detail drawer: at-a-glance context first, then profile, structured
// context, posture / inventory / allowlist controls and lazy tabs.
import { useEffect, useRef, useState } from 'react';
import { api, hostPath } from '../../api/client';
import { DataTable } from '../../components/DataTable';
import { DrawerLayout } from '../../components/Drawer';
import { HostAclRules } from '../../components/HostAclRules';
import { ctxObj, HostContextSection } from '../../components/HostContext';
import { SignalCard } from '../../components/SignalCard';
import { FlowTable, ReviewTable } from '../../components/Tables';
import { Badge, EmptyState, ErrorBox, KV, Section, Skeleton, Tag, Tags, TimeAgo } from '../../components/ui';
import { useConsole } from '../../hooks/useConsole';
import { useDrawers } from '../../hooks/useDrawers';
import { useLoad } from '../../hooks/useLoad';
import { l7InspectBadge } from '../../lib/acl';
import { DESIRED_NOTE, l7InspectLabel, PAGE_MAX } from '../../lib/constants';
import { fmtAbs, fmtBytes, fmtNum } from '../../lib/format';
import type { Baseline, ExternalSignal, Flow, Host, PolicyRule, ReviewItem } from '../../types/api';
import { tempGrantDialog, upsertPolicyDialog } from '../Policies';
import { BootstrapControl, InventoryControl, PostureControl } from './HostActions';

export function HostDrawer({ netId, hostId, known }: { netId: string; hostId: string; known?: Host }) {
  const { recordHosts } = useConsole();
  const { showHost } = useDrawers();
  const ctrl = useRef(new AbortController());
  useEffect(() => () => ctrl.current.abort(), []);
  // List rows omit the structured context: always load the full record.
  const { data, error } = useLoad(async signal => {
    if (known && known.context) return known;
    try {
      const h = (await api<{ host?: Host }>(hostPath(netId, hostId), null, signal)).host;
      if (h) recordHosts([h]);
      return h || null;
    } catch (err) {
      if (err instanceof Error && err.name === 'AuthError') throw err;
      if (err instanceof Error && err.name === 'AbortError') throw err;
      return null;
    }
  }, [netId, hostId], { global: false });
  if (error) return <DrawerLayout title={<h2>{hostId}</h2>}><ErrorBox>{error}</ErrorBox></DrawerLayout>;
  if (data === undefined) return <DrawerLayout title={<h2>{known?.display_name || hostId}</h2>}><Skeleton rows={8} /></DrawerLayout>;
  const host: Host = data || known || { id: hostId, network_id: netId };
  const signal = ctrl.current.signal;
  const title = (
    <div>
      <h2>{host.display_name && host.display_name !== host.id ? host.display_name : host.id}</h2>
      <div className="chips">
        <Badge text={host.id} /><Badge text={netId} cls="b-info" />
        {host.role ? <Badge text={host.role} cls="b-info" /> : null}
        {host.mode ? <Badge text={host.mode} /> : null}
        {host.protected ? <Badge text="protected" cls="b-high" /> : null}
        {host.l7_inspect ? <Badge text={'L7: ' + l7InspectLabel(host.l7_inspect)} cls="b-info" /> : null}
      </div>
    </div>
  );
  const list = (v?: string[]) => <div><Tags items={v || []} /></div>;
  return (
    <DrawerLayout title={title}>
      <div style={{ display: 'grid', gap: '18px' }} data-testid="host-drawer">
        <HostGlanceCard host={host} />
        <Section title="Profile"><KV rows={[
          ['Active IPs', (host.active_ips || []).length ? list(host.active_ips) : '—'],
          ['Baselines', fmtNum(host.baseline_count)],
          ['Pending reviews', host.pending_reviews ? <Badge text={String(host.pending_reviews)} cls="b-high" /> : '0'],
          ['Agent autonomy', host.agent_autonomy || '—'],
          ['L7 inspect', <span data-k="l7_inspect">{l7InspectLabel(host.l7_inspect)}</span>],
          !!host.notes && ['Notes', host.notes],
          (host.active_macs || []).length > 0 && ['Active MACs', list(host.active_macs)],
          (host.static_ips || []).length > 0 && ['Static IPs', list(host.static_ips)],
          (host.macs || []).length > 0 && ['Owned MACs', list(host.macs)],
          (host.cidrs || []).length > 0 && ['CIDR-mapped', list(host.cidrs)],
          ['Created', fmtAbs(host.created_at)],
          ['Updated', fmtAbs(host.updated_at)],
        ]} /></Section>
        <HostContextSection netId={netId} host={host} signal={signal} onSaved={() => { if (!signal.aborted) showHost(netId, hostId); }} />
        <PostureControl netId={netId} host={host} />
        <InventoryControl netId={netId} host={host} signal={signal} />
        <BootstrapControl netId={netId} host={host} />
        <HostTabs netId={netId} hostId={hostId} host={host} />
      </div>
    </DrawerLayout>
  );
}

// At-a-glance host context, in the Review drawer's visual language; omitted
// when neither field is documented.
export function HostGlanceCard({ host }: { host: Host }) {
  const c = ctxObj(host);
  if (!c.summary && !c.triage_guidance) return null;
  return (
    <section className="context-card host-glance" data-host="glance">
      <h4>At a glance</h4>
      {c.summary ? <div className="context-summary">{c.summary}</div> : null}
      {c.triage_guidance ? <div className="context-guidance"><b>Triage guidance</b><div>{c.triage_guidance}</div></div> : null}
    </section>
  );
}

const TABS: [string, string][] = [['acl', 'ACL'], ['baselines', 'Baselines'], ['reviews', 'Reviews'], ['flows', 'Recent flows'], ['signals', 'Signals']];

function HostTabs({ netId, hostId, host }: { netId: string; hostId: string; host: Host }) {
  const [tab, setTab] = useState('acl');
  return (
    <div>
      <div className="tabs" role="tablist">
        {TABS.map(([k, label]) => <button key={k} role="tab" aria-selected={tab === k} data-k={k} className={tab === k ? 'active' : undefined} onClick={() => setTab(k)}>{label}</button>)}
      </div>
      <div>
        {tab === 'acl' ? <HostAclTab netId={netId} hostId={hostId} host={host} /> : null}
        {tab === 'baselines' ? <HostBaselines netId={netId} hostId={hostId} /> : null}
        {tab === 'reviews' ? <HostReviews netId={netId} hostId={hostId} /> : null}
        {tab === 'flows' ? <HostFlows netId={netId} hostId={hostId} /> : null}
        {tab === 'signals' ? <HostSignals netId={netId} hostId={hostId} /> : null}
      </div>
    </div>
  );
}

function HostAclTab({ netId, hostId, host }: { netId: string; hostId: string; host: Host }) {
  const c = useConsole();
  const { showPolicy } = useDrawers();
  const { data, error } = useLoad(signal => api<{ rules?: PolicyRule[] }>('/api/v1/policies', null, signal), [netId, hostId], { global: false });
  const canAdmin = c.canWrite() && c.can('policy_admin');
  const canTemp = c.canWrite() && (c.can('grant_temp') || c.can('policy_admin'));
  const preset = { network_id: netId, scope_type: 'host', scope_id: hostId, action: 'allow' };
  const l7 = l7InspectBadge(host.l7_inspect);
  const revoke = async (r: PolicyRule) => {
    const v = await c.prompt({ title: `Revoke ${r.action} rule`, submit: 'Revoke', fields: [{ key: 'reason', label: 'Reason', type: 'textarea' }], note: `${r.pattern} · ${r.scope_type} ${r.scope_id || ''} @ ${r.network_id}. ${DESIRED_NOTE}.` });
    if (!v) return;
    const res = await c.policyWrite('DELETE', `/api/v1/policies/${encodeURIComponent(r.id)}?network_id=${encodeURIComponent(r.network_id)}`, { reason: v.reason }, { success: 'Revoked' });
    if (res) c.refresh();
  };
  return (
    <div style={{ display: 'grid', gap: '10px' }} data-testid="host-acl-tab">
      <div className="toolbar">
        <Badge text={l7.text} cls={l7.cls} />
        <span className="spacer" />
        {canAdmin ? <button className="btn btn-sm btn-primary" onClick={async () => { if (await upsertPolicyDialog(c, [netId], undefined, preset)) c.refresh(); }}>+ Allow rule</button> : null}
        {canTemp ? <button className="btn btn-sm" onClick={async () => { if (await tempGrantDialog(c, [netId], preset)) c.refresh(); }}>+ Temp allow</button> : null}
      </div>
      {error ? <ErrorBox>{error}</ErrorBox> : !data ? <Skeleton rows={4} /> : (
        <div className="card"><div className="card-body">
          <HostAclRules rules={data.rules || []} host={host} canEdit={canAdmin} onSelect={showPolicy}
            onEdit={async r => { if (await upsertPolicyDialog(c, [netId], r)) c.refresh(); }} onRevoke={revoke} />
        </div></div>
      )}
    </div>
  );
}

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => { const t = window.setTimeout(() => setV(value), ms); return () => window.clearTimeout(t); }, [value, ms]);
  return v;
}

export function HostBaselines({ netId, hostId }: { netId: string; hostId: string }) {
  const { showBaseline, backToHost } = useDrawers();
  const [type, setType] = useState('');
  const [search, setSearch] = useState('');
  const q = useDebounced(search.trim(), 300);
  const { data, error } = useLoad(signal => api<{ baselines?: Baseline[] }>(hostPath(netId, hostId) + '/baselines',
    { limit: PAGE_MAX, target_type: type, search: q }, signal), [netId, hostId, type, q], { global: false });
  return (
    <div>
      <div className="toolbar">
        <input type="search" placeholder="Search target…" className="search" aria-label="Search baselines" value={search} onChange={e => setSearch(e.target.value)} />
        <select aria-label="Target type" value={type} onChange={e => setType(e.target.value)}>
          {['', 'domain', 'raw_ip'].map(v => <option key={v} value={v}>{v || 'All types'}</option>)}
        </select>
      </div>
      {error ? <ErrorBox>{error}</ErrorBox> : !data ? <Skeleton rows={4} /> : (
        <div className="card"><DataTable<Baseline>
          id="baselines" rows={data.baselines || []} empty="No baselines learned yet"
          onRow={r => showBaseline(r, backToHost(netId, hostId))}
          columns={[
            { key: 'target', label: 'Target', sort: r => r.target, render: r => (
              <div><div className="primary trunc mono" title={r.target}>{r.target}</div>
                <div className="secondary">{r.etld_plus_one && r.etld_plus_one !== r.target ? r.etld_plus_one : r.target_type}</div></div>
            ) },
            { key: 'port', label: 'Port', sort: r => r.dst_port, render: r => <Tag>{`${r.l4_proto}/${r.dst_port}`}</Tag> },
            { key: 'sig', label: 'Signals', render: r => <div><Tags items={String(r.signal_sources || '').split(/[,\s]+/).filter(Boolean)} /></div> },
            { key: 'hits', label: 'Hits', num: true, sort: r => r.hit_count, render: r => fmtNum(r.hit_count) },
            { key: 'out', label: 'Out', num: true, sort: r => r.bytes_out_total, render: r => fmtBytes(r.bytes_out_total) },
            { key: 'beacon', label: 'Beacon', num: true, sort: r => r.beacon_score, render: r => (r.beacon_score ? r.beacon_score.toFixed(2) : '—') },
            { key: 'last', label: 'Last seen', sort: r => r.last_seen, render: r => <TimeAgo ts={r.last_seen} /> },
          ]}
        /></div>
      )}
    </div>
  );
}

function HostReviews({ netId, hostId }: { netId: string; hostId: string }) {
  const { data, error } = useLoad(signal => api<{ items?: ReviewItem[] }>('/api/v1/reviews', { network_id: netId, host_id: hostId, limit: PAGE_MAX }, signal), [netId, hostId], { global: false });
  if (error) return <ErrorBox>{error}</ErrorBox>;
  if (!data) return <Skeleton rows={5} />;
  return <div className="card"><ReviewTable rows={data.items || []} compact /></div>;
}

export function HostFlows({ netId, hostId }: { netId: string; hostId: string }) {
  const { backToHost } = useDrawers();
  const { data, error } = useLoad(signal => api<{ flows?: Flow[] }>('/api/v1/flows', { network_id: netId, host_id: hostId, limit: 100 }, signal), [netId, hostId], { global: false });
  if (error) return <ErrorBox>{error}</ErrorBox>;
  if (!data) return <Skeleton rows={5} />;
  return <div className="card"><FlowTable rows={data.flows || []} compact back={backToHost(netId, hostId)} /></div>;
}

function HostSignals({ netId, hostId }: { netId: string; hostId: string }) {
  const [all, setAll] = useState(false);
  const { data, error } = useLoad(signal => api<{ signals?: ExternalSignal[] }>(hostPath(netId, hostId) + '/signals',
    { limit: 100, include_suppressed: all ? 'true' : '' }, signal), [netId, hostId, all], { global: false });
  const rows = data?.signals || [];
  return (
    <div>
      <div className="toolbar"><label className="check"><input type="checkbox" checked={all} onChange={e => setAll(e.target.checked)} /> Show suppressed</label></div>
      {error ? <ErrorBox>{error}</ErrorBox> : !data ? <Skeleton rows={3} /> : rows.length ? (
        <div className="card"><div className="card-body" style={{ display: 'grid', gap: '10px' }}>{rows.map((s, i) => <SignalCard key={s.id || i} s={s} />)}</div></div>
      ) : <EmptyState message={all ? 'No IDS / TI signals recorded' : 'No unsuppressed IDS / TI signals'} />}
    </div>
  );
}
