// ACL overview (elevated from Policies): summary KPI strip, latest signed
// revision + gateway sync status, By Host (Effective) default view with
// inherited Global & Role rules and L1/L2 badges, and All Rules flat table
// defaulting to active rules.
import { useState } from 'react';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { HostAclRules } from '../components/HostAclRules';
import { ScopeCell, useScopeText } from '../components/HostCells';
import { ruleActive, RuleState } from '../components/states';
import { ActionBadge, Badge, Copyable, EmptyState, ErrorBox, Skeleton, Tag, TimeAgo } from '../components/ui';
import { useConsole, type ConsoleApi } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { useLoad } from '../hooks/useLoad';
import {
  type AclRuleFilter, bucketHostRules, filterAllRules, hostModeBadgeClass, hostModeRank,
  isRuleActive, l7InspectBadge, ruleLayerBadge, rulePortText, scopeProvenance, summarizeAcl,
} from '../lib/acl';
import { DESIRED_NOTE, HOST_ROLES, PAGE_MAX, POLICY_ACTIONS, POLICY_MATCH_TYPES, PROTOS, TEMP_TTLS } from '../lib/constants';
import { fmtAbs, fmtRel } from '../lib/format';
import type { Gateway, Host, PolicyRule, Revision } from '../types/api';

export interface PolicyPreset {
  network_id?: string;
  scope_type?: string;
  scope_id?: string;
  action?: string;
}

const policyNets = (c: ConsoleApi, rules: PolicyRule[]) => {
  const set = new Set<string>(c.net ? [c.net] : [...((c.me && c.me.networks) || []), ...c.networks, ...rules.map(r => r.network_id)]);
  return [...set].filter(Boolean).sort();
};

// Upsert rule (create, or replace an active rule by id).
export async function upsertPolicyDialog(c: ConsoleApi, nets: string[], existing?: PolicyRule, preset?: PolicyPreset) {
  const effectiveNets = [...new Set([...nets, ...(preset?.network_id ? [preset.network_id] : [])])].filter(Boolean).sort();
  if (!effectiveNets.length) { c.toast('No network in scope', true); return false; }
  const defaultNet = existing?.network_id || preset?.network_id || c.net || effectiveNets[0];
  const defaultScopeType = existing?.scope_type || preset?.scope_type || 'host';
  const defaultScopeId = existing?.scope_id ?? preset?.scope_id ?? '';
  const defaultAction = existing?.action || preset?.action || 'allow';
  const v = await c.prompt({
    title: existing ? `Replace rule ${existing.pattern}` : preset?.scope_type === 'host' && preset.scope_id ? `Allow rule for ${preset.scope_id}` : 'New policy rule',
    submit: 'Save rule', fields: [
      { key: 'network_id', label: 'Network', type: 'select', value: defaultNet, options: effectiveNets.map(n => [n, n]) },
      { key: 'scope_type', label: 'Scope', type: 'select', value: defaultScopeType, options: [['host', 'Host'], ['role', 'Role'], ['global', 'Global (whole network)']] },
      { key: 'scope_id', label: `Scope ID (host id, or role: ${HOST_ROLES.join(', ')}; empty for global)`, value: defaultScopeId },
      { key: 'action', label: 'Action', type: 'select', value: defaultAction, options: POLICY_ACTIONS.map(a => [a, a]) },
      { key: 'match_type', label: 'Match type', type: 'select', value: existing?.match_type || 'exact_domain', options: POLICY_MATCH_TYPES.map(m => [m, m]) },
      { key: 'pattern', label: 'Pattern (domain, suffix or CIDR)', value: existing?.pattern || '', required: true, max: 253 },
      { key: 'l4_proto', label: 'Protocol', type: 'select', value: existing?.l4_proto || 'any', options: PROTOS },
      { key: 'dst_port', label: 'Destination port (0 = any)', type: 'number', min: 0, max: 65535, value: existing?.dst_port || 0 },
      { key: 'ttl_sec', label: 'TTL seconds (0 = permanent)', type: 'number', min: 0, value: 0 },
      { key: 'reason', label: 'Reason', type: 'textarea', required: true },
    ], note: `${DESIRED_NOTE}. Protected hosts require a second confirmation; override_allow also needs the override_deny capability.`,
  });
  if (!v) return false;
  const rule: Record<string, unknown> = {
    scope_type: v.scope_type, scope_id: v.scope_type === 'global' ? '' : String(v.scope_id).trim(), action: v.action, match_type: v.match_type,
    pattern: String(v.pattern).trim(), l4_proto: v.l4_proto, dst_port: Number(v.dst_port) || 0,
  };
  if (Number(v.ttl_sec) > 0) rule.ttl_sec = Number(v.ttl_sec);
  if (existing) rule.id = existing.id;
  const res = await c.policyWrite('POST', '/api/v1/policies', { operation: 'upsert_rule', network_id: v.network_id, rule, reason: String(v.reason).trim() }, { success: 'Rule saved' });
  return !!res;
}

// Temporary exact-domain allow for one host (grant_temp).
export async function tempGrantDialog(c: ConsoleApi, nets: string[], preset?: PolicyPreset) {
  const effectiveNets = [...new Set([...nets, ...(preset?.network_id ? [preset.network_id] : [])])].filter(Boolean).sort();
  if (!effectiveNets.length) { c.toast('No network in scope', true); return false; }
  const defaultNet = preset?.network_id || c.net || effectiveNets[0];
  const defaultHost = preset?.scope_id || '';
  const v = await c.prompt({
    title: defaultHost ? `Temporary allow for ${defaultHost}` : 'Grant temporary allow', submit: 'Grant', fields: [
      { key: 'network_id', label: 'Network', type: 'select', value: defaultNet, options: effectiveNets.map(n => [n, n]) },
      { key: 'host_id', label: 'Host ID', value: defaultHost, required: true },
      { key: 'pattern', label: 'Exact domain', value: '', required: true, max: 253, placeholder: 'api.example.com' },
      { key: 'l4_proto', label: 'Protocol', type: 'select', value: 'tcp', options: [['tcp', 'tcp'], ['udp', 'udp']] },
      { key: 'dst_port', label: 'Destination port', type: 'number', min: 1, max: 65535, value: 443, required: true },
      { key: 'ttl', label: 'Duration', type: 'select', options: TEMP_TTLS.map(([s, l]) => [String(s), l]), value: '3600' },
      { key: 'reason', label: 'Reason', type: 'textarea', required: true },
    ], note: `Exact domain only; cannot shadow deny rules or target protected hosts. ${DESIRED_NOTE}.`,
  });
  if (!v) return false;
  const rule = { scope_type: 'host', scope_id: String(v.host_id).trim(), action: 'allow', match_type: 'exact_domain', pattern: String(v.pattern).trim(),
    l4_proto: v.l4_proto, dst_port: Number(v.dst_port), ttl_sec: Number(v.ttl) };
  const res = await c.policyWrite('POST', '/api/v1/policies', { operation: 'grant_temp', network_id: v.network_id, rule, reason: String(v.reason).trim() }, { success: 'Temporary grant' });
  return !!res;
}

const ALL_CHIPS: [AclRuleFilter, string][] = [
  ['active', 'Active'],
  ['allow', 'Active Allow'],
  ['override_allow', 'Override Allow'],
  ['temp', 'Temp'],
  ['deny', 'Deny'],
  ['log_only', 'Log Only'],
  ['inactive', 'Expired / Revoked'],
  ['all', 'All'],
];

const INITIAL_FILTER = (params: Record<string, string>): AclRuleFilter => {
  const a = params.action || '';
  if (a === 'allow' || a === 'override_allow' || a === 'deny' || a === 'log_only' || a === 'temp' || a === 'inactive' || a === 'all' || a === 'active') return a;
  return 'active';
};

export function PoliciesPage() {
  const c = useConsole();
  const { net, params, setParams, canWrite, can, me, recordHosts, updateNetworks } = c;
  const { showPolicy, showHost } = useDrawers();
  const scopeText = useScopeText();
  const { data, error } = useLoad(async signal => {
    const [d, hostsData, gwData] = await Promise.all([
      api<{ rules?: PolicyRule[] }>('/api/v1/policies', null, signal),
      api<{ hosts?: Host[] }>('/api/v1/hosts', { ...(net ? { network_id: net } : {}), limit: PAGE_MAX }, signal),
      api<{ agents?: Gateway[] }>('/api/v1/gateways', null, signal).catch(err => {
        if (err instanceof Error && (err.name === 'AbortError' || err.name === 'AuthError')) throw err;
        return { agents: [] as Gateway[] };
      }),
    ]);
    const rules = (d.rules || []).filter(r => !net || r.network_id === net);
    const hosts = (hostsData.hosts || []).filter(h => !net || h.network_id === net);
    const agents = (gwData.agents || []).filter(a => !net || a.network_id === net);
    recordHosts(hostsData.hosts, { complete: !net });
    updateNetworks([...(hostsData.hosts || []), ...(gwData.agents || [])]);
    let revision: { rev: Revision | null; key_id?: string; mldsa65_key_id?: string; net: string } | null = null;
    const revNet = net || (me && (me.networks || []).length === 1 ? (me.networks || [])[0] : '') || (rules[0] && rules[0].network_id) || (hosts[0] && hosts[0].network_id) || '';
    if (revNet && c.feature('policy_writes')) {
      try {
        const rv = await api<{ revision?: Revision | null; key_id?: string; mldsa65_key_id?: string }>('/api/v1/revisions/latest', { network_id: revNet }, signal);
        revision = { rev: rv.revision || null, key_id: rv.key_id, mldsa65_key_id: rv.mldsa65_key_id, net: revNet };
      } catch (err) {
        if (err instanceof Error && (err.name === 'AbortError' || err.name === 'AuthError')) throw err;
      }
    }
    return { rules, hosts, agents, revision, hostsCapped: (hostsData.hosts || []).length >= PAGE_MAX };
  }, [net]);

  const [q, setQ] = useState(params.q || '');
  const [sharedOpen, setSharedOpen] = useState(true);
  const [enforcedOnly, setEnforcedOnly] = useState(false);
  const [withRulesOnly, setWithRulesOnly] = useState(false);

  // Bookmarked #/policies?action=... defaults straight to All Rules.
  const viewMode: 'host' | 'all' = params.view === 'all' || (!params.view && !!params.action) ? 'all' : 'host';
  const filter = INITIAL_FILTER(params);

  if (error) return <ErrorBox>{'Failed to load: ' + error}</ErrorBox>;
  if (!data) return <Skeleton />;

  const { rules: all, hosts, agents, revision: rv, hostsCapped } = data;
  const summary = summarizeAcl(hosts, all);
  const canAdmin = canWrite() && can('policy_admin');
  const canTemp = canWrite() && (can('grant_temp') || can('policy_admin'));
  const nets = policyNets(c, all);
  const needle = q.trim().toLowerCase();

  const revoke = async (r: PolicyRule) => {
    const v = await c.prompt({ title: `Revoke ${r.action} rule`, submit: 'Revoke', fields: [{ key: 'reason', label: 'Reason', type: 'textarea' }], note: `${r.pattern} · ${r.scope_type} ${scopeText(r)} @ ${r.network_id}. ${DESIRED_NOTE}.` });
    if (!v) return;
    const res = await c.policyWrite('DELETE', `/api/v1/policies/${encodeURIComponent(r.id)}?network_id=${encodeURIComponent(r.network_id)}`, { reason: v.reason }, { success: 'Revoked' });
    if (res) c.refresh();
  };

  const editRule = async (r: PolicyRule) => {
    if (await upsertPolicyDialog(c, nets, r)) c.refresh();
  };

  const syncedAgents = agents.filter(a => a.desired_revision === a.installed_revision && a.installed_revision === a.acked_revision).length;
  const syncLabel = !agents.length ? 'no gateways' : syncedAgents === agents.length ? `gateways in sync (${syncedAgents}/${agents.length})` : `gateway drift (${syncedAgents}/${agents.length})`;
  const syncCls = !agents.length ? 'b-mute' : syncedAgents === agents.length ? 'b-ok' : 'b-med';

  const sharedRules = all.filter(r => isRuleActive(r) && (r.scope_type === 'global' || r.scope_type === 'role'))
    .sort((a, b) => a.scope_type.localeCompare(b.scope_type) || (a.scope_id || '').localeCompare(b.scope_id || '') || a.pattern.localeCompare(b.pattern));

  const orderedHosts = [...hosts]
    .sort((a, b) => hostModeRank(a.mode) - hostModeRank(b.mode) || (a.display_name || a.id).localeCompare(b.display_name || b.id))
    .filter(h => !enforcedOnly || h.mode === 'enforce_whitelist' || h.mode === 'warn')
    .filter(h => !withRulesOnly || bucketHostRules(all, h).allActive.length > 0)
    .filter(h => {
      if (!needle) return true;
      const hb = bucketHostRules(all, h);
      const hay = [h.id, h.display_name, h.network_id, h.role, h.mode, ...hb.allActive.flatMap(r => [r.pattern, r.reason, r.scope_id])].join(' ').toLowerCase();
      return hay.includes(needle);
    });

  const flatRows = filterAllRules(all, filter).filter(r =>
    !needle || [r.pattern, r.scope_type, r.scope_id, scopeText(r), r.reason, r.created_by, r.network_id].join(' ').toLowerCase().includes(needle),
  );

  return (
    <div style={{ display: 'grid', gap: '14px' }}>
      {/* Top summary strip */}
      <div className="acl-kpis" data-testid="acl-summary">
        <div className="card kpi">
          <div className="label">Enforced hosts</div>
          <div className="value">{summary.enforcedHosts}</div>
          <div className="sub">{`${summary.warnHosts} warn · ${summary.observeHosts} observe`}{hostsCapped ? ' (partial)' : ''}</div>
        </div>
        <div className="card kpi">
          <div className="label">Active allows</div>
          <div className="value">{summary.activeAllows}</div>
          <div className="sub">{summary.activeOverrides ? `${summary.activeOverrides} override allow` : 'allow + override_allow'}</div>
        </div>
        <div className="card kpi">
          <div className="label">Temp grants</div>
          <div className="value">{summary.activeTempGrants}</div>
          <div className="sub">{summary.soonestTempExpiry ? `soonest ${fmtRel(summary.soonestTempExpiry)}` : 'none expiring'}</div>
        </div>
        <div className="card kpi">
          <div className="label">Active denies</div>
          <div className="value">{summary.activeDenies}</div>
          <div className="sub">{summary.activeLogOnly ? `${summary.activeLogOnly} log only` : 'mandatory blocks'}</div>
        </div>
      </div>

      {rv || agents.length ? (
        <div className="card"><div className="card-body rev-card">
          {rv ? <Badge text={rv.rev ? `Signed Policy Revision #${rv.rev.revision}` : 'No signed revision yet'} cls={rv.rev ? 'b-ok' : 'b-mute'} /> : null}
          <Badge text={syncLabel} cls={syncCls} />
          <Badge text={DESIRED_NOTE} cls="b-info" />
          {rv ? <span className="muted small">{`network ${rv.net}`}</span> : null}
          {rv?.rev ? <span className="muted small">{`issued ${fmtRel(rv.rev.issued_at)} · valid until ${fmtAbs(rv.rev.valid_until)}`}</span> : null}
          {rv?.key_id ? <span className="muted small mono">{`ed25519 key ${rv.key_id}`}</span> : null}
          {rv?.mldsa65_key_id ? <span className="muted small mono">{`ml-dsa-65 key ${rv.mldsa65_key_id}`}</span> : null}
          {rv?.rev ? <Copyable text={rv.rev.content_sha256 || ''} display={'sha256 ' + String(rv.rev.content_sha256 || '').slice(0, 12) + '…'} /> : null}
        </div></div>
      ) : null}

      {/* View mode tabs & shared toolbar */}
      <div className="toolbar">
        <div className="tabs" role="tablist" aria-label="ACL view mode">
          <button role="tab" aria-selected={viewMode === 'host'} className={viewMode === 'host' ? 'active' : undefined}
            onClick={() => setParams({ view: 'host', action: '' })}>By Host (Effective)</button>
          <button role="tab" aria-selected={viewMode === 'all'} className={viewMode === 'all' ? 'active' : undefined}
            onClick={() => setParams({ view: 'all' })}>All Rules</button>
        </div>
        {viewMode === 'host' ? (
          <>
            <label className="check"><input type="checkbox" checked={enforcedOnly} onChange={e => setEnforcedOnly(e.target.checked)} /> Enforced / Warn only</label>
            <label className="check"><input type="checkbox" checked={withRulesOnly} onChange={e => setWithRulesOnly(e.target.checked)} /> With rules only</label>
          </>
        ) : null}
        <span className="spacer" />
        {canAdmin ? <button className="btn btn-sm btn-primary" onClick={async () => { if (await upsertPolicyDialog(c, nets)) c.refresh(); }}>New rule…</button> : null}
        {canTemp ? <button className="btn btn-sm" onClick={async () => { if (await tempGrantDialog(c, nets)) c.refresh(); }}>Temp grant…</button> : null}
        <input type="search" className="search" id="viewSearch" aria-label="Search ACL" placeholder="Search host, pattern, reason…  ( / )" value={q}
          onChange={e => { setQ(e.target.value); setParams({ q: e.target.value.trim() }); }} />
      </div>

      {viewMode === 'host' ? (
        <div className="acl-host-list" data-testid="acl-by-host">
          {/* Collapsible Global & Role inherited rules band */}
          <section className="card" data-testid="acl-shared-band">
            <button type="button" className="acl-band-toggle" aria-expanded={sharedOpen} onClick={() => setSharedOpen(o => !o)}>
              <span className="caret">{sharedOpen ? '▾' : '▸'}</span>
              <span>Global &amp; Role inherited rules</span>
              <span className="count-pill">{sharedRules.length}</span>
            </button>
            {sharedOpen ? (
              <div className="acl-host-body" style={{ borderTop: '1px solid var(--border)' }}>
                {sharedRules.length ? sharedRules.map(r => {
                  const layer = ruleLayerBadge(r);
                  return (
                    <div className="acl-rule-row" key={r.id} role="button" tabIndex={0} onClick={() => showPolicy(r)}
                      onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); showPolicy(r); } }}>
                      <ActionBadge action={r.action} />
                      <Badge text={layer.text} cls={layer.cls} />
                      <span className="acl-rule-pattern mono">{r.pattern}</span>
                      <Tag>{rulePortText(r)}</Tag>
                      <Badge text={scopeProvenance(r)} cls="b-info" />
                      <Badge text={r.network_id} cls="b-mute" />
                      {r.expires_at ? <Badge text={'expires ' + fmtRel(r.expires_at)} cls="b-med" /> : null}
                      {r.reason ? <span className="muted small trunc" title={r.reason}>{r.reason}</span> : null}
                      <span className="spacer" />
                      {canAdmin ? <button className="btn btn-sm" onClick={e => { e.stopPropagation(); void editRule(r); }}>Edit</button> : null}
                      {canAdmin ? <button className="btn btn-sm btn-danger" onClick={e => { e.stopPropagation(); void revoke(r); }}>Revoke</button> : null}
                    </div>
                  );
                }) : <EmptyState message="No active global or role-scoped rules." />}
              </div>
            ) : null}
          </section>

          {/* Per-host effective ACL cards */}
          {orderedHosts.length ? orderedHosts.map(h => {
            const hb = bucketHostRules(all, h);
            const l7 = l7InspectBadge(h.l7_inspect);
            const allowCount = hb.l4Allows.length + hb.domainAllows.length + hb.overrides.length;
            const preset: PolicyPreset = { network_id: h.network_id, scope_type: 'host', scope_id: h.id, action: 'allow' };
            return (
              <section className="card" key={h.network_id + '/' + h.id} data-acl-host={h.network_id + '/' + h.id}>
                <div className="acl-host-head">
                  <div style={{ minWidth: 0 }}>
                    <h3 className="trunc">
                      <a href={`#/hosts?host=${encodeURIComponent(h.network_id + '/' + h.id)}`}
                        onClick={e => { e.preventDefault(); showHost(h.network_id, h.id, h); }}>
                        {h.display_name || h.id}
                      </a>
                    </h3>
                    {h.display_name && h.display_name !== h.id ? <div className="muted small mono">{h.id}</div> : null}
                  </div>
                  <Badge text={h.network_id} cls="b-info" />
                  <Badge text={h.role || 'unknown'} />
                  <Badge text={h.mode || 'observe'} cls={hostModeBadgeClass(h.mode)} />
                  {h.protected ? <Badge text="protected" cls="b-high" /> : null}
                  <Badge text={l7.text} cls={l7.cls} />
                  <span className="muted small">{`${allowCount} allow · ${hb.tempGrants.length} temp · ${hb.denies.length} deny`}</span>
                  <span className="spacer" />
                  {canAdmin ? <button className="btn btn-sm" onClick={async () => { if (await upsertPolicyDialog(c, nets, undefined, preset)) c.refresh(); }}>+ Allow rule</button> : null}
                  {canTemp ? <button className="btn btn-sm" onClick={async () => { if (await tempGrantDialog(c, nets, preset)) c.refresh(); }}>+ Temp allow</button> : null}
                </div>
                <div className="acl-host-body">
                  <HostAclRules rules={all} host={h} canEdit={canAdmin} onSelect={showPolicy} onEdit={editRule} onRevoke={revoke}
                    emptyMessage={h.mode === 'enforce_whitelist' ? 'No active rules — all outbound traffic denied by enforce_whitelist default.' : 'No active allow or deny rules apply to this host.'} />
                </div>
              </section>
            );
          }) : <div className="card"><EmptyState message="No hosts match the current filters." /></div>}
        </div>
      ) : (
        <div data-testid="acl-all-rules">
          <div className="toolbar">
            <div className="chips">
              {ALL_CHIPS.map(([v, l]) => (
                <button key={v} className={'chip' + (filter === v ? ' active' : '')} onClick={() => setParams({ action: v })}>
                  {l}<span className="n">{filterAllRules(all, v).length}</span>
                </button>
              ))}
            </div>
          </div>
          <div className="card">
            <DataTable<PolicyRule>
              id="policies" rows={flatRows} onRow={showPolicy}
              empty="No policy rules match this filter."
              columns={[
                { key: 'action', label: 'Action', sort: r => r.action, render: r => <ActionBadge action={r.action} /> },
                { key: 'layer', label: 'Layer', render: r => {
                  const host = r.scope_type === 'host' ? hosts.find(h => h.network_id === r.network_id && h.id === r.scope_id) : undefined;
                  const layer = ruleLayerBadge(r, host);
                  return <Badge text={layer.text} cls={layer.cls} />;
                } },
                { key: 'pattern', label: 'Match', sort: r => r.pattern, render: r => (
                  <div><div className="primary mono trunc" title={r.pattern}>{r.pattern}</div>
                    <div className="secondary">{r.match_type + ' · ' + rulePortText(r)}</div></div>
                ) },
                { key: 'scope', label: 'Scope', sort: r => r.scope_type + scopeText(r), render: r => <ScopeCell r={r} /> },
                { key: 'state', label: 'State', render: r => <RuleState r={r} /> },
                { key: 'by', label: 'Created', sort: r => r.created_at, render: r => <div><TimeAgo ts={r.created_at} /><div className="secondary">{r.created_by}</div></div> },
                { key: 'reason', label: 'Reason', render: r => <div className="trunc" title={r.reason}>{r.reason || '—'}</div> },
                { key: 'ops', label: '', render: r => ruleActive(r) && canAdmin ? (
                  <span className="row-actions">
                    <button className="btn btn-sm" onClick={e => { e.stopPropagation(); void editRule(r); }}>Edit</button>
                    <button className="btn btn-sm btn-danger" onClick={e => { e.stopPropagation(); void revoke(r); }}>Revoke</button>
                  </span>
                ) : null },
              ]}
            />
          </div>
        </div>
      )}

      <div className="acl-footnote">
        Need to silence noisy review alerts without changing egress policy? Flow Exemptions live in <a href="#/triage">Triage Rules</a> and do not allow egress.
      </div>
    </div>
  );
}

export const AclPage = PoliciesPage;
