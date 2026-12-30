// Desired-policy rules: action chips, search, detail drawer, Upsert rule /
// Temp grant modals (POST /api/v1/policies) and Revoke, all through the
// shared two-step protected-host confirmation.
import { useState } from 'react';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { ScopeCell, useScopeText } from '../components/HostCells';
import { ruleActive, RuleState } from '../components/states';
import { ActionBadge, Badge, Copyable, ErrorBox, Skeleton, TimeAgo } from '../components/ui';
import { useConsole, type ConsoleApi } from '../hooks/useConsole';
import { useDrawers } from '../hooks/useDrawers';
import { useLoad } from '../hooks/useLoad';
import { DESIRED_NOTE, HOST_ROLES, POLICY_ACTIONS, POLICY_MATCH_TYPES, PROTOS, TEMP_TTLS } from '../lib/constants';
import { fmtAbs, fmtRel } from '../lib/format';
import type { PolicyRule, Revision } from '../types/api';

const policyNets = (c: ConsoleApi, rules: PolicyRule[]) => {
  const set = new Set<string>(c.net ? [c.net] : [...((c.me && c.me.networks) || []), ...c.networks, ...rules.map(r => r.network_id)]);
  return [...set].filter(Boolean).sort();
};

// Upsert rule (create, or replace an active rule by id).
export async function upsertPolicyDialog(c: ConsoleApi, nets: string[], existing?: PolicyRule) {
  if (!nets.length) { c.toast('No network in scope', true); return false; }
  const v = await c.prompt({
    title: existing ? `Replace rule ${existing.pattern}` : 'New policy rule', submit: 'Save rule', fields: [
      { key: 'network_id', label: 'Network', type: 'select', value: existing?.network_id || c.net || nets[0], options: nets.map(n => [n, n]) },
      { key: 'scope_type', label: 'Scope', type: 'select', value: existing?.scope_type || 'host', options: [['host', 'Host'], ['role', 'Role'], ['global', 'Global (whole network)']] },
      { key: 'scope_id', label: `Scope ID (host id, or role: ${HOST_ROLES.join(', ')}; empty for global)`, value: existing?.scope_id || '' },
      { key: 'action', label: 'Action', type: 'select', value: existing?.action || 'allow', options: POLICY_ACTIONS.map(a => [a, a]) },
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
export async function tempGrantDialog(c: ConsoleApi, nets: string[]) {
  if (!nets.length) { c.toast('No network in scope', true); return false; }
  const v = await c.prompt({
    title: 'Grant temporary allow', submit: 'Grant', fields: [
      { key: 'network_id', label: 'Network', type: 'select', value: c.net || nets[0], options: nets.map(n => [n, n]) },
      { key: 'host_id', label: 'Host ID', value: '', required: true },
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

export function PoliciesPage() {
  const c = useConsole();
  const { net, params, setParams, canWrite, can, me } = c;
  const { showPolicy } = useDrawers();
  const scopeText = useScopeText();
  const { data, error } = useLoad(async signal => {
    const [d] = await Promise.all([api<{ rules?: PolicyRule[] }>('/api/v1/policies', null, signal), c.ensureHostNames(signal)]);
    const rules = (d.rules || []).filter(r => !net || r.network_id === net);
    let revision: { rev: Revision | null; key_id?: string; net: string } | null = null;
    const revNet = net || (me && (me.networks || []).length === 1 ? (me.networks || [])[0] : '') || (rules[0] && rules[0].network_id) || '';
    if (revNet && c.feature('policy_writes')) {
      try {
        const rv = await api<{ revision?: Revision | null; key_id?: string }>('/api/v1/revisions/latest', { network_id: revNet }, signal);
        revision = { rev: rv.revision || null, key_id: rv.key_id, net: revNet };
      } catch (err) {
        if (err instanceof Error && (err.name === 'AbortError' || err.name === 'AuthError')) throw err;
      }
    }
    return { rules, revision };
  }, [net]);
  const [q, setQ] = useState(params.q || '');
  const action = params.action || '';
  if (error) return <ErrorBox>{'Failed to load: ' + error}</ErrorBox>;
  if (!data) return <Skeleton />;
  const all = data.rules;
  const actions = [...new Set(all.map(r => r.action))].sort();
  const needle = q.trim().toLowerCase();
  const rows = all.filter(r => (!action || r.action === action) && (!needle || [r.pattern, r.scope_type, r.scope_id, scopeText(r), r.reason, r.created_by, r.network_id].join(' ').toLowerCase().includes(needle)));
  const canRevoke = canWrite() && can('policy_admin');
  const nets = policyNets(c, all);
  const revoke = async (r: PolicyRule) => {
    const v = await c.prompt({ title: `Revoke ${r.action} rule`, submit: 'Revoke', fields: [{ key: 'reason', label: 'Reason', type: 'textarea' }], note: `${r.pattern} · ${r.scope_type} ${scopeText(r)} @ ${r.network_id}. ${DESIRED_NOTE}.` });
    if (!v) return;
    const res = await c.policyWrite('DELETE', `/api/v1/policies/${encodeURIComponent(r.id)}?network_id=${encodeURIComponent(r.network_id)}`, { reason: v.reason }, { success: 'Revoked' });
    if (res) c.refresh();
  };
  const rv = data.revision;
  return (
    <div style={{ display: 'grid', gap: '14px' }}>
      {rv ? (
        <div className="card"><div className="card-body rev-card">
          <Badge text={rv.rev ? `Signed Policy Revision #${rv.rev.revision}` : 'No signed revision yet'} cls={rv.rev ? 'b-ok' : 'b-mute'} />
          <Badge text={DESIRED_NOTE} cls="b-info" />
          <span className="muted small">{`network ${rv.net}`}</span>
          {rv.rev ? <span className="muted small">{`issued ${fmtRel(rv.rev.issued_at)} · valid until ${fmtAbs(rv.rev.valid_until)}`}</span> : null}
          <span className="muted small mono">{`ed25519 key ${rv.key_id || ''}`}</span>
          {rv.rev ? <Copyable text={rv.rev.content_sha256 || ''} display={'sha256 ' + String(rv.rev.content_sha256 || '').slice(0, 12) + '…'} /> : null}
        </div></div>
      ) : null}
      <div>
        <div className="toolbar">
          <div className="chips">
            {[['', 'All'] as [string, string], ...actions.map(a => [a, a] as [string, string])].map(([v, l]) => (
              <button key={v || 'all'} className={'chip' + (action === v ? ' active' : '')} onClick={() => setParams({ action: v })}>
                {l}<span className="n">{v ? all.filter(r => r.action === v).length : all.length}</span>
              </button>
            ))}
          </div>
          <span className="spacer" />
          {canWrite() && can('policy_admin') ? <button className="btn btn-sm btn-primary" onClick={async () => { if (await upsertPolicyDialog(c, nets)) c.refresh(); }}>New rule…</button> : null}
          {canWrite() && (can('grant_temp') || can('policy_admin')) ? <button className="btn btn-sm" onClick={async () => { if (await tempGrantDialog(c, nets)) c.refresh(); }}>Temp grant…</button> : null}
          <input type="search" className="search" id="viewSearch" aria-label="Search policies" placeholder="Search pattern, scope, reason…  ( / )" value={q}
            onChange={e => { setQ(e.target.value); setParams({ q: e.target.value.trim() }); }} />
        </div>
        <div className="card">
          <DataTable<PolicyRule>
            id="policies" rows={rows} onRow={showPolicy}
            empty="No policy rules. Approve or grant from the Review Inbox to create desired-policy rules."
            columns={[
              { key: 'action', label: 'Action', sort: r => r.action, render: r => <ActionBadge action={r.action} /> },
              { key: 'pattern', label: 'Match', sort: r => r.pattern, render: r => (
                <div><div className="primary mono trunc" title={r.pattern}>{r.pattern}</div>
                  <div className="secondary">{r.match_type + (r.dst_port ? ` · ${r.l4_proto || 'any'}/${r.dst_port}` : r.l4_proto ? ` · ${r.l4_proto}` : '')}</div></div>
              ) },
              { key: 'scope', label: 'Scope', sort: r => r.scope_type + scopeText(r), render: r => <ScopeCell r={r} /> },
              { key: 'state', label: 'State', render: r => <RuleState r={r} /> },
              { key: 'by', label: 'Created', sort: r => r.created_at, render: r => <div><TimeAgo ts={r.created_at} /><div className="secondary">{r.created_by}</div></div> },
              { key: 'reason', label: 'Reason', render: r => <div className="trunc" title={r.reason}>{r.reason || '—'}</div> },
              { key: 'ops', label: '', render: r => ruleActive(r) && canRevoke ? (
                <span className="row-actions">
                  <button className="btn btn-sm" onClick={async e => { e.stopPropagation(); if (await upsertPolicyDialog(c, nets, r)) c.refresh(); }}>Edit</button>
                  <button className="btn btn-sm btn-danger" onClick={e => { e.stopPropagation(); void revoke(r); }}>Revoke</button>
                </span>
              ) : null },
            ]}
          />
        </div>
      </div>
    </div>
  );
}
