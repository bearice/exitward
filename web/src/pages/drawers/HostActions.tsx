// Host Detail write controls: posture (mode / protected / autonomy / L7 inspect),
// inventory (edit profile, bindings, merge, delete) and allowlist bootstrap.
import { useState } from 'react';
import { api, apiWrite, ApiError, hostPath, newKey } from '../../api/client';
import { fetchHost } from '../../components/HostContext';
import { ConfirmBootstrap, ConfirmDeleteHost, ConfirmMerge } from '../../components/PolicyModals';
import { Badge, Section } from '../../components/ui';
import { useConsole, type ConsoleApi } from '../../hooks/useConsole';
import { DESIRED_NOTE, HOST_AUTONOMY, HOST_L7_INSPECT, HOST_MODES, HOST_ROLES, PAGE_MAX } from '../../lib/constants';
import { sameList, splitList } from '../../lib/lists';
import type { BootstrapResult, Host, PolicyPreview, WriteResult } from '../../types/api';

// Auto-created inventory hosts (unknown-<ip> / mac-<hex>) can be claimed
// (renamed / re-roled / annotated) or merged into another host.
export const isObservedHost = (id: string) => /^(unknown|mac)-/.test(id || '');

export function PostureControl({ netId, host }: { netId: string; host: Host }) {
  const { can, canWrite, policyWrite, refresh, refreshMeta, closeDrawer } = useConsole();
  const [mode, setMode] = useState(host.mode || 'observe');
  const [prot, setProt] = useState(!!host.protected);
  const [autonomy, setAutonomy] = useState(host.agent_autonomy || '');
  const [l7, setL7] = useState(host.l7_inspect || '');
  if (!can('mode_admin') || !canWrite() || !host.id) return null;
  const modes = HOST_MODES.includes(mode) ? HOST_MODES : [...HOST_MODES, mode];
  const apply = async () => {
    const body: Record<string, unknown> = { mode, protected: prot, reason: 'console host posture change' };
    if (autonomy && autonomy !== (host.agent_autonomy || '')) body.agent_autonomy = autonomy;
    if (l7 !== (host.l7_inspect || '')) body.l7_inspect = l7;
    const res = await policyWrite('POST', `${hostPath(netId, host.id)}/mode`, body, { success: 'Host posture updated' });
    if (res) { refreshMeta(); refresh(); closeDrawer(); }
  };
  return (
    <Section title="Posture">
      <div className="action-bar">
        <select aria-label="Mode" value={mode} onChange={e => setMode(e.target.value)}>{modes.map(m => <option key={m} value={m}>{m}</option>)}</select>
        <label className="check"><input type="checkbox" aria-label="Protected" checked={prot} onChange={e => setProt(e.target.checked)} /> protected</label>
        <select aria-label="Agent autonomy" title="Agent autonomy" value={autonomy} onChange={e => setAutonomy(e.target.value)}>
          {!autonomy ? <option value="">autonomy: unchanged</option> : null}
          {HOST_AUTONOMY.map(a => <option key={a} value={a}>{'autonomy: ' + a}</option>)}
        </select>
        <select aria-label="L7 Inspect" title="L7 inspection (TPROXY) for enforce_whitelist" value={l7} onChange={e => setL7(e.target.value)}>
          {HOST_L7_INSPECT.map(([v, label]) => <option key={v} value={v}>{'L7 inspect: ' + label}</option>)}
        </select>
        <button className="btn btn-sm btn-primary" onClick={() => void apply()}>Apply</button>
      </div>
      <div className="muted small" style={{ marginTop: '8px' }}>{DESIRED_NOTE}</div>
    </Section>
  );
}

const conflictHint = (err: unknown) => {
  const code = err instanceof ApiError ? err.code : '';
  return code === 'host_in_use' ? ' — revoke or disable them first'
    : code === 'stale_host' || code === 'state_conflict' || code === 'confirmation_invalid' ? ' — reload and retry' : '';
};

// Delete Host: preview exact impact (409 when active host-scoped rules /
// suppressions / exemptions remain), typed confirmation, then DELETE with
// the single-use token and refresh Inventory.
export async function deleteHostFlow(c: ConsoleApi, netId: string, hostId: string, signal?: AbortSignal): Promise<WriteResult | null> {
  const cur = await fetchHost(netId, hostId, signal, c.handleError);
  if (!cur) return null;
  const reason = 'console host delete';
  let pv: PolicyPreview;
  try {
    pv = await apiWrite<PolicyPreview>('POST', '/api/v1/policies/preview', {
      operation: 'delete_host', network_id: netId, delete: { host_id: cur.id, expected_updated_at: cur.updated_at }, reason,
    });
  } catch (err) {
    if (err instanceof ApiError) c.toast(err.message + conflictHint(err), true); else c.handleError(err);
    return null;
  }
  if ((signal && signal.aborted) || !(await c.openModal<boolean>(done => <ConfirmDeleteHost pv={pv} host={cur} done={done} />))) return null;
  try {
    const res = await apiWrite<WriteResult>('DELETE', hostPath(netId, cur.id),
      { expected_updated_at: cur.updated_at, reason, confirmation_token: pv.confirmation_token }, newKey());
    c.toast(res && res.summary ? `Host deleted: ${res.summary}` : 'Host deleted');
    c.refreshMeta();
    c.closeDrawer();
    c.refresh();
    return res || {};
  } catch (err) {
    if (err instanceof ApiError) c.toast(err.message + conflictHint(err), true); else c.handleError(err);
    return null;
  }
}

// Every host (static_hosts-seeded or observed) is DB-managed: edit its
// profile and operator-managed IP / MAC / CIDR bindings; observed
// unknown-* / mac-* hosts can additionally be merged into another host.
export function InventoryControl({ netId, host, signal }: { netId: string; host: Host; signal?: AbortSignal }) {
  const c = useConsole();
  const { can, canWrite, prompt, policyWrite, refresh, refreshMeta, closeDrawer, toast, handleError, recordHosts, hostText, openModal } = c;
  if (!can('mode_admin') || !canWrite()) return null;
  const base = hostPath(netId, host.id);
  const aborted = () => !!(signal && signal.aborted);

  const edit = async () => {
    const cur = await fetchHost(netId, host.id, signal, handleError);
    if (!cur) return;
    const v = await prompt({
      title: `Edit host ${cur.id}`, submit: 'Save', fields: [
        { key: 'display_name', label: 'Display name', value: cur.display_name || '', required: true, max: 128 },
        { key: 'role', label: 'Role', type: 'select', value: cur.role || 'unknown', options: HOST_ROLES.map(r => [r, r]) },
        { key: 'protected', label: 'Protected (changes require two-step confirmation)', type: 'checkbox', value: !!cur.protected },
        { key: 'notes', label: 'Notes', value: cur.notes || '' },
      ], note: 'Operator edits are never overwritten by static_hosts seeding or DHCP lease hostnames.',
    });
    if (!v || aborted()) return;
    const body: Record<string, unknown> = { expected_updated_at: cur.updated_at, reason: 'console host edit' };
    const dn = String(v.display_name), notes = String(v.notes);
    if (dn.trim() !== (cur.display_name || '')) body.display_name = dn;
    if (v.role !== (cur.role || 'unknown')) body.role = v.role;
    if (v.protected !== !!cur.protected) body.protected = v.protected;
    if (notes.trim() !== (cur.notes || '')) body.notes = notes;
    // Saving without edits still pins the current name as operator-owned.
    if (!('display_name' in body || 'role' in body || 'notes' in body || 'protected' in body)) body.display_name = cur.display_name || cur.id;
    const res = await policyWrite('POST', base + '/profile', body, { success: 'Host updated' });
    if (res) { refresh(); closeDrawer(); }
  };

  const bindings = async () => {
    const cur = await fetchHost(netId, host.id, signal, handleError);
    if (!cur) return;
    const curIPs = cur.static_ips || [], curMACs = cur.macs || [], curCIDRs = cur.cidrs || [];
    const v = await prompt({
      title: `Bindings of ${cur.id}`, submit: 'Save', fields: [
        { key: 'ips', label: 'Static IPs', type: 'textarea', rows: 3, value: curIPs.join('\n'), max: 20000, placeholder: '192.0.2.10 2001:db8::10' },
        { key: 'macs', label: 'MACs', type: 'textarea', rows: 2, value: curMACs.join('\n'), max: 20000, placeholder: '02:00:5e:00:00:10' },
        { key: 'cidrs', label: 'CIDR-mapped prefixes (every address inside belongs to this host)', type: 'textarea', rows: 2, value: curCIDRs.join('\n'), max: 20000, placeholder: '198.51.100.0/24' },
        { key: 'reason', label: 'Reason', value: 'console bindings change' },
      ], note: 'Separate entries with spaces, commas or new lines. Addresses owned by another host are rejected (merge it instead). Applies to the next ingest batch.',
    });
    if (!v || aborted()) return;
    const body: Record<string, unknown> = { expected_updated_at: cur.updated_at, reason: v.reason };
    const ips = splitList(v.ips), macs = splitList(v.macs), cidrs = splitList(v.cidrs);
    if (!sameList(ips, curIPs)) body.ips = ips;
    if (!sameList(macs, curMACs)) body.macs = macs;
    if (!sameList(cidrs, curCIDRs)) body.cidrs = cidrs;
    if (!('ips' in body || 'macs' in body || 'cidrs' in body)) { toast('No binding changes'); return; }
    const res = await policyWrite('PUT', base + '/bindings', body, { success: 'Bindings updated' });
    if (res) { refresh(); closeDrawer(); }
  };

  const merge = async () => {
    const cur = await fetchHost(netId, host.id, signal, handleError);
    if (!cur) return;
    let hosts: Host[] = [];
    try {
      const all = (await api<{ hosts?: Host[] }>('/api/v1/hosts', { network_id: netId, limit: PAGE_MAX }, signal)).hosts || [];
      recordHosts(all);
      hosts = all.filter(x => x.network_id === netId && x.id !== cur.id)
        .sort((a, b) => Number(isObservedHost(a.id)) - Number(isObservedHost(b.id)) || a.id.localeCompare(b.id));
    } catch (err) { handleError(err); return; }
    if (aborted()) return;
    if (!hosts.length) { toast('No other hosts in this network', true); return; }
    const v = await prompt({
      title: `Merge ${hostText(netId, cur.id)} into…`, submit: 'Preview', fields: [
        { key: 'target_host_id', label: 'Target host', type: 'select', value: hosts[0].id,
          options: hosts.map(x => [x.id, (x.display_name && x.display_name !== x.id ? `${x.display_name} (${x.id})` : x.id) + (x.protected ? ' [protected]' : '')]) },
        { key: 'reason', label: 'Reason', value: 'console host merge' },
      ],
    });
    if (!v || aborted()) return;
    let pv: PolicyPreview;
    try {
      pv = await apiWrite<PolicyPreview>('POST', '/api/v1/policies/preview', { operation: 'merge_host', network_id: netId, merge: { source_host_id: cur.id, target_host_id: v.target_host_id } });
    } catch (err) { handleError(err); return; }
    const target = String(v.target_host_id);
    if (aborted() || !(await openModal<boolean>(done => <ConfirmMerge pv={pv} source={cur.id} target={target} done={done} />))) return;
    const res = await policyWrite('POST', base + '/merge', v, { success: 'Host merged' });
    if (res) { refreshMeta(); refresh(); closeDrawer(); }
  };

  return (
    <Section title="Inventory">
      <div className="action-bar">
        <button className="btn btn-sm" onClick={() => void edit()}>Edit host…</button>
        <button className="btn btn-sm" onClick={() => void bindings()}>Manage bindings…</button>
        {isObservedHost(host.id) ? <button className="btn btn-sm" onClick={() => void merge()}>Merge into…</button> : null}
        <button className="btn btn-sm btn-danger" onClick={() => void deleteHostFlow(c, netId, host.id, signal)}>Delete host…</button>
      </div>
    </Section>
  );
}

// Bootstrap Allowlist: dry-run candidates → operator selection → dry-run of
// the exact selection → commit bound to state version + candidate digest
// (two-step confirmation for protected hosts / raw IPs).
function BootstrapModal({ netId, hostId, protectedHost, preview, done }: { netId: string; hostId: string; protectedHost: boolean; preview: BootstrapResult; done: (v: boolean | null) => void }) {
  const c = useConsole();
  const candidates = preview.candidates || [];
  const [selected, setSelected] = useState(() => new Set(candidates.map(x => x.key)));
  const [busy, setBusy] = useState(false);
  const path = hostPath(netId, hostId) + '/bootstrap-allowlist';
  const base = { reason: 'console baseline bootstrap' };
  const toggle = (k: string, on: boolean) => setSelected(s => { const n = new Set(s); if (on) n.add(k); else n.delete(k); return n; });
  const commit = async () => {
    const onlyKeys = [...selected].sort();
    if (!onlyKeys.length) { c.toast('Select at least one candidate'); return; }
    setBusy(true);
    try {
      const body = { ...base, only_keys: onlyKeys, dry_run: true };
      const chosen = await apiWrite<BootstrapResult>('POST', path, body);
      const write = { ...body, dry_run: false, expected_state_version: chosen.state_version, expected_candidate_digest: chosen.candidate_digest };
      const key = newKey();
      let result: WriteResult;
      try {
        result = await apiWrite<WriteResult>('POST', path, write, key);
      } catch (err) {
        if (!(err instanceof ApiError) || err.status !== 428 || !err.data.preview) throw err;
        const conf = err.data.preview as PolicyPreview;
        if (!(await c.openModal<boolean>(d => <ConfirmBootstrap pv={conf} hostId={hostId} protectedHost={protectedHost} done={d} />))) { done(false); return; }
        result = await apiWrite<WriteResult>('POST', path, { ...write, confirmation_token: conf.confirmation_token }, key);
      }
      c.toast((result && result.summary) || 'Allowlist created');
      done(true);
      c.refreshMeta();
      c.refresh();
      c.closeDrawer();
    } catch (err) {
      c.handleError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <h3>{`Bootstrap Allowlist for ${hostId}`}</h3>
      <div className="muted small">Candidate rules from observed baselines. Select destinations to allow before committing one signed revision.</div>
      <div className="bootstrap-table-wrap"><table className="bootstrap-table">
        <thead><tr><th>Use</th><th>Baseline key</th><th>Match</th></tr></thead>
        <tbody>{candidates.map(x => (
          <tr key={x.key}>
            <td><input type="checkbox" aria-label={'Include ' + x.key} checked={selected.has(x.key)} onChange={e => toggle(x.key, e.target.checked)} /></td>
            <td className="mono small">{x.key}</td><td>{x.rule.match_type}</td>
          </tr>
        ))}</tbody>
      </table></div>
      <div className="chips">{Object.entries(preview.skipped || {}).filter(([, n]) => n).map(([name, n]) => <Badge key={name} text={`${name.replaceAll('_', ' ')}: ${n}`} cls="b-med" />)}</div>
      <div className="actions">
        <button className="btn" onClick={() => done(null)}>Cancel</button>
        <button className="btn btn-primary" disabled={busy} onClick={() => void commit()}>Create selected allow rules</button>
      </div>
    </>
  );
}

export async function bootstrapAllowlist(c: ConsoleApi, netId: string, hostId: string, protectedHost = false) {
  let preview: BootstrapResult;
  try {
    preview = await apiWrite<BootstrapResult>('POST', hostPath(netId, hostId) + '/bootstrap-allowlist', { reason: 'console baseline bootstrap', dry_run: true });
  } catch (err) { c.handleError(err); return; }
  await c.openModal<boolean>(done => <BootstrapModal netId={netId} hostId={hostId} protectedHost={protectedHost} preview={preview} done={done} />);
}

export function BootstrapControl({ netId, host }: { netId: string; host: Host }) {
  const c = useConsole();
  if (!c.can('policy_admin') || !c.canWrite()) return null;
  return (
    <Section title="Allowlist">
      <div className="action-bar"><button className="btn btn-sm" onClick={() => void bootstrapAllowlist(c, netId, host.id, !!host.protected)}>Bootstrap Allowlist…</button></div>
    </Section>
  );
}
