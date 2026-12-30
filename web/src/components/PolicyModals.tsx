// Confirmation dialogs for policy writes (two-step protected-host flow,
// host merge / delete disclosures, allowlist bootstrap).
import { useState } from 'react';
import { DESIRED_NOTE, SUPPRESS_NOTE, TRIAGE_NOTE } from '../lib/constants';
import { fmtNum, fmtRel } from '../lib/format';
import type { Host, PolicyPreview } from '../types/api';
import { useConsole } from '../hooks/useConsole';
import { Badge, Section } from './ui';

export function ImpactList({ pv }: { pv: PolicyPreview }) {
  const { hostLabel } = useConsole();
  const all = pv.affected_hosts || [];
  const rows = all.slice(0, 25);
  if (!rows.length) return <div className="muted small">No host verdicts change.</div>;
  const net = pv.network_id || '';
  return (
    <div className="impact">
      {rows.map((x, i) => {
        const label = hostLabel(net, x.host_id);
        return (
          <div className="impact-row" key={x.host_id + i}>
            <b title={x.host_id}>{label}</b>
            {label !== x.host_id ? <span className="mono muted">{x.host_id}</span> : null}
            {x.protected ? <Badge text="protected" cls="b-high" /> : null}
            {x.indirect ? <Badge text="indirect" cls="b-mute" /> : null}
            {x.mode_before || x.mode_after ? <span className="mono">{`mode ${x.mode_before || '—'} → ${x.mode_after || '—'}`}</span> : null}
            {x.probe_target ? <span className="mono muted">{x.probe_target}</span> : null}
            {x.verdict_before || x.verdict_after ? <span className="mono">{`${x.verdict_before || '—'} → ${x.verdict_after || '—'}`}</span> : null}
          </div>
        );
      })}
      {all.length > rows.length ? <div className="muted small">{`…and ${all.length - rows.length} more`}</div> : null}
    </div>
  );
}

export const isSuppressionOp = (op?: string) => /signal_suppression|flow_exemption|agent_alert_filter|triage_settings/.test(op || '');

// Two-step protected-host confirmation (HTTP 428 preview). Resolves true to proceed.
export function ConfirmProtected({ pv, done }: { pv: PolicyPreview; done: (v: boolean | null) => void }) {
  const { hostText } = useConsole();
  const [ack, setAck] = useState(false);
  const net = pv.network_id || '';
  const prot = (pv.protected_hosts || []).map(x => hostText(net, x)).join(', ');
  const supp = isSuppressionOp(pv.operation);
  return (
    <>
      <h3>Confirm change affecting protected hosts</h3>
      <div className="warn">{supp
        ? `This ${pv.operation} affects protected scope(s): ${prot}.`
        : `This ${pv.operation} changes the desired policy for protected host(s): ${prot}.`}</div>
      <div>{pv.summary || ''}</div>
      {supp ? null : <Section title="Affected hosts"><ImpactList pv={pv} /></Section>}
      <div className="muted small">
        {`State version ${pv.state_version}. The confirmation is single-use, bound to this exact operation and state, and expires ${pv.confirmation_expires_at ? fmtRel(pv.confirmation_expires_at) : 'soon'}. ${supp ? (/signal_suppression/.test(pv.operation || '') ? SUPPRESS_NOTE : TRIAGE_NOTE) : DESIRED_NOTE + '.'}`}
      </div>
      <label className="check"><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} /> I understand this affects protected hosts</label>
      <div className="actions">
        <button className="btn" onClick={() => done(false)}>Cancel</button>
        <button className="btn btn-primary" disabled={!ack} onClick={() => done(true)}>Confirm change</button>
      </div>
    </>
  );
}

// Merge disclosure: shows what moves (incl. host-scoped rules) before apply.
export function ConfirmMerge({ pv, source, target, done }: { pv: PolicyPreview; source: string; target: string; done: (v: boolean | null) => void }) {
  const { hostText } = useConsole();
  const net = pv.network_id || '';
  const moved = pv.moved_rules || 0;
  return (
    <>
      <h3>{`Merge ${hostText(net, source)} into ${hostText(net, target)}?`}</h3>
      {moved
        ? <div className="warn">{`${moved} active host-scoped rule(s) will move onto ${hostText(net, target)}.`}</div>
        : <div className="muted">No host-scoped rules move.</div>}
      {(pv.protected_hosts || []).length
        ? <div className="warn">{`Protected target: ${(pv.protected_hosts || []).map(x => hostText(net, x)).join(', ')} — a second confirmation follows.`}</div>
        : null}
      <div>{pv.summary || ''}</div>
      <Section title="Affected hosts"><ImpactList pv={pv} /></Section>
      <div className="muted small">Moves address bindings, baselines, reviews, flows, DNS and signals to the target, then deletes this host. Audited; cannot be undone.</div>
      <div className="actions">
        <button className="btn" onClick={() => done(false)}>Cancel</button>
        <button className="btn btn-primary" onClick={() => done(true)}>Merge</button>
      </div>
    </>
  );
}

// delete_host disclosure: exact impact counts + typed confirmation of the id.
export const DELETE_IMPACT_ROWS: [string, string][] = [
  ['total_bindings', 'Address bindings'], ['open_bindings', '…of which open'], ['mac_aliases', 'MAC aliases'],
  ['cidr_bindings', 'CIDR bindings'], ['baselines', 'Baselines'], ['total_reviews', 'Reviews'], ['open_reviews', '…of which open'],
  ['flows', 'Flows'], ['dns_observations', 'DNS observations'], ['external_signals', 'External signals'], ['merge_tombstones', 'Merge tombstones'],
];
export function ConfirmDeleteHost({ pv, host, done }: { pv: PolicyPreview; host: Host; done: (v: boolean | null) => void }) {
  const [typed, setTyped] = useState('');
  const im = pv.delete_impact || {};
  return (
    <>
      <h3>{`Delete host ${host.id}?`}</h3>
      <div className="warn">This permanently deletes the host and every row it owns. It cannot be undone.</div>
      {host.protected ? <div className="warn">This host is protected.</div> : null}
      <div className="impact delete-impact">
        {DELETE_IMPACT_ROWS.map(([k, label]) => (
          <div className="impact-row" data-k={k} key={k}><b>{fmtNum(im[k] || 0)}</b>{' ' + label}</div>
        ))}
      </div>
      <div className="muted small">{`State version ${pv.state_version}. The confirmation is single-use and expires ${pv.confirmation_expires_at ? fmtRel(pv.confirmation_expires_at) : 'soon'}. A host still listed in server.yaml static_hosts is re-seeded on the next server start; a device that is still active reappears as a new observed host.`}</div>
      <label className="field"><span>{`Type ${host.id} to confirm`}</span>
        <input type="text" placeholder={host.id} aria-label="Type the host id to confirm" value={typed} onChange={e => setTyped(e.target.value)} />
      </label>
      <div className="actions">
        <button className="btn" onClick={() => done(false)}>Cancel</button>
        <button className="btn btn-danger" disabled={typed.trim() !== host.id} onClick={() => done(true)}>Delete host permanently</button>
      </div>
    </>
  );
}

export function ConfirmBootstrap({ pv, hostId, protectedHost, done }: { pv: PolicyPreview; hostId: string; protectedHost: boolean; done: (v: boolean | null) => void }) {
  const [ack, setAck] = useState(false);
  const candidates = pv.candidates || [];
  const rawIP = candidates.some(c => c.rule?.match_type === 'ip_cidr');
  return (
    <>
      <h3>{`Confirm allowlist bootstrap for ${hostId}`}</h3>
      <div className="warn">{`${candidates.length} candidate allow rule${candidates.length === 1 ? '' : 's'} for host ${hostId}. ${protectedHost ? 'This host is protected. ' : ''}${rawIP ? 'Raw IP destinations are included. ' : ''}These rules will enter the desired policy.`}</div>
      <div className="bootstrap-table-wrap"><table className="bootstrap-table">
        <thead><tr><th>Candidate key</th><th>Match</th></tr></thead>
        <tbody>{candidates.map(c => <tr key={c.key}><td className="mono small">{c.key}</td><td>{c.rule?.match_type || '—'}</td></tr>)}</tbody>
      </table></div>
      <div className="muted small">{`Confirmation expires ${pv.confirmation_expires_at ? fmtRel(pv.confirmation_expires_at) : 'soon'}.`}</div>
      <label className="check"><input type="checkbox" checked={ack} onChange={e => setAck(e.target.checked)} /> I understand these allow rules</label>
      <div className="actions">
        <button className="btn" onClick={() => done(false)}>Cancel</button>
        <button className="btn btn-primary" disabled={!ack} onClick={() => done(true)}>Confirm change</button>
      </div>
    </>
  );
}
