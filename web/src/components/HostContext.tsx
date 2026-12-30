// Structured, advisory host context (summary, os, owner, tags, services,
// expected_egress, triage_guidance). Editable by triage / policy_admin
// tokens; never changes egress policy.
import { useState, type FormEvent, type ReactNode } from 'react';
import { api, hostPath, isAbort } from '../api/client';
import { HOST_CTX_NOTE } from '../lib/constants';
import { fmtRel } from '../lib/format';
import { parsePorts } from '../lib/lists';
import type { Host, HostContext, HostEgress, HostService } from '../types/api';
import { useConsole } from '../hooks/useConsole';
import { Badge, KV, Section, Tag } from './ui';

export const ctxObj = (host: Host | null | undefined): HostContext => (host && host.context && typeof host.context === 'object' ? host.context : {});
export const ctxEmpty = (c: HostContext) => !c.summary && !c.os && !c.owner && !(c.tags || []).length && !(c.services || []).length && !(c.expected_egress || []).length && !c.triage_guidance;
const ctxPorts = (ports?: number[]) => (ports || []).join(',');

export function HostContextView({ host }: { host: Host }) {
  const c = ctxObj(host);
  if (ctxEmpty(c)) return <div className="muted">No structured context documented yet.</div>;
  return (
    <KV rows={[
      !!c.summary && ['Summary', <div style={{ whiteSpace: 'pre-wrap' }}>{c.summary}</div>],
      !!c.os && ['OS', c.os],
      !!c.owner && ['Owner', c.owner],
      (c.tags || []).length > 0 && ['Tags', <div>{(c.tags || []).map(t => <Tag key={t}>{t}</Tag>)}</div>],
      (c.services || []).length > 0 && ['Services', <div style={{ display: 'grid', gap: '4px' }}>{(c.services || []).map((sv, i) => (
        <div key={i}><b>{sv.name}</b>{(sv.ports || []).length ? <span className="mono muted">{' :' + ctxPorts(sv.ports)}</span> : null}
          {sv.description ? <span className="muted">{' — ' + sv.description}</span> : null}</div>
      ))}</div>],
      (c.expected_egress || []).length > 0 && ['Expected egress', <div style={{ display: 'grid', gap: '4px' }}>{(c.expected_egress || []).map((e, i) => (
        <div key={i}><span className="mono">{e.target}</span> <Badge text={e.target_type || 'domain'} />{' '}
          <span className="mono muted">{`${e.proto || 'any'}${(e.ports || []).length ? '/' + ctxPorts(e.ports) : ''}`}</span>
          {e.purpose ? <span className="muted">{' — ' + e.purpose}</span> : null}</div>
      ))}</div>],
      !!c.triage_guidance && ['Triage guidance', <div style={{ whiteSpace: 'pre-wrap' }}>{c.triage_guidance}</div>],
      ['Context version', `${host.context_version || 0}${host.context_updated_by ? ' · ' + host.context_updated_by : ''}${host.context_updated_at ? ' · ' + fmtRel(host.context_updated_at) : ''}`],
    ]} />
  );
}

// Expected-egress target types (canonical); legacy "ip" is shown as raw_ip.
const CTX_TARGET_TYPES = ['domain', 'domain_suffix', 'raw_ip', 'cidr'];
const CTX_PROTOS = ['any', 'tcp', 'udp', 'icmp', 'icmpv6'];
// Never drop an unknown stored value from a select.
const withCur = (values: string[], cur: string) => (values.includes(cur) || !cur ? values : [...values, cur]);

interface SvcRow { id: number; name: string; ports: string; description: string }
interface EgressRow { id: number; target: string; target_type: string; proto: string; ports: string; purpose: string }
let rowSeq = 0;

export interface HostContextBody {
  context: HostContext;
  expected_context_version: number;
  reason: string;
  notes?: string;
}

// Edit modal: resolves the PUT body or null when cancelled. notes is sent
// only when edited, so a context-only save never touches the shared notes
// field (which update_host / the host profile also writes).
export function HostContextModal({ host, done }: { host: Host; done: (v: HostContextBody | null) => void }) {
  const c = ctxObj(host);
  const origNotes = host.notes || '';
  const [f, setF] = useState({
    summary: c.summary || '', os: c.os || '', owner: c.owner || '', tags: (c.tags || []).join(', '),
    guidance: c.triage_guidance || '', notes: origNotes, reason: 'console host context update',
  });
  const [svcs, setSvcs] = useState<SvcRow[]>(() => (c.services || []).slice(0, 32).map(sv => ({ id: ++rowSeq, name: sv.name || '', ports: ctxPorts(sv.ports), description: sv.description || '' })));
  const [egress, setEgress] = useState<EgressRow[]>(() => (c.expected_egress || []).slice(0, 64).map(e => ({
    id: ++rowSeq, target: e.target || '', target_type: e.target_type === 'ip' ? 'raw_ip' : e.target_type || 'domain', proto: e.proto || 'any', ports: ctxPorts(e.ports), purpose: e.purpose || '',
  })));
  const [err, setErr] = useState('');
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF(s => ({ ...s, [k]: e.target.value }));
  const editSvc = (id: number, k: keyof SvcRow, v: string) => setSvcs(rs => rs.map(r => (r.id === id ? { ...r, [k]: v } : r)));
  const editEg = (id: number, k: keyof EgressRow, v: string) => setEgress(rs => rs.map(r => (r.id === id ? { ...r, [k]: v } : r)));

  const submit = (e: FormEvent) => {
    e.preventDefault();
    try {
      const services: HostService[] = svcs
        .map((r, i): HostService | null => (!r.name.trim() && !r.ports.trim() && !r.description.trim() ? null
          : { name: r.name.trim(), ports: parsePorts(r.ports, `service ${i + 1}`), description: r.description.trim() }))
        .filter((x): x is HostService => !!x);
      const expected: HostEgress[] = egress
        .map((r, i): HostEgress | null => (!r.target.trim() && !r.ports.trim() && !r.purpose.trim() ? null
          : { target: r.target.trim(), target_type: r.target_type, proto: r.proto || 'any', ports: parsePorts(r.ports, `expected egress ${i + 1}`), purpose: r.purpose.trim() }))
        .filter((x): x is HostEgress => !!x);
      const context: HostContext = {
        summary: f.summary, os: f.os, owner: f.owner, triage_guidance: f.guidance,
        tags: f.tags.split(',').map(t => t.trim()).filter(Boolean),
        services, expected_egress: expected,
      };
      const body: HostContextBody = { context, expected_context_version: host.context_version || 0, reason: f.reason };
      if (f.notes !== origNotes) body.notes = f.notes;
      done(body);
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex));
    }
  };
  const field = (label: string, el: ReactNode) => <label className="field"><span>{label}</span>{el}</label>;
  const rowStyle = { display: 'flex', gap: '6px', flexWrap: 'wrap' as const, alignItems: 'center' };
  return (
    <>
      <h3>{`Host context: ${host.display_name || host.id}`}</h3>
      <form style={{ display: 'grid', gap: '10px' }} data-ctx-form="1" onSubmit={submit}>
        {field('Summary (role / purpose)', <textarea rows={3} maxLength={500} data-ctx-field="summary" value={f.summary} onChange={set('summary')} />)}
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr)', gap: '10px' }}>
          {field('OS', <input type="text" maxLength={128} data-ctx-field="os" value={f.os} onChange={set('os')} />)}
          {field('Owner', <input type="text" maxLength={128} data-ctx-field="owner" value={f.owner} onChange={set('owner')} />)}
        </div>
        {field('Tags (comma-separated slugs)', <input type="text" maxLength={1600} data-ctx-field="tags" value={f.tags} onChange={set('tags')} />)}
        <div className="field"><span>Services (name, ports, description)</span>
          <div style={{ display: 'grid', gap: '6px' }}>
            <div className="ctx-rows" data-ctx-rows="services" style={{ display: 'grid', gap: '6px' }}>
              {svcs.map(r => (
                <div className="ctx-row" data-ctx-row="services" key={r.id} style={rowStyle}>
                  <input type="text" maxLength={64} placeholder="name" data-ctx-field="name" value={r.name} onChange={e => editSvc(r.id, 'name', e.target.value)} />
                  <input type="text" maxLength={128} placeholder="ports (e.g. 443, 8443)" data-ctx-field="ports" style={{ width: '9em' }} value={r.ports} onChange={e => editSvc(r.id, 'ports', e.target.value)} />
                  <input type="text" maxLength={500} placeholder="description" data-ctx-field="description" style={{ flex: '1' }} value={r.description} onChange={e => editSvc(r.id, 'description', e.target.value)} />
                  <button className="btn btn-sm" type="button" data-ctx-remove="services" onClick={() => setSvcs(rs => rs.filter(x => x.id !== r.id))}>Remove</button>
                </div>
              ))}
            </div>
            <div><button className="btn btn-sm" type="button" data-ctx-add="services" onClick={() => setSvcs(rs => (rs.length >= 32 ? rs : [...rs, { id: ++rowSeq, name: '', ports: '', description: '' }]))}>+ Add</button></div>
          </div>
        </div>
        <div className="field"><span>Expected egress — advisory (target, type, proto, ports, purpose)</span>
          <div style={{ display: 'grid', gap: '6px' }}>
            <div className="ctx-rows" data-ctx-rows="expected_egress" style={{ display: 'grid', gap: '6px' }}>
              {egress.map(r => (
                <div className="ctx-row" data-ctx-row="expected_egress" key={r.id} style={rowStyle}>
                  <input type="text" maxLength={253} placeholder="target" data-ctx-field="target" value={r.target} onChange={e => editEg(r.id, 'target', e.target.value)} />
                  <select className="ctx-target-type" data-ctx-field="target_type" aria-label="Target type" value={r.target_type} onChange={e => editEg(r.id, 'target_type', e.target.value)}>
                    {withCur(CTX_TARGET_TYPES, r.target_type).map(v => <option key={v} value={v}>{v}</option>)}
                  </select>
                  <select className="ctx-proto" data-ctx-field="proto" aria-label="Protocol" value={r.proto} onChange={e => editEg(r.id, 'proto', e.target.value)}>
                    {withCur(CTX_PROTOS, r.proto).map(v => <option key={v} value={v}>{v}</option>)}
                  </select>
                  <input type="text" maxLength={128} placeholder="ports" data-ctx-field="ports" style={{ width: '8em' }} value={r.ports} onChange={e => editEg(r.id, 'ports', e.target.value)} />
                  <input type="text" maxLength={500} placeholder="purpose" data-ctx-field="purpose" style={{ flex: '1' }} value={r.purpose} onChange={e => editEg(r.id, 'purpose', e.target.value)} />
                  <button className="btn btn-sm" type="button" data-ctx-remove="expected_egress" onClick={() => setEgress(rs => rs.filter(x => x.id !== r.id))}>Remove</button>
                </div>
              ))}
            </div>
            <div><button className="btn btn-sm" type="button" data-ctx-add="expected_egress" onClick={() => setEgress(rs => (rs.length >= 64 ? rs : [...rs, { id: ++rowSeq, target: '', target_type: 'domain', proto: 'any', ports: '', purpose: '' }]))}>+ Add</button></div>
          </div>
        </div>
        {field('Triage guidance', <textarea rows={4} maxLength={2000} data-ctx-field="triage_guidance" value={f.guidance} onChange={set('guidance')} />)}
        {field('Notes (legacy free text; saved only when changed)', <textarea rows={3} maxLength={2000} data-ctx-field="notes" value={f.notes} onChange={set('notes')} />)}
        {field('Reason (audited)', <input type="text" maxLength={1000} data-ctx-field="reason" value={f.reason} onChange={set('reason')} />)}
        {err ? <div className="error-box" role="alert">{err}</div> : null}
        <div className="muted small">{HOST_CTX_NOTE + ` Saving requires context version ${host.context_version || 0} to be current.`}</div>
        <div className="actions">
          <button className="btn" type="button" onClick={() => done(null)}>Cancel</button>
          <button className="btn btn-primary" type="submit">Save context</button>
        </div>
      </form>
    </>
  );
}

// Fetches the exact current host record (edits never target a stale list row).
export async function fetchHost(netId: string, hostId: string, signal: AbortSignal | undefined, onError: (e: unknown) => void): Promise<Host | null> {
  try {
    const data = await api<{ host?: Host }>(hostPath(netId, hostId), null, signal);
    return signal && signal.aborted ? null : data.host || null;
  } catch (err) {
    if (isAbort(err)) return null;
    onError(err);
    return null;
  }
}

// Context section for the Host Detail drawer and the Review Detail panel.
export function HostContextSection({ netId, host, signal, onSaved }: { netId: string; host: Host; signal?: AbortSignal; onSaved?: () => void }) {
  const { canWrite, can, openModal, policyWrite, handleError } = useConsole();
  const canEdit = canWrite() && (can('triage') || can('policy_admin'));
  const edit = async () => {
    const cur = await fetchHost(netId, host.id, signal, handleError);
    if (!cur) return;
    const body = await openModal<HostContextBody>(done => <HostContextModal host={cur} done={done} />);
    if (!body || (signal && signal.aborted)) return;
    const res = await policyWrite('PUT', hostPath(netId, host.id) + '/context', { ...body }, { success: 'Host context saved' });
    if (res && onSaved) onSaved();
  };
  return (
    <Section title="Host context">
      <HostContextView host={host} />
      {canEdit ? <div className="action-bar" style={{ marginTop: '10px' }}><button className="btn btn-sm" onClick={() => void edit()}>Edit context…</button></div> : null}
      <div className="muted small" style={{ marginTop: '6px' }}>{HOST_CTX_NOTE}</div>
    </Section>
  );
}
