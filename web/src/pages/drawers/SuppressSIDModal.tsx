// "Suppress SID" form: defaults to the narrowest safe scope (host + exact
// domain or IP). Match by exact SID or (Issue #26) a case-insensitive
// signature prefix that also covers a rotating-SID family.
import { useState, type FormEvent } from 'react';
import { Badge } from '../../components/ui';
import { useConsole } from '../../hooks/useConsole';
import { OPEN_STATUSES, SIG_PREFIX_MIN, SUPPRESS_NOTE, SUPPRESS_TTLS } from '../../lib/constants';
import { stripSIDPrefix, type SIDInfo } from '../../lib/review';
import type { Host, ReviewItem } from '../../types/api';

export function SuppressSIDModal({ it, host, info, done }: { it: ReviewItem; host: Host | null | undefined; info: SIDInfo; done: (v: Record<string, unknown> | null) => void }) {
  const { can, hostText, toast } = useConsole();
  const admin = can('policy_admin');
  const isDomain = it.target_type === 'domain';
  const ipDefault = isDomain ? info.ip || '' : it.target;
  const open = OPEN_STATUSES.includes(it.status);
  const [scope, setScope] = useState('host');
  const [target, setTarget] = useState(isDomain ? 'domain_exact' : 'ip');
  const [value, setValue] = useState(isDomain ? it.target : ipDefault);
  const [match, setMatch] = useState('sid');
  const [prefix, setPrefix] = useState(stripSIDPrefix(info.signature || ''));
  const [ttl, setTtl] = useState(String(24 * 3600));
  const [reason, setReason] = useState('');
  const [dismiss, setDismiss] = useState(open);

  const onTarget = (tt: string) => {
    setTarget(tt);
    if (tt === 'any') setValue('');
    else if (tt === 'ip' && (!value || value === it.target) && ipDefault) setValue(ipDefault);
    else if (tt !== 'ip' && isDomain && (!value || value === ipDefault)) setValue(it.target);
  };
  const scopeID = scope === 'host' ? it.host_id : scope === 'role' ? host?.role || '' : it.network_id;
  const byPrefix = match === 'signature_prefix';
  const summary = `${info.source} ${byPrefix ? `prefix "${stripSIDPrefix(prefix)}"` : `SID ${info.sid}`} · ${scope}:${scopeID} · ${target}${value ? ' ' + value : ''}`;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const p = stripSIDPrefix(prefix);
    if (byPrefix && p.length < SIG_PREFIX_MIN) {
      toast(`Signature prefix must be at least ${SIG_PREFIX_MIN} characters (excluding a leading SID:n).`, true);
      return;
    }
    const body: Record<string, unknown> = {
      network_id: it.network_id, source: info.source, match_kind: byPrefix ? 'signature_prefix' : 'sid', match_value: byPrefix ? p : String(info.sid),
      scope_type: scope, scope_id: scopeID,
      target_type: target, target_value: target === 'any' ? '' : value.trim(),
      ttl_sec: Number(ttl), reason: reason.trim(),
    };
    if (dismiss && open) body.dismiss_review_id = it.id;
    done(body);
  };

  const scopes: [string, string][] = [['host', `Host ${hostText(it.network_id, it.host_id)}`]];
  if (admin && host && host.role) scopes.push(['role', `Role ${host.role}`]);
  if (admin) scopes.push(['network', `Network ${it.network_id}`]);
  const targets: [string, string][] = [];
  if (isDomain) targets.push(['domain_exact', 'Exact domain'], ['domain_suffix', 'Domain suffix (whole DNS labels)']);
  targets.push(['ip', 'IP address']);
  if (admin) targets.push(['any', 'Any destination']);

  return (
    <>
      <h3>Suppress SID</h3>
      <form style={{ display: 'grid', gap: '12px' }} onSubmit={submit}>
        <div className="chips">
          <Badge text={info.source} cls="b-info" /><Badge text={'SID ' + info.sid} cls="b-crit" />
          {host && host.protected ? <Badge text="protected host" cls="b-high" /> : null}
        </div>
        <label className="field"><span>Match</span>
          <select aria-label="Match" value={match} onChange={e => setMatch(e.target.value)}>
            <option value="sid">{`SID ${info.sid} (exact)`}</option>
            <option value="signature_prefix">Signature prefix (case-insensitive)</option>
          </select>
        </label>
        {byPrefix ? (
          <label className="field"><span>Signature prefix</span>
            <input type="text" aria-label="Signature prefix" value={prefix} minLength={SIG_PREFIX_MIN} maxLength={512} required
              placeholder="e.g. ET POLICY Example Family (min 4 chars)" onChange={e => setPrefix(e.target.value)} />
            <span className="muted small">{`Literal prefix, at least ${SIG_PREFIX_MIN} characters; a leading "SID:n " is ignored. No regex.`}</span>
          </label>
        ) : null}
        <label className="field"><span>Scope</span>
          <select aria-label="Scope" value={scope} onChange={e => setScope(e.target.value)}>{scopes.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        </label>
        <label className="field"><span>Target</span>
          <select aria-label="Target" value={target} onChange={e => onTarget(e.target.value)}>{targets.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        </label>
        <label className="field"><span>Target value</span>
          <input type="text" aria-label="Target value" value={value} disabled={target === 'any'} required={target !== 'any'} onChange={e => setValue(e.target.value)} />
        </label>
        <label className="field"><span>Duration</span>
          <select aria-label="Duration" value={ttl} onChange={e => setTtl(e.target.value)}>{SUPPRESS_TTLS.map(([v, l]) => <option key={v} value={String(v)}>{l}</option>)}</select>
        </label>
        <label className="field"><span>Reason</span>
          <textarea aria-label="Reason" maxLength={1000} required placeholder="Why is this alert benign for this scope?" value={reason} onChange={e => setReason(e.target.value)} />
        </label>
        <label className="check"><input type="checkbox" checked={dismiss} disabled={!open} onChange={e => setDismiss(e.target.checked)} /> Dismiss this review</label>
        <div className="muted small mono" data-testid="suppress-summary">{summary}</div>
        <div className="muted small">{(admin ? '' : 'Triage tokens may only create host-scoped domain / IP suppressions. ') +
          'Protected hosts, network scope and infra/iot/server roles require two-step confirmation. ' + SUPPRESS_NOTE}</div>
        <div className="actions">
          <button className="btn" type="button" onClick={() => done(null)}>Cancel</button>
          <button className="btn btn-primary" type="submit">Suppress</button>
        </div>
      </form>
    </>
  );
}
