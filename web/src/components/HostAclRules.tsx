// Shared effective-rule breakdown for a single host (used by both the ACL
// By-Host view and the HostDrawer ACL tab).
import type { Host, PolicyRule } from '../types/api';
import { bucketHostRules, ruleLayerBadge, rulePortText, scopeProvenance } from '../lib/acl';
import { fmtRel } from '../lib/format';
import { ActionBadge, Badge, EmptyState, Tag } from './ui';

export interface HostAclRulesProps {
  rules: PolicyRule[];
  host: Pick<Host, 'id' | 'network_id' | 'role' | 'l7_inspect'>;
  canEdit?: boolean;
  onSelect: (r: PolicyRule) => void;
  onEdit?: (r: PolicyRule) => void;
  onRevoke?: (r: PolicyRule) => void;
  emptyMessage?: string;
}

export function HostAclRules({ rules, host, canEdit, onSelect, onEdit, onRevoke, emptyMessage = 'No active allow or deny rules apply to this host.' }: HostAclRulesProps) {
  const b = bucketHostRules(rules, host);
  if (!b.allActive.length) return <EmptyState message={emptyMessage} />;

  const renderRow = (r: PolicyRule, showExpiry = false) => {
    const layer = ruleLayerBadge(r, host);
    const prov = scopeProvenance(r);
    return (
      <div className="acl-rule-row" key={r.id} role="button" tabIndex={0} onClick={() => onSelect(r)}
        onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(r); } }}>
        <ActionBadge action={r.action} />
        <Badge text={layer.text} cls={layer.cls} />
        <span className="acl-rule-pattern mono">{r.pattern}</span>
        <Tag>{rulePortText(r)}</Tag>
        <Badge text={prov} cls={r.scope_type === 'host' ? 'b-info' : 'b-mute'} title={`Scope: ${r.scope_type}${r.scope_id ? ' ' + r.scope_id : ''}`} />
        {showExpiry && r.expires_at ? <Badge text={'expires ' + fmtRel(r.expires_at)} cls="b-med" /> : null}
        {r.reason ? <span className="muted small trunc" title={r.reason}>{r.reason}</span> : null}
        <span className="spacer" />
        {canEdit && onEdit ? (
          <button className="btn btn-sm" onClick={e => { e.stopPropagation(); onEdit(r); }}>Edit</button>
        ) : null}
        {canEdit && onRevoke ? (
          <button className="btn btn-sm btn-danger" onClick={e => { e.stopPropagation(); onRevoke(r); }}>Revoke</button>
        ) : null}
      </div>
    );
  };

  const group = (title: string, items: PolicyRule[], key: string, showExpiry = false) => items.length ? (
    <div className="acl-group" data-acl-group={key}>
      <div className="acl-group-title">{`${title} (${items.length})`}</div>
      {items.map(r => renderRow(r, showExpiry))}
    </div>
  ) : null;

  return (
    <div style={{ display: 'grid', gap: '10px' }}>
      {group('L4 / IP CIDR allows', b.l4Allows, 'l4')}
      {group('Domain allows', b.domainAllows, 'domain')}
      {group('Active temporary grants', b.tempGrants, 'temp', true)}
      {group('Override allows', b.overrides, 'override', true)}
      {group('Active denies', b.denies, 'deny', true)}
      {group('Log only', b.logOnly, 'log_only', true)}
    </div>
  );
}
