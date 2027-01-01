import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { App } from '../App';
import {
  bucketHostRules, filterAllRules, hostModeBadgeClass, hostModeRank,
  isRuleActive, ruleLayerBadge, ruleScopeAppliesToHost, summarizeAcl,
} from '../lib/acl';
import { parseHash } from '../lib/route';
import type { Host, PolicyRule } from '../types/api';
import { ADMIN, mockApi } from './helpers';

const NOW = Date.parse('2026-12-31T05:00:00Z');
// Far-future so render tests, which use the real clock, keep this temp rule active.
const FUTURE = '2099-01-01T00:00:00Z';
const PAST = '2026-12-30T01:00:00Z';

const HOSTS: Host[] = [
  { id: 'ws-obs', network_id: 'net-a', display_name: 'Dev Laptop', role: 'workstation', mode: 'observe' },
  { id: 'srv-enf', network_id: 'net-a', display_name: 'API Server', role: 'server', mode: 'enforce_whitelist', l7_inspect: 'tls_sni', protected: true },
  { id: 'iot-warn', network_id: 'net-a', display_name: 'Sensor Hub', role: 'iot', mode: 'warn', l7_inspect: 'none' },
];

const RULES: PolicyRule[] = [
  { id: 'r-global-deny', network_id: 'net-a', scope_type: 'global', action: 'deny', match_type: 'suffix_domain', pattern: 'bad.example', l4_proto: 'any', dst_port: 0, enabled: true, reason: 'blocklist' },
  { id: 'r-role-allow', network_id: 'net-a', scope_type: 'role', scope_id: 'server', action: 'allow', match_type: 'exact_domain', pattern: 'pkg.example', l4_proto: 'tcp', dst_port: 443, enabled: true, reason: 'packages' },
  { id: 'r-host-l4', network_id: 'net-a', scope_type: 'host', scope_id: 'srv-enf', action: 'allow', match_type: 'ip_cidr', pattern: '198.51.100.10/32', l4_proto: 'udp', dst_port: 123, enabled: true, reason: 'ntp' },
  { id: 'r-host-temp', network_id: 'net-a', scope_type: 'host', scope_id: 'srv-enf', action: 'allow', match_type: 'exact_domain', pattern: 'temp.example', l4_proto: 'tcp', dst_port: 443, enabled: true, kind: 'temporary', expires_at: FUTURE, reason: 'hotfix' },
  { id: 'r-host-override', network_id: 'net-a', scope_type: 'host', scope_id: 'srv-enf', action: 'override_allow', match_type: 'exact_domain', pattern: 'ok.bad.example', l4_proto: 'tcp', dst_port: 443, enabled: true, reason: 'exception' },
  { id: 'r-other-net', network_id: 'net-b', scope_type: 'global', action: 'allow', match_type: 'exact_domain', pattern: 'other.example', l4_proto: 'tcp', dst_port: 443, enabled: true },
  { id: 'r-expired', network_id: 'net-a', scope_type: 'host', scope_id: 'srv-enf', action: 'allow', match_type: 'exact_domain', pattern: 'old.example', l4_proto: 'tcp', dst_port: 443, enabled: true, expires_at: PAST },
  { id: 'r-revoked', network_id: 'net-a', scope_type: 'host', scope_id: 'ws-obs', action: 'allow', match_type: 'exact_domain', pattern: 'gone.example', l4_proto: 'tcp', dst_port: 443, enabled: true, revoked_at: PAST },
  { id: 'r-log', network_id: 'net-a', scope_type: 'global', action: 'log_only', match_type: 'ip_cidr', pattern: '203.0.113.0/24', l4_proto: 'tcp', dst_port: 80, enabled: true },
];

const routes = (extra: Record<string, unknown> = {}) => ({
  'GET /api/v1/whoami': ADMIN,
  'GET /api/v1/health': { status: 'ok', driver: 'sqlite', version: '0.12.0' },
  'GET /api/v1/hosts': { hosts: HOSTS },
  'GET /api/v1/policies': { rules: RULES },
  'GET /api/v1/gateways': { agents: [{ id: 'gw-1', network_id: 'net-a', desired_revision: 5, installed_revision: 5, acked_revision: 5 }] },
  'GET /api/v1/revisions/latest': { revision: { revision: 5, issued_at: '2026-12-31T04:55:00Z', valid_until: '2027-01-01T04:55:00Z', content_sha256: 'abcdef1234567890' }, key_id: 'k1', mldsa65_key_id: 'm1' },
  'GET /api/v1/reviews': { items: [] },
  ...extra,
});

describe('ACL pure helpers', () => {
  it('mirrors eval.RuleScopeApplies and lifecycle filtering', () => {
    const srv = HOSTS[1];
    expect(isRuleActive(RULES[0], NOW)).toBe(true);
    expect(isRuleActive(RULES[6], NOW)).toBe(false);
    expect(isRuleActive(RULES[7], NOW)).toBe(false);
    expect(ruleScopeAppliesToHost(RULES[0], srv)).toBe(true); // global same net
    expect(ruleScopeAppliesToHost(RULES[1], srv)).toBe(true); // role server
    expect(ruleScopeAppliesToHost(RULES[1], HOSTS[0])).toBe(false); // role mismatch
    expect(ruleScopeAppliesToHost(RULES[5], srv)).toBe(false); // different network
  });

  it('orders host modes, maps L1/L2 badges and summarizes rules', () => {
    expect(hostModeRank('enforce_whitelist')).toBeLessThan(hostModeRank('warn'));
    expect(hostModeRank('warn')).toBeLessThan(hostModeRank('observe'));
    expect(hostModeBadgeClass('enforce_whitelist')).toBe('b-high');
    expect(hostModeBadgeClass('warn')).toBe('b-med');
    expect(hostModeBadgeClass('observe')).toBe('b-mute');

    expect(ruleLayerBadge(RULES[2], HOSTS[1]).text).toBe('L4 CIDR');
    expect(ruleLayerBadge(RULES[1], HOSTS[1]).text).toBe('DNS+SNI');
    expect(ruleLayerBadge(RULES[1], HOSTS[2]).text).toBe('DNS');

    const b = bucketHostRules(RULES, HOSTS[1], NOW);
    expect(b.l4Allows.map(r => r.id)).toEqual(['r-host-l4']);
    expect(b.domainAllows.map(r => r.id)).toEqual(['r-role-allow']);
    expect(b.tempGrants.map(r => r.id)).toEqual(['r-host-temp']);
    expect(b.overrides.map(r => r.id)).toEqual(['r-host-override']);
    expect(b.denies.map(r => r.id)).toEqual(['r-global-deny']);
    expect(b.logOnly.map(r => r.id)).toEqual(['r-log']);

    const s = summarizeAcl(HOSTS, RULES.filter(r => r.network_id === 'net-a'), NOW);
    expect(s.enforcedHosts).toBe(1);
    expect(s.warnHosts).toBe(1);
    expect(s.observeHosts).toBe(1);
    expect(s.activeAllows).toBe(4);
    expect(s.activeTempGrants).toBe(1);
    expect(s.soonestTempExpiry).toBe(FUTURE);
    expect(s.activeDenies).toBe(1);
    expect(s.activeOverrides).toBe(1);

    expect(filterAllRules(RULES, 'active', NOW).every(r => isRuleActive(r, NOW))).toBe(true);
    expect(filterAllRules(RULES, 'inactive', NOW).map(r => r.id)).toEqual(['r-expired', 'r-revoked']);
    expect(filterAllRules(RULES, 'temp', NOW).map(r => r.id)).toEqual(['r-host-temp']);
  });

  it('aliases #/policies to acl route preserving query params', () => {
    expect(parseHash('#/policies?action=deny&q=bad')).toEqual({ name: 'acl', params: { action: 'deny', q: 'bad' } });
    expect(parseHash('#/acl?view=all')).toEqual({ name: 'acl', params: { view: 'all' } });
  });
});

describe('ACL page & Hosts badge fix', () => {
  it('elevates Policies to ACL in nav, renders #/policies alias, summary strip and By Host ordered by enforcement', async () => {
    sessionStorage.setItem('exitward_token', 'tok');
    window.location.hash = '#/policies';
    mockApi(routes());
    render(<App />);

    expect(await screen.findByRole('heading', { level: 1, name: 'ACL' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'ACL' })).toHaveAttribute('aria-current', 'page');

    const summary = await screen.findByTestId('acl-summary');
    expect(within(summary).getByText('Enforced hosts')).toBeInTheDocument();
    expect(within(summary).getByText('Temp grants')).toBeInTheDocument();
    expect(within(summary).getByText('Active denies')).toBeInTheDocument();
    expect(screen.getByText('gateways in sync (1/1)')).toBeInTheDocument();
    expect(screen.getByText('Signed Policy Revision #5')).toBeInTheDocument();
    expect(screen.getByText('ed25519 key k1')).toBeInTheDocument();
    expect(screen.getByText('ml-dsa-65 key m1')).toBeInTheDocument();

    // Shared Global & Role band
    const shared = screen.getByTestId('acl-shared-band');
    expect(within(shared).getByText('bad.example')).toBeInTheDocument();
    expect(within(shared).getByText('pkg.example')).toBeInTheDocument();

    // Host order: enforce_whitelist -> warn -> observe
    const hostCards = [...document.querySelectorAll('[data-acl-host]')].map(el => el.getAttribute('data-acl-host'));
    expect(hostCards).toEqual(['net-a/srv-enf', 'net-a/iot-warn', 'net-a/ws-obs']);

    const srvCard = document.querySelector('[data-acl-host="net-a/srv-enf"]') as HTMLElement;
    expect(within(srvCard).getByText('L1 DNS + L2 SNI')).toBeInTheDocument();
    expect(within(srvCard).getByText('198.51.100.10/32')).toBeInTheDocument();
    expect(within(srvCard).getByText('temp.example')).toBeInTheDocument();
    expect(within(srvCard).getAllByText('DNS+SNI').length).toBeGreaterThan(0);
    expect(within(srvCard).getByText('role: server')).toBeInTheDocument();
    expect(within(srvCard).getAllByText('global').length).toBeGreaterThan(0);

    const iotCard = document.querySelector('[data-acl-host="net-a/iot-warn"]') as HTMLElement;
    expect(within(iotCard).getByText('L1: DNS/L4')).toBeInTheDocument();

    // Footnote links to Triage Rules
    expect(within(document.getElementById('view')!).getByRole('link', { name: 'Triage Rules' })).toHaveAttribute('href', '#/triage');
  });

  it('switches to All Rules defaulting to Active, supports filter chips, and pre-fills host rule creation', async () => {
    sessionStorage.setItem('exitward_token', 'tok');
    window.location.hash = '#/acl';
    const api = mockApi(routes({ 'POST /api/v1/policies': { summary: 'ok' } }));
    render(<App />);
    await screen.findByTestId('acl-by-host');

    // Pre-filled host Allow rule button
    const srvCard = document.querySelector('[data-acl-host="net-a/srv-enf"]') as HTMLElement;
    await userEvent.click(within(srvCard).getByRole('button', { name: '+ Allow rule' }));
    const modal = document.querySelector('.modal:not([hidden])') as HTMLElement;
    expect(modal).toBeTruthy();
    expect(within(modal).getByText('Allow rule for srv-enf')).toBeInTheDocument();
    await userEvent.type(within(modal).getByLabelText(/Pattern/), 'api.example');
    await userEvent.type(within(modal).getByLabelText(/Reason/), 'needed');
    await userEvent.click(within(modal).getByRole('button', { name: 'Save rule' }));
    await waitFor(() => expect(api.find('POST', '/api/v1/policies')).toHaveLength(1));
    expect(api.find('POST', '/api/v1/policies')[0].body).toMatchObject({
      operation: 'upsert_rule',
      network_id: 'net-a',
      rule: { scope_type: 'host', scope_id: 'srv-enf', action: 'allow', pattern: 'api.example' },
    });

    // Switch to All Rules tab -> defaults to Active (expired/revoked hidden)
    await userEvent.click(screen.getByRole('tab', { name: 'All Rules' }));
    const allView = await screen.findByTestId('acl-all-rules');
    expect(within(allView).queryByText('old.example')).toBeNull();
    expect(within(allView).queryByText('gone.example')).toBeNull();
    expect(within(allView).getByText('temp.example')).toBeInTheDocument();

    // Filter to Expired / Revoked
    await userEvent.click(within(allView).getByRole('button', { name: /Expired \/ Revoked/ }));
    expect(await within(allView).findByText('old.example')).toBeInTheDocument();
    expect(within(allView).getByText('gone.example')).toBeInTheDocument();

    // Filter to Temp
    await userEvent.click(within(allView).getByRole('button', { name: /^Temp\d/ }));
    expect(within(allView).getByText('temp.example')).toBeInTheDocument();
    expect(within(allView).queryByText('198.51.100.10/32')).toBeNull();
  });

  it('renders enforce_whitelist badge with b-high on Hosts page', async () => {
    sessionStorage.setItem('exitward_token', 'tok');
    window.location.hash = '#/hosts';
    mockApi(routes());
    render(<App />);
    const badge = await screen.findByText('enforce_whitelist');
    expect(badge).toHaveClass('b-high');
    await act(async () => { window.location.hash = '#/acl'; window.dispatchEvent(new HashChangeEvent('hashchange')); });
    expect(await screen.findByRole('heading', { level: 1, name: 'ACL' })).toBeInTheDocument();
  });
});
