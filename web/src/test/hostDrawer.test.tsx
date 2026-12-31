import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect } from 'react';
import { describe, expect, it } from 'vitest';
import { useConsole } from '../hooks/useConsole';
import { HostDrawer } from '../pages/drawers/HostDrawer';
import type { Host } from '../types/api';
import { mockApi, renderConsole, status } from './helpers';

const HOST: Host = {
  id: 'ws-1', network_id: 'net-a', display_name: 'Build Box', role: 'workstation', mode: 'observe', updated_at: '2026-12-30T08:00:00Z',
  context_version: 3, notes: 'old note',
  context: { summary: 'CI runner', triage_guidance: 'Expect package mirrors only.', os: 'Linux', tags: ['ci'], services: [{ name: 'ssh', ports: [22], description: 'admin' }] },
};
const BASE = 'GET /api/v1/hosts/net-a/ws-1';

function Open() {
  const { openDrawer } = useConsole();
  useEffect(() => { openDrawer(<HostDrawer netId="net-a" hostId="ws-1" />); }, [openDrawer]);
  return null;
}
const topModal = () => document.querySelector('.modal:not([hidden])') as HTMLElement;
const open = (routes: Record<string, unknown> = {}, host: Host = HOST) => {
  const api = mockApi({
    [BASE]: { host }, [BASE + '/baselines']: { baselines: [] },
    'GET /api/v1/hosts': { hosts: [host] }, 'GET /api/v1/gateways': { agents: [] },
    'GET /api/v1/policies': { rules: [] },
    ...routes,
  });
  renderConsole(<Open />);
  return api;
};

describe('Host Detail drawer', () => {
  it('leads with the at-a-glance card, then the structured context', async () => {
    open();
    const drawer = await screen.findByTestId('host-drawer');
    const glance = drawer.querySelector('[data-host="glance"]')!;
    expect(drawer.firstElementChild).toBe(glance);
    expect(glance).toHaveTextContent('CI runner');
    expect(glance).toHaveTextContent('Expect package mirrors only.');
    expect(screen.getByRole('heading', { level: 2, name: 'Build Box' })).toBeInTheDocument();
    for (const t of ['ACL', 'Baselines', 'Reviews', 'Recent flows', 'Signals']) expect(screen.getByRole('tab', { name: t })).toBeInTheDocument();
  });

  it('omits the glance card when neither summary nor guidance is documented', async () => {
    open({}, { ...HOST, context: { os: 'Linux' } });
    const drawer = await screen.findByTestId('host-drawer');
    expect(drawer.querySelector('[data-host="glance"]')).toBeNull();
  });

  it('context editor PUTs structured context with the expected version; notes only when changed', async () => {
    const api = open({ 'PUT /api/v1/hosts/net-a/ws-1/context': { summary: 'ok' } });
    await userEvent.click(await screen.findByRole('button', { name: 'Edit context…' }));
    const m = topModal();
    const owner = within(m).getByLabelText('Owner');
    await userEvent.type(owner, 'platform');
    await userEvent.click(within(m).getAllByRole('button', { name: '+ Add' })[1]);
    const row = m.querySelector('[data-ctx-row="expected_egress"]')!;
    await userEvent.type(row.querySelector('[data-ctx-field="target"]')!, 'mirror.example');
    await userEvent.type(row.querySelector('[data-ctx-field="ports"]')!, '443, 80');
    await userEvent.selectOptions(within(row as HTMLElement).getByLabelText('Protocol'), 'tcp');
    await userEvent.click(within(m).getByRole('button', { name: 'Save context' }));
    await waitFor(() => expect(api.find('PUT', '/api/v1/hosts/net-a/ws-1/context')).toHaveLength(1));
    const call = api.find('PUT', '/api/v1/hosts/net-a/ws-1/context')[0];
    expect(call.body).toMatchObject({
      expected_context_version: 3, reason: 'console host context update',
      context: {
        summary: 'CI runner', os: 'Linux', owner: 'platform', tags: ['ci'], triage_guidance: 'Expect package mirrors only.',
        services: [{ name: 'ssh', ports: [22], description: 'admin' }],
        expected_egress: [{ target: 'mirror.example', target_type: 'domain', proto: 'tcp', ports: [443, 80], purpose: '' }],
      },
    });
    expect(call.body).not.toHaveProperty('notes');
    expect(call.headers['Idempotency-Key']).toBeTruthy();
  });

  it('context editor rejects invalid ports without writing', async () => {
    const api = open();
    await userEvent.click(await screen.findByRole('button', { name: 'Edit context…' }));
    const m = topModal();
    const svc = m.querySelector('[data-ctx-row="services"] [data-ctx-field="ports"]') as HTMLInputElement;
    await userEvent.clear(svc);
    await userEvent.type(svc, '70000');
    await userEvent.click(within(m).getByRole('button', { name: 'Save context' }));
    expect(await within(m).findByRole('alert')).toBeInTheDocument();
    expect(api.find('PUT', '/api/v1/hosts/net-a/ws-1/context')).toHaveLength(0);
  });

  it('Delete host: preview impact, typed confirmation, DELETE with the single-use token', async () => {
    const api = open({
      'POST /api/v1/policies/preview': { operation: 'delete_host', network_id: 'net-a', state_version: 7, confirmation_token: 'del-tok', delete_impact: { baselines: 12, total_reviews: 4, open_reviews: 1 } },
      'DELETE /api/v1/hosts/net-a/ws-1': { summary: 'deleted ws-1' },
    });
    await userEvent.click(await screen.findByRole('button', { name: 'Delete host…' }));
    expect(await screen.findByText('Delete host ws-1?')).toBeInTheDocument();
    expect(api.find('POST', '/api/v1/policies/preview')[0].body).toMatchObject({ operation: 'delete_host', network_id: 'net-a', delete: { host_id: 'ws-1', expected_updated_at: HOST.updated_at } });
    const m = topModal();
    expect(m.querySelector('[data-k="baselines"]')).toHaveTextContent('12 Baselines');
    const go = within(m).getByRole('button', { name: 'Delete host permanently' });
    expect(go).toBeDisabled();
    await userEvent.type(within(m).getByLabelText('Type the host id to confirm'), 'ws-');
    expect(go).toBeDisabled();
    await userEvent.type(within(m).getByLabelText('Type the host id to confirm'), '1');
    expect(go).toBeEnabled();
    await userEvent.click(go);
    await waitFor(() => expect(api.find('DELETE', '/api/v1/hosts/net-a/ws-1')).toHaveLength(1));
    const del = api.find('DELETE', '/api/v1/hosts/net-a/ws-1')[0];
    expect(del.body).toEqual({ expected_updated_at: HOST.updated_at, reason: 'console host delete', confirmation_token: 'del-tok' });
    expect(del.headers['Idempotency-Key']).toBeTruthy();
    await waitFor(() => expect(screen.queryByTestId('host-drawer')).toBeNull());
  });

  it('Delete host surfaces a 409 host_in_use conflict without deleting', async () => {
    const api = open({ 'POST /api/v1/policies/preview': status(409, { error: 'host has active rules', code: 'host_in_use' }) });
    await userEvent.click(await screen.findByRole('button', { name: 'Delete host…' }));
    expect(await screen.findByText(/revoke or disable them first/)).toBeInTheDocument();
    expect(api.find('DELETE', '/api/v1/hosts/net-a/ws-1')).toHaveLength(0);
  });

  it('Bootstrap Allowlist: dry-run, operator selection, exact-selection dry-run, then commit with 428 confirmation', async () => {
    const path = '/api/v1/hosts/net-a/ws-1/bootstrap-allowlist';
    const api = open({
      ['POST ' + path]: (c: { body: Record<string, unknown> | null }) => {
        const b = c.body || {};
        if (b.dry_run && !b.only_keys) return { state_version: 5, candidate_digest: 'all', candidates: [
          { key: 'domain:a.example:tcp:443', rule: { match_type: 'exact_domain' } },
          { key: 'ip:198.51.100.7:udp:53', rule: { match_type: 'ip_cidr' } },
        ], skipped: { below_threshold: 2 } };
        if (b.dry_run) return { state_version: 6, candidate_digest: 'sel-digest', candidates: [] };
        if (!b.confirmation_token) return status(428, { preview: { operation: 'bootstrap_allowlist', network_id: 'net-a', protected_hosts: [], confirmation_token: 'bs-tok', state_version: 6, affected_hosts: [] } });
        return { summary: '1 rule created' };
      },
    });
    await userEvent.click(await screen.findByRole('button', { name: 'Bootstrap Allowlist…' }));
    expect(await screen.findByText('Bootstrap Allowlist for ws-1')).toBeInTheDocument();
    expect(screen.getByText('below threshold: 2')).toBeInTheDocument();
    await userEvent.click(screen.getByLabelText('Include ip:198.51.100.7:udp:53'));
    await userEvent.click(screen.getByRole('button', { name: 'Create selected allow rules' }));
    const go = await screen.findByRole('button', { name: 'Confirm change' });
    await userEvent.click(within(topModal()).getByRole('checkbox'));
    await userEvent.click(go);
    await waitFor(() => expect(api.find('POST', path)).toHaveLength(4));
    const [, sel, commit, confirmed] = api.find('POST', path);
    expect(sel.body).toEqual({ reason: 'console baseline bootstrap', only_keys: ['domain:a.example:tcp:443'], dry_run: true });
    expect(commit.body).toEqual({ reason: 'console baseline bootstrap', only_keys: ['domain:a.example:tcp:443'], dry_run: false, expected_state_version: 6, expected_candidate_digest: 'sel-digest' });
    expect(confirmed.body).toMatchObject({ confirmation_token: 'bs-tok', expected_candidate_digest: 'sel-digest' });
    expect(confirmed.headers['Idempotency-Key']).toBe(commit.headers['Idempotency-Key']);
  });

  it('shows l7_inspect and submits an L7 Inspect change with set_host_mode', async () => {
    const api = open({ 'POST /api/v1/hosts/net-a/ws-1/mode': { summary: 'ok', policy_changed: true } },
      { ...HOST, mode: 'enforce_whitelist', l7_inspect: 'none' });
    const drawer = await screen.findByTestId('host-drawer');
    expect(drawer.querySelector('[data-k="l7_inspect"]')).toHaveTextContent('None (DNS-only)');
    expect(screen.getByText('L7: None (DNS-only)')).toBeInTheDocument();
    const sel = screen.getByLabelText('L7 Inspect') as HTMLSelectElement;
    expect(sel.value).toBe('none');
    expect([...sel.options].map(o => o.value)).toEqual(['', 'none', 'tls_sni']);
    await userEvent.selectOptions(sel, 'tls_sni');
    await userEvent.click(screen.getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(api.find('POST', '/api/v1/hosts/net-a/ws-1/mode')).toHaveLength(1));
    expect(api.find('POST', '/api/v1/hosts/net-a/ws-1/mode')[0].body).toMatchObject({ mode: 'enforce_whitelist', l7_inspect: 'tls_sni' });
  });

  it('defaults l7_inspect to the gateway default and omits it when unchanged', async () => {
    const api = open({ 'POST /api/v1/hosts/net-a/ws-1/mode': { summary: 'ok' } });
    const drawer = await screen.findByTestId('host-drawer');
    expect(drawer.querySelector('[data-k="l7_inspect"]')).toHaveTextContent('Default');
    expect((screen.getByLabelText('L7 Inspect') as HTMLSelectElement).value).toBe('');
    await userEvent.click(screen.getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(api.find('POST', '/api/v1/hosts/net-a/ws-1/mode')).toHaveLength(1));
    expect(api.find('POST', '/api/v1/hosts/net-a/ws-1/mode')[0].body).not.toHaveProperty('l7_inspect');
  });

  it('shows effective ACL rules in HostDrawer ACL tab with provenance and L1/L2 badge', async () => {
    open({
      'GET /api/v1/policies': {
        rules: [
          { id: 'r1', network_id: 'net-a', scope_type: 'global', action: 'deny', match_type: 'suffix_domain', pattern: 'deny.example', l4_proto: 'any', enabled: true },
          { id: 'r2', network_id: 'net-a', scope_type: 'host', scope_id: 'ws-1', action: 'allow', match_type: 'exact_domain', pattern: 'ci.example', l4_proto: 'tcp', dst_port: 443, enabled: true },
          { id: 'r3', network_id: 'net-a', scope_type: 'host', scope_id: 'other', action: 'allow', match_type: 'exact_domain', pattern: 'nope.example', l4_proto: 'tcp', dst_port: 443, enabled: true },
        ],
      },
    }, { ...HOST, l7_inspect: 'tls_sni' });
    const aclTab = await screen.findByTestId('host-acl-tab');
    expect(await within(aclTab).findByText('ci.example')).toBeInTheDocument();
    expect(within(aclTab).getByText('deny.example')).toBeInTheDocument();
    expect(within(aclTab).getByText('global')).toBeInTheDocument();
    expect(within(aclTab).getByText('L1 DNS + L2 SNI')).toBeInTheDocument();
    expect(within(aclTab).queryByText('nope.example')).toBeNull();
  });
});
