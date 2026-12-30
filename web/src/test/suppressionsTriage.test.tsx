import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { SuppressionsPage } from '../pages/Suppressions';
import { TriagePage } from '../pages/Triage';
import { mockApi, renderConsole } from './helpers';

const topModal = () => document.querySelector('.modal:not([hidden])') as HTMLElement;

describe('Signal Suppressions page', () => {
  const routes = {
    'GET /api/v1/suppressions': { suppressions: [{ id: 'sup-1', network_id: 'net-a', source: 'suricata', match_kind: 'signature_prefix', match_value: 'ET POLICY', scope_type: 'host', scope_id: 'ws-1', target_type: 'any', target_value: '', reason: 'noise', created_at: '2026-12-30T00:00:00Z' }] },
    'GET /api/v1/agent-filters': { filters: [] },
    'GET /api/v1/hosts': { hosts: [{ id: 'ws-1', network_id: 'net-a', display_name: 'Build Box' }] },
    'GET /api/v1/gateways': { agents: [] },
    'POST /api/v1/suppressions': { summary: 'created' },
  };

  it('lists suppressions with the agent filter (L2) card on the same page', async () => {
    mockApi(routes);
    renderConsole(<SuppressionsPage />);
    expect(await screen.findByText('ET POLICY')).toBeInTheDocument();
    expect(await screen.findByText('Agent alert filters (L2)')).toBeInTheDocument();
  });

  it('creates a signature_prefix suppression (SID:n prefix stripped, min length enforced)', async () => {
    const api = mockApi(routes);
    renderConsole(<SuppressionsPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'New suppression…' }));
    const m = topModal();
    expect(within(m).getByTestId('create-suppression')).toBeInTheDocument();
    await userEvent.selectOptions(within(m).getByLabelText('Match kind'), 'signature_prefix');
    await userEvent.type(within(m).getByLabelText('Match value'), 'SID:9 ET');
    await userEvent.type(within(m).getByLabelText('Scope ID'), 'ws-1');
    await userEvent.selectOptions(within(m).getByLabelText('Target'), 'ip');
    await userEvent.type(within(m).getByLabelText('Target value'), '198.51.100.7');
    await userEvent.type(within(m).getByLabelText('Reason'), 'family noise');
    await userEvent.click(within(m).getByRole('button', { name: 'Create suppression' }));
    expect(await within(m).findByText(/Signature prefix must be at least 4 characters/)).toBeInTheDocument();
    expect(api.find('POST', '/api/v1/suppressions')).toHaveLength(0);
    const mv = within(m).getByLabelText('Match value');
    await userEvent.clear(mv);
    await userEvent.type(mv, 'SID:2027865 ET POLICY Example');
    await userEvent.click(within(m).getByRole('button', { name: 'Create suppression' }));
    await waitFor(() => expect(api.find('POST', '/api/v1/suppressions')).toHaveLength(1));
    expect(api.find('POST', '/api/v1/suppressions')[0].body).toMatchObject({
      network_id: 'net-a', source: 'suricata', match_kind: 'signature_prefix', match_value: 'ET POLICY Example',
      scope_type: 'host', scope_id: 'ws-1', target_type: 'ip', target_value: '198.51.100.7', reason: 'family noise',
    });
  });
});

// Re-apply routes for the first test too (mockApi must be called before render).
describe('Signal Suppressions page (render)', () => {
  it('renders hostile reasons as text', async () => {
    mockApi({
      'GET /api/v1/suppressions': { suppressions: [{ id: 's', network_id: 'net-a', source: 'suricata', match_kind: 'sid', match_value: '1', scope_type: 'host', scope_id: 'ws-1', target_type: 'any', reason: '<img src=x onerror=alert(1)>' }] },
      'GET /api/v1/agent-filters': { filters: [] }, 'GET /api/v1/hosts': { hosts: [] }, 'GET /api/v1/gateways': { agents: [] },
    });
    renderConsole(<SuppressionsPage />);
    expect(await screen.findByText('<img src=x onerror=alert(1)>')).toBeInTheDocument();
    expect(document.querySelector('img')).toBeNull();
  });
});

describe('Triage Rules page — flow exemptions', () => {
  const routes = {
    'GET /api/v1/exemptions': { exemptions: [{ id: 'ex-1', network_id: 'net-a', scope_type: 'host', scope_id: 'ws-1', proto: 'udp', dst_ports: [443], dst_cidrs: ['192.0.2.0/24'], skip_baseline: true, reason: 'quic' }] },
    'GET /api/v1/networks/net-a/triage-settings': { triage_settings: { network_id: 'net-a' } },
    'GET /api/v1/hosts': { hosts: [] }, 'GET /api/v1/gateways': { agents: [] },
    'POST /api/v1/exemptions': { summary: 'created' },
  };

  it('shows dst_cidrs in the exemptions table and links agent filters to Suppressions', async () => {
    mockApi(routes);
    renderConsole(<TriagePage />);
    expect(await screen.findByText(/192\.0\.2\.0\/24/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Signal Suppressions' })).toHaveAttribute('href', '#/suppressions');
  });

  it('sends dst_cidrs (deduplicated) only when provided', async () => {
    const api = mockApi(routes);
    renderConsole(<TriagePage />);
    const create = async (cidrs: string) => {
      await userEvent.click(await screen.findByRole('button', { name: 'New exemption' }));
      const m = topModal();
      await userEvent.type(within(m).getByLabelText('Scope ID (host id / role; empty for network)'), 'ws-1');
      await userEvent.type(within(m).getByLabelText('Destination ports (comma separated)'), '443, 8443');
      if (cidrs) await userEvent.type(within(m).getByLabelText('Destination CIDRs (optional; comma or newline separated)'), cidrs);
      await userEvent.type(within(m).getByLabelText('Reason'), 'quic');
      await userEvent.click(within(m).getByRole('button', { name: 'Create' }));
    };
    await create('192.0.2.0/24, 2001:db8::/32{enter}192.0.2.0/24');
    await waitFor(() => expect(api.find('POST', '/api/v1/exemptions')).toHaveLength(1));
    expect(api.find('POST', '/api/v1/exemptions')[0].body).toMatchObject({
      network_id: 'net-a', scope_type: 'host', scope_id: 'ws-1', proto: 'udp', dst_ports: [443, 8443], skip_baseline: true, ttl_sec: 0, reason: 'quic',
      dst_cidrs: ['192.0.2.0/24', '2001:db8::/32'],
    });
    await create('');
    await waitFor(() => expect(api.find('POST', '/api/v1/exemptions')).toHaveLength(2));
    expect(api.find('POST', '/api/v1/exemptions')[1].body).not.toHaveProperty('dst_cidrs');
  });
});
