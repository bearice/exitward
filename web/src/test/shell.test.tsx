import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { App } from '../App';
import { ADMIN, mockApi } from './helpers';

const routes = (extra: Record<string, unknown> = {}) => ({
  'GET /api/v1/whoami': ADMIN,
  'GET /api/v1/health': { status: 'ok', driver: 'sqlite', version: '0.10.0' },
  'GET /api/v1/hosts': { hosts: [{ id: 'ws-1', network_id: 'net-a', display_name: 'Build Box', pending_reviews: 3 }, { id: 'srv-1', network_id: 'net-b' }] },
  'GET /api/v1/gateways': { agents: [] },
  'GET /api/v1/reviews': { items: [] },
  'GET /api/v1/flows': { flows: [] },
  'GET /api/v1/system/stats': {},
  ...extra,
});

describe('Shell / auth', () => {
  it('shows the token login and stores the token in sessionStorage by default', async () => {
    const api = mockApi(routes());
    render(<App />);
    await userEvent.type(screen.getByLabelText('API token'), 'secret-token');
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }));
    expect(await screen.findByTestId('shell')).toBeInTheDocument();
    expect(sessionStorage.getItem('exitward_token')).toBe('secret-token');
    expect(localStorage.getItem('exitward_token')).toBeNull();
    const gw = api.find('GET', '/api/v1/gateways')[0];
    expect(gw.headers.Authorization).toBe('Bearer secret-token');
  });

  it('"Remember on this device" uses localStorage; a 401 shows an error', async () => {
    mockApi({ ...routes(), 'GET /api/v1/gateways': { __status: 401, body: { error: 'unauthorized' } } });
    render(<App />);
    await userEvent.type(screen.getByLabelText('API token'), 'bad');
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid or expired token.');
    mockApi(routes());
    await userEvent.click(screen.getByLabelText(/Remember on this device/));
    await userEvent.clear(screen.getByLabelText('API token'));
    await userEvent.type(screen.getByLabelText('API token'), 'good');
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }));
    await screen.findByTestId('shell');
    expect(localStorage.getItem('exitward_token')).toBe('good');
  });

  it('auto-enters with an existing exitward_token, shows version + status, toggles the sidebar and logs out', async () => {
    localStorage.setItem('exitward_token', 'persisted');
    window.location.hash = '#/gateways';
    mockApi(routes());
    render(<App />);
    const shell = await screen.findByTestId('shell');
    expect(await screen.findByText('v0.10.0')).toHaveAttribute('id', 'appVersion');
    expect(await screen.findByText('Server ok · sqlite')).toBeInTheDocument();
    // Network switcher is populated from hosts / gateways.
    await waitFor(() => expect(within(screen.getByLabelText('Network scope')).getByRole('option', { name: 'net-b' })).toBeInTheDocument());
    // Pending count badge in the nav.
    await waitFor(() => expect(document.getElementById('navPending')).toHaveTextContent('3'));
    expect(await screen.findByText(/No gateway agents have reported yet/)).toBeInTheDocument();

    const toggle = screen.getByRole('button', { name: 'Collapse sidebar' });
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    await userEvent.click(toggle);
    expect(shell).toHaveClass('sidebar-collapsed');
    expect(localStorage.getItem('exitward_sidebar_collapsed')).toBe('1');
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toHaveAttribute('aria-expanded', 'false');
    // "[" shortcut toggles back.
    await userEvent.keyboard('[[');
    expect(shell).not.toHaveClass('sidebar-collapsed');
    expect(localStorage.getItem('exitward_sidebar_collapsed')).toBe('0');

    await userEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    expect(await screen.findByLabelText('API token')).toBeInTheDocument();
    expect(localStorage.getItem('exitward_token')).toBeNull();
    expect(sessionStorage.getItem('exitward_token')).toBeNull();
  });

  it('restores the collapsed sidebar from localStorage and switches pages via hash routing', async () => {
    sessionStorage.setItem('exitward_token', 't');
    localStorage.setItem('exitward_sidebar_collapsed', '1');
    mockApi({ ...routes(), 'GET /api/v1/audit': { audit: [{ id: 'a1', action: 'upsert_rule', actor_type: 'token', actor_id: 'admin', network_id: 'net-a', revision: 4 }] } });
    render(<App />);
    expect(await screen.findByTestId('shell')).toHaveClass('sidebar-collapsed');
    await act(async () => { window.location.hash = '#/audit'; window.dispatchEvent(new HashChangeEvent('hashchange')); });
    expect(await screen.findByRole('heading', { level: 1, name: 'Audit Log' })).toBeInTheDocument();
    expect(await screen.findByText('upsert_rule')).toBeInTheDocument();
    expect(document.title).toBe('Audit Log · Exitward');
  });
});
