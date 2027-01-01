import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ConsoleProvider } from '../components/ConsoleProvider';
import { GatewaysPage } from '../pages/Gateways';
import { GatewayDetail } from '../pages/drawers/RecordDetails';
import type { Gateway } from '../types/api';
import { mockApi, renderConsole } from './helpers';

const lastEvent = new Date(Date.now() - 30 * 60 * 1000).toISOString();
const health = {
  agent_version: '0.13.1', capture_drops: 10630,
  capture: { known: true, window_sec: 300, window_packets: 120000, window_drops: 0, window_drop_ratio: 0, drop_threshold: 0.01, kernel_packets: 159492739, kernel_drops: 10630 },
  adapters: [
    { name: 'suricata_eve', status: 'ok', events_read: 900, last_event_at: new Date().toISOString() },
    { name: 'dnstap', status: 'degraded', events_read: 0, clients: 0, reason: 'no data received since start 7h0m0s ago; no producer connected' },
    { name: 'neighbors_netlink', status: 'degraded', events_read: 5, last_error: 'netlink closed', last_event_at: lastEvent },
  ],
};
const gw: Gateway = {
  id: 'gw-1', name: 'lynx', network_id: 'net-a', role: 'enforcer', last_heartbeat_at: new Date().toISOString(),
  desired_revision: 87, installed_revision: 87, acked_revision: 87, health_json: JSON.stringify(health),
  health_summary: { status: 'degraded', reasons: ['dnstap degraded: no data received since start 7h0m0s ago; no producer connected', 'neighbors_netlink degraded: netlink closed'] },
};

describe('Gateways health', () => {
  it('shows the health status, reasons, adapter reason/last event/clients and windowed capture rate', async () => {
    mockApi({ 'GET /api/v1/gateways': { agents: [gw] } });
    renderConsole(<GatewaysPage />);
    const card = await screen.findByText('lynx').then(el => el.closest('[data-gateway]') as HTMLElement);
    expect(card).toHaveTextContent('dnstap degraded: no data received since start 7h0m0s ago; no producer connected');
    const dnstap = card.querySelector('[data-adapter="dnstap"]') as HTMLElement;
    expect(dnstap).toHaveTextContent('0 clients');
    expect(dnstap).toHaveTextContent('no producer connected');
    const neigh = card.querySelector('[data-adapter="neighbors_netlink"]') as HTMLElement;
    expect(neigh).toHaveTextContent('netlink closed');
    expect(neigh).toHaveTextContent('last 30m ago');
    // Cumulative drops alone are not shown as bad; the window rate is.
    const metric = screen.getByText('Capture drops').closest('.metric') as HTMLElement;
    expect(metric).toHaveTextContent('0.000% / 5m');
    expect(metric.querySelector('.v')).not.toHaveClass('bad');
    expect(metric.getAttribute('title')).toContain('10,630 kernel drops since sensor start');
  });

  it('falls back to adapter statuses when the server sends no summary', async () => {
    mockApi({ 'GET /api/v1/gateways': { agents: [{ ...gw, health_summary: undefined, health_json: JSON.stringify({ capture_drops: 3, adapters: [{ name: 'suricata_eve', status: 'degraded', events_read: 1 }] }) }] } });
    renderConsole(<GatewaysPage />);
    const card = await screen.findByText('lynx').then(el => el.closest('[data-gateway]') as HTMLElement);
    expect(card).toHaveTextContent('suricata_eve degraded: no reason reported');
    expect(screen.getByText('Capture drops').closest('.metric')!.querySelector('.v')).toHaveClass('bad');
  });

  it('does not mark a few drops below the minimum as bad', async () => {
    const capture = { known: true, window_sec: 300, window_packets: 200, window_drops: 10, window_drop_ratio: 0.05, drop_threshold: 0.01, drop_min_packets: 100 };
    mockApi({ 'GET /api/v1/gateways': { agents: [{ ...gw, health_json: JSON.stringify({ ...health, capture }) }] } });
    renderConsole(<GatewaysPage />);
    await screen.findByText('lynx');
    const metric = screen.getByText('Capture drops').closest('.metric') as HTMLElement;
    expect(metric).toHaveTextContent('5.000% / 5m');
    expect(metric.querySelector('.v')).not.toHaveClass('bad');
  });

  it('drawer shows reason, last event and connected clients per adapter', () => {
    render(<ConsoleProvider me={null} onLogout={() => {}}><GatewayDetail a={gw} /></ConsoleProvider>);
    expect(screen.getAllByText('Reason').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('no data received since start 7h0m0s ago; no producer connected')).toBeInTheDocument();
    expect(screen.getAllByText('Connected clients').length).toBe(1);
    expect(screen.getAllByText('Last event').length).toBe(2);
  });
});

describe('Gateways liveness', () => {
  const lostSince = new Date(Date.now() - 20 * 60 * 1000).toISOString();
  const declared = new Date(Date.now() - 15 * 60 * 1000).toISOString();
  const lostGw: Gateway = {
    ...gw, last_heartbeat_at: lostSince, lost_at: declared, lost_last_heartbeat_at: lostSince,
    health_summary: {
      status: 'error', reasons: ['gateway lost: no heartbeat received since x (20m0s); adapter statuses are last reported, not current'],
      last_seen_at: lostSince, lost: true, lost_since: lostSince, lost_declared_at: declared,
      adapters: [
        { name: 'suricata_eve', status: 'unknown', reported_status: 'ok', events_read: 900, reason: 'no heartbeat for 20m0s; last reported ok' },
        { name: 'dnstap', status: 'unknown', reported_status: 'degraded', events_read: 0, reason: 'no heartbeat for 20m0s; last reported degraded: no producer' },
      ],
    },
  };

  it('shows a lost gateway as Lost with last-seen time and adapters that do not read as ok', async () => {
    mockApi({ 'GET /api/v1/gateways': { agents: [lostGw] } });
    renderConsole(<GatewaysPage />);
    const card = await screen.findByText('lynx').then(el => el.closest('[data-gateway]') as HTMLElement);
    expect(card).toHaveTextContent('Lost');
    expect(card).toHaveTextContent('no heartbeat since 20m ago');
    expect(card).toHaveTextContent('alerted 15m ago');
    expect(card).toHaveTextContent('gateway lost: no heartbeat received since');
    const suricata = card.querySelector('[data-adapter="suricata_eve"]') as HTMLElement;
    expect(suricata).toHaveTextContent('unknown (last reported ok)');
    expect(card.querySelector('[data-adapter="neighbors_netlink"]')).toBeNull(); // summary adapters, not the raw report
  });

  it('drawer shows the lost state and unknown adapter statuses', () => {
    render(<ConsoleProvider me={null} onLogout={() => {}}><GatewayDetail a={lostGw} /></ConsoleProvider>);
    expect(screen.getAllByText('Lost').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText('unknown (last reported degraded)')).toBeInTheDocument();
  });
});
