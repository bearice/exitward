import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ConsoleProvider } from '../components/ConsoleProvider';
import { EgressCard, OverviewPage, SystemStatsCard } from '../pages/Overview';
import type { SystemStats } from '../types/api';
import { mockApi, renderConsole } from './helpers';

const stats: SystemStats = {
  server: { go_version: 'go1.26', heap_alloc_bytes: 12 * 1024 * 1024, sys_bytes: 40 * 1024 * 1024, goroutines: 42, uptime_sec: 7200, started_at: '2026-12-30T00:00:00Z' },
  database: { driver: 'sqlite', size_bytes: 5 * 1024 * 1024, wal_bytes: 1024 * 1024, counts: { hosts: 7, baselines: 120, flows: 3400, open_reviews: 9 } },
  egress_24h: Array.from({ length: 24 }, (_, i) => ({ hour: `2026-12-30T${String(i).padStart(2, '0')}:00:00Z`, bytes_out: 1024 * (i + 1), flow_count: 2 })),
};
const wrap = (ui: React.ReactNode) => render(<ConsoleProvider me={null} onLogout={() => {}}>{ui}</ConsoleProvider>);

describe('Overview stats (Issue #27)', () => {
  it('egress chart uses the server egress_24h series', () => {
    wrap(<EgressCard stats={stats} flows={[]} />);
    expect(screen.getByText(/300 KB out · 48 flows in the last 24h/)).toBeInTheDocument();
    expect(screen.getByTestId('sparkline').querySelector('path.line')).not.toBeNull();
  });
  it('falls back to the flow sample without server stats', () => {
    wrap(<EgressCard stats={null} flows={[{ id: 'f', network_id: 'n', src_ip: '', src_port: 0, dst_ip: '', dst_port: 0, started_at: new Date().toISOString(), bytes_out: 10 }]} />);
    expect(screen.getByText('Estimated from the 1 most recent flows (server stats unavailable).')).toBeInTheDocument();
  });
  it('System card shows DB driver, size + WAL, memory, goroutines and counts', () => {
    wrap(<SystemStatsCard stats={stats} />);
    const card = document.getElementById('sysStatsCard')!;
    expect(card).toHaveTextContent('sqlite · 5.00 MB + 1.00 MB WAL');
    expect(card).toHaveTextContent('12.0 MB heap · 40.0 MB sys');
    expect(card).toHaveTextContent('Goroutines42');
    expect(card).toHaveTextContent('2h 0m');
    expect(within(card).getByTitle('Flows: 3,400')).toBeInTheDocument();
    expect(within(card).getByTitle('Open reviews: 9')).toBeInTheDocument();
  });
  it('System card degrades when stats are unavailable', () => {
    wrap(<SystemStatsCard stats={null} />);
    expect(screen.getByText('System stats unavailable')).toBeInTheDocument();
  });
});

describe('Overview page', () => {
  it('renders KPIs, highest-risk items and top hosts by display name', async () => {
    const api = mockApi({
      'GET /api/v1/reviews': { items: [
        { id: 'r1', network_id: 'net-a', host_id: 'ws-1', target: 'evil.example', target_type: 'domain', l4_proto: 'tcp', dst_port: 443, status: 'needs_human', risk_score: 88, trigger_reasons: ['ti_hit'], version: 1, evidence_digest: 'd' },
        { id: 'r2', network_id: 'net-a', host_id: 'ws-1', target: 'ok.example', target_type: 'domain', l4_proto: 'tcp', dst_port: 443, status: 'approved', risk_score: 10, version: 1, evidence_digest: 'd' },
      ] },
      'GET /api/v1/hosts': { hosts: [{ id: 'ws-1', network_id: 'net-a', display_name: 'Build Box', pending_reviews: 1 }] },
      'GET /api/v1/gateways': { agents: [{ id: 'gw-1', name: 'edge', network_id: 'net-a', last_heartbeat_at: new Date().toISOString() }] },
      'GET /api/v1/flows': { flows: [] },
      'GET /api/v1/system/stats': stats,
    });
    renderConsole(<OverviewPage />);
    expect(await screen.findByText('Highest-risk open items')).toBeInTheDocument();
    expect((await screen.findAllByText('Open reviews')).map(e => e.closest('.kpi')).find(Boolean)).toHaveTextContent('1');
    expect(screen.getByText('Gateways online').closest('.kpi')).toHaveTextContent('1/1');
    // Review table + top-hosts chart label hosts by display_name.
    expect(screen.getAllByText('Build Box').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('evil.example')).toBeInTheDocument();
    expect(document.getElementById('sysStatsCard')).toHaveTextContent('sqlite');
    expect(api.find('GET', '/api/v1/system/stats')).toHaveLength(1);
  });
});
