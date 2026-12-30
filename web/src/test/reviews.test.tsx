import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ReviewsPage } from '../pages/Reviews';
import type { ReviewItem } from '../types/api';
import { mockApi, READONLY, renderConsole } from './helpers';

const item = (id: string, patch: Partial<ReviewItem> = {}): ReviewItem => ({
  id, network_id: 'net-a', host_id: 'ws-1', target: `${id}.example`, target_type: 'domain', l4_proto: 'tcp', dst_port: 443,
  status: 'needs_human', risk_score: 40, trigger_reasons: ['new_domain'], occurrence_count: 1, version: 1, evidence_digest: 'd-' + id,
  created_at: '2026-12-30T00:00:00Z', updated_at: '2026-12-30T01:00:00Z', ...patch,
});
const ITEMS = [item('r1'), item('r2'), item('r3', { status: 'approved' })];
const topModal = () => document.querySelector('.modal:not([hidden])') as HTMLElement;
const base = {
  'GET /api/v1/reviews': { items: ITEMS },
  'GET /api/v1/hosts': { hosts: [{ id: 'ws-1', network_id: 'net-a', display_name: 'Build Box' }] },
  'GET /api/v1/gateways': { agents: [] },
};
const bulk = (c: { body: Record<string, unknown> | null }) => (c.body && c.body.dry_run
  ? { selected_count: 2, matched_count: 2, selection_digest: 'sel-dig', sample_ids: ['r1', 'r2'] }
  : { summary: 'dismissed 2' });

describe('Review Inbox', () => {
  it('lists reviews labelled by host display name; read-only tokens get no bulk bar', async () => {
    mockApi(base);
    renderConsole(<ReviewsPage />, { me: READONLY, hash: '#/reviews' });
    expect(await screen.findByText('r1.example')).toBeInTheDocument();
    expect(screen.getAllByText('Build Box').length).toBeGreaterThan(0);
    expect(document.getElementById('bulkDismissSelected')).toBeNull();
  });

  it('Dismiss selected: dry run → confirmation → execute bound to expected_count + selection digest', async () => {
    const api = mockApi({ ...base, 'POST /api/v1/reviews/bulk-dismiss': bulk });
    renderConsole(<ReviewsPage />, { hash: '#/reviews' });
    await screen.findByText('r1.example');
    const btn = document.getElementById('bulkDismissSelected') as HTMLButtonElement;
    expect(btn).toBeDisabled();
    // Approved (non-active) rows are not selectable.
    expect(screen.queryByLabelText('Select review r3')).toBeNull();
    await userEvent.click(screen.getByLabelText('Select all visible'));
    expect(btn).toHaveTextContent('Dismiss selected (2)');
    await userEvent.click(btn);
    const m = await waitFor(() => { const el = topModal(); expect(el).toBeTruthy(); return el; });
    expect(api.find('POST', '/api/v1/reviews/bulk-dismiss')[0].body).toEqual({ network_id: 'net-a', review_ids: ['r1', 'r2'], dry_run: true });
    const go = within(m).getByRole('button', { name: 'Dismiss 2 reviews' });
    expect(go).toBeDisabled();
    await userEvent.type(within(m).getByLabelText('Reason (required, audited)'), 'benign mirrors');
    await userEvent.click(go);
    await waitFor(() => expect(api.find('POST', '/api/v1/reviews/bulk-dismiss')).toHaveLength(2));
    const exec = api.find('POST', '/api/v1/reviews/bulk-dismiss')[1];
    expect(exec.body).toEqual({ network_id: 'net-a', review_ids: ['r1', 'r2'], reason: 'benign mirrors', expected_count: 2, expected_selection_digest: 'sel-dig' });
    expect(exec.headers['Idempotency-Key']).toBeTruthy();
  });

  it('Dismiss matching filter is blocked for text search and sends server-side filters otherwise', async () => {
    const api = mockApi({ ...base, 'POST /api/v1/reviews/bulk-dismiss': bulk });
    const r = renderConsole(<ReviewsPage />, { hash: '#/reviews?q=foo' });
    await screen.findByText('r1.example');
    expect(document.getElementById('bulkDismissFilter')).toBeDisabled();
    expect(document.getElementById('bulkDismissFilter')).toHaveAttribute('title', expect.stringContaining('Text search'));
    r.unmount();
    renderConsole(<ReviewsPage />, { hash: '#/reviews?host_id=ws-1&reason=new_domain' });
    await screen.findByText('r1.example');
    const f = document.getElementById('bulkDismissFilter') as HTMLButtonElement;
    expect(f).toBeEnabled();
    await userEvent.click(f);
    await waitFor(() => expect(api.find('POST', '/api/v1/reviews/bulk-dismiss')).toHaveLength(1));
    const dry = api.find('POST', '/api/v1/reviews/bulk-dismiss')[0].body!;
    expect(dry).toMatchObject({ network_id: 'net-a', dry_run: true });
    expect(JSON.stringify(dry)).toContain('ws-1');
    expect(JSON.stringify(dry)).toContain('new_domain');
  });

  it('a #/reviews?review=<id> bookmark opens the review drawer', async () => {
    mockApi({ ...base, 'GET /api/v1/reviews/r1': { item: ITEMS[0], host: { id: 'ws-1', network_id: 'net-a', display_name: 'Build Box' } } });
    renderConsole(<ReviewsPage />, { hash: '#/reviews?review=r1' });
    expect(await screen.findByRole('heading', { level: 2, name: 'Build Box → r1.example:443' })).toBeInTheDocument();
    expect(screen.getByTestId('drawer')).toBeInTheDocument();
  });

  it('group view renders group cards and Dismiss group… previews the group ids', async () => {
    const api = mockApi({
      ...base,
      'GET /api/v1/reviews/groups': { groups: [{ key: 'g1', label: 'example.com', subtitle: 'eTLD+1', review_count: 2, total_occurrences: 5, host_count: 1, max_risk: 60, sample_targets: ['r1.example'], filter: { network_id: 'net-a', domain: 'example.com' } }], total_groups: 1, total_reviews: 2 },
      'POST /api/v1/reviews/bulk-dismiss': bulk,
    });
    renderConsole(<ReviewsPage />, { hash: '#/reviews?group_by=domain' });
    expect(await screen.findByText('1 group · 2 reviews')).toBeInTheDocument();
    const card = document.querySelector('.rg-card[data-key="g1"]') as HTMLElement;
    expect(within(card).getByText('example.com')).toBeInTheDocument();
    await userEvent.click(within(card).getByRole('button', { name: 'Dismiss group…' }));
    await waitFor(() => expect(api.find('POST', '/api/v1/reviews/bulk-dismiss')).toHaveLength(1));
    expect(api.find('POST', '/api/v1/reviews/bulk-dismiss')[0].body).toEqual({ network_id: 'net-a', review_ids: ['r1', 'r2'], dry_run: true });
    expect(await within(topModal()).findByText(/group “example.com” in network net-a/)).toBeInTheDocument();
  });
});
