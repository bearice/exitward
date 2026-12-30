import { screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { ReviewDrawer } from '../pages/drawers/ReviewDrawer';
import { useConsole } from '../hooks/useConsole';
import { useEffect } from 'react';
import { ADMIN, mockApi, READONLY, renderConsole, status } from './helpers';
import type { Me, ReviewDetail } from '../types/api';

const detail = (patch: Partial<ReviewDetail['item']> = {}, extra: Partial<ReviewDetail> = {}): ReviewDetail => ({
  item: {
    id: 'rev-1', network_id: 'net-a', host_id: 'ws-1', target: '203.0.113.9', target_type: 'raw_ip', l4_proto: 'tcp', dst_port: 443,
    status: 'needs_human', risk_score: 82, trigger_reasons: ['ids_alert', 'raw_ip'], occurrence_count: 3, version: 4, evidence_digest: 'digest-abc',
    created_at: '2026-12-29T10:00:00Z', updated_at: '2026-12-30T09:00:00Z', last_occurrence_at: '2026-12-30T09:30:00Z',
    evidence_json: JSON.stringify({ src_ip: '2001:db8::10', src_port: 51515, dst_ip: '203.0.113.9', dst_port: 443, direction: 'response_normalized', signature: 'SID:2027865 ET POLICY Example Family', source: 'suricata' }),
    ...patch,
  },
  host: { id: 'ws-1', network_id: 'net-a', display_name: 'Build Box', role: 'workstation', mode: 'observe', context: { summary: 'CI runner', triage_guidance: 'Expect package mirrors only.' }, context_version: 2 },
  resolved_domains: ['cdn-a.example', { domain: 'cdn-b.example' }, ...Array.from({ length: 30 }, (_, i) => `d${i}.example`)],
  ...extra,
});

// Opens the drawer through the provider, like showReview().
function Open({ id }: { id: string }) {
  const { openDrawer } = useConsole();
  useEffect(() => { openDrawer(<ReviewDrawer id={id} />); }, [id, openDrawer]);
  return null;
}
const open = (d: ReviewDetail, me: Me = ADMIN, extra: Record<string, unknown> = {}) => {
  const api = mockApi({ 'GET /api/v1/reviews/rev-1': d, ...extra });
  const r = renderConsole(<Open id="rev-1" />, { me });
  return { api, ...r };
};

const topModal = () => document.querySelector('.modal:not([hidden])') as HTMLElement;

describe('Review Detail drawer (Issue #24 / #29 hierarchy)', () => {
  it('header: "<display_name> → <target>:<port>" with the badge strip', async () => {
    open(detail());
    const title = await screen.findByRole('heading', { level: 2, name: 'Build Box → 203.0.113.9:443' });
    expect(title).toHaveAttribute('title', 'ws-1');
    const pills = title.parentElement!.querySelector('.review-pills')!;
    expect(pills).toHaveTextContent('Critical · 82');
    expect(pills).toHaveTextContent('needs human');
    expect(pills).toHaveTextContent('raw_ip · tcp/443');
    expect(pills).toHaveTextContent('ids_alert');
    expect(pills).toHaveTextContent('3 hits · updated');
  });

  it('primary triage bar is separate from quieter secondary actions', async () => {
    open(detail());
    const primary = await screen.findByTestId('triage-primary');
    expect(within(primary).getAllByRole('button').map(b => b.textContent)).toEqual(['Approve', 'Deny', 'Dismiss', 'Suppress SID']);
    const secondary = screen.getByTestId('triage-secondary');
    expect(within(secondary).getAllByRole('link').map(a => a.textContent)).toEqual(['Flows', 'Host', 'All reviews']);
    expect(within(secondary).getByRole('button', { name: 'Add Note' })).toBeInTheDocument();
    expect(within(secondary).getByRole('button', { name: 'Re-enrich' })).toBeInTheDocument();
    // Temp Allow only for domains.
    expect(within(primary).queryByRole('button', { name: 'Temp Allow' })).toBeNull();
  });

  it('read-only tokens get navigation only', async () => {
    open(detail(), READONLY);
    const primary = await screen.findByTestId('triage-primary');
    expect(within(primary).queryAllByRole('button')).toHaveLength(0);
    expect(within(screen.getByTestId('triage-secondary')).getAllByRole('link')).toHaveLength(3);
  });

  it('"Why flagged": origin (bracketed IPv6), direction hint, occurrences, last_occurrence_at, resolved domains', async () => {
    open(detail());
    const card = await screen.findByTestId('evidence-card');
    const origin = card.querySelector('[data-evidence="origin"]')!;
    expect(origin).toHaveTextContent('Origin[2001:db8::10]:51515');
    expect(within(origin as HTMLElement).getByText('response normalized')).toHaveAttribute('title', expect.stringContaining('Remote port normalized'));
    expect(origin).toHaveTextContent('source and destination were swapped');
    const occ = card.querySelector('[data-evidence="occurrences"]')!;
    expect(occ).toHaveTextContent(/3 hits · first raised .* · last seen/);
    const rd = card.querySelector('[data-evidence="resolved-domains"]')!;
    expect(rd).toHaveTextContent('Resolved domains (32)');
    expect(within(rd as HTMLElement).getByText('cdn-b.example')).toBeInTheDocument();
    expect(within(rd as HTMLElement).getByText('+8 more')).toBeInTheDocument();
  });

  it('host context card highlights triage_guidance; enrichment / metadata are closed <details>', async () => {
    open(detail(), ADMIN);
    const ctx = await screen.findByTestId('context-card');
    expect(within(ctx).getByRole('link', { name: 'Build Box' })).toHaveAttribute('href', '#/hosts?host=net-a%2Fws-1');
    expect(ctx.querySelector('.context-summary')).toHaveTextContent('CI runner');
    expect(within(ctx).getByTestId('triage-guidance')).toHaveTextContent('Expect package mirrors only.');
    const meta = document.querySelector('details[data-details="metadata"]') as HTMLDetailsElement;
    expect(meta.open).toBe(false);
    expect(meta).toHaveTextContent('Raw evidence');
  });

  it('enrichment details appear only when an enrichment row exists', async () => {
    open(detail({}, { enrichment: { status: 'fresh', target: '203.0.113.9', target_type: 'ip', org: 'Example Hosting', asn: 'AS64500', ti_matches_json: '[{"indicator":"203.0.113.9","kind":"ip","feed":"x"}]' } }));
    await screen.findByTestId('evidence-card');
    const enr = document.querySelector('details[data-details="enrichment"]') as HTMLDetailsElement;
    expect(enr.open).toBe(false);
    expect(screen.getAllByText('TI: 203.0.113.9').length).toBe(1);
    expect(screen.getAllByText('Example Hosting').some(el => el.classList.contains('enrich-chip'))).toBe(true);
  });

  it('Approve resolves with the version + evidence digest compare-and-set', async () => {
    const { api } = open(detail(), ADMIN, { 'POST /api/v1/reviews/rev-1/resolve': { summary: 'approved', review_status: 'approved' }, 'GET /api/v1/hosts': { hosts: [] }, 'GET /api/v1/gateways': { agents: [] } });
    await userEvent.click(await screen.findByRole('button', { name: 'Approve' }));
    await userEvent.type(screen.getByLabelText('Reason'), 'known mirror');
    await userEvent.click(within(topModal()).getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(api.find('POST', '/api/v1/reviews/rev-1/resolve')).toHaveLength(1));
    const call = api.find('POST', '/api/v1/reviews/rev-1/resolve')[0];
    expect(call.body).toEqual({ action: 'approve', expected_version: 4, expected_evidence_digest: 'digest-abc', note: 'known mirror', reason: 'known mirror' });
    expect(call.headers['Idempotency-Key']).toBeTruthy();
  });

  it('protected-host 428 requires the two-step confirmation and resends the token', async () => {
    const { api } = open(detail(), ADMIN, {
      'POST /api/v1/reviews/rev-1/resolve': (_c: unknown, n: number) => n === 1
        ? status(428, { preview: { operation: 'resolve_review', network_id: 'net-a', protected_hosts: ['ws-1'], confirmation_token: 'tok-1', state_version: 9, affected_hosts: [] } })
        : { summary: 'denied' },
      'GET /api/v1/hosts': { hosts: [] }, 'GET /api/v1/gateways': { agents: [] },
    });
    await userEvent.click(await screen.findByRole('button', { name: 'Deny' }));
    await userEvent.click(within(topModal()).getByRole('button', { name: 'Deny' }));
    expect(await screen.findByText('Confirm change affecting protected hosts')).toBeInTheDocument();
    expect(screen.getByText(/protected host\(s\): Build Box \(ws-1\)/)).toBeInTheDocument();
    const go = screen.getByRole('button', { name: 'Confirm change' });
    expect(go).toBeDisabled();
    await userEvent.click(screen.getByLabelText(/I understand this affects protected hosts/));
    await userEvent.click(go);
    await waitFor(() => expect(api.find('POST', '/api/v1/reviews/rev-1/resolve')).toHaveLength(2));
    const [first, second] = api.find('POST', '/api/v1/reviews/rev-1/resolve');
    expect(second.body).toMatchObject({ action: 'deny', confirmation_token: 'tok-1' });
    expect(second.headers['Idempotency-Key']).toBe(first.headers['Idempotency-Key']);
  });

  it('Suppress SID supports a signature_prefix match (leading SID:n stripped, min 4 chars)', async () => {
    const { api } = open(detail(), ADMIN, { 'POST /api/v1/suppressions': { summary: 'ok' }, 'GET /api/v1/hosts': { hosts: [] }, 'GET /api/v1/gateways': { agents: [] } });
    await userEvent.click(await screen.findByRole('button', { name: 'Suppress SID' }));
    await userEvent.selectOptions(screen.getByLabelText('Match'), 'signature_prefix');
    const prefix = screen.getByLabelText('Signature prefix') as HTMLInputElement;
    expect(prefix.value).toBe('ET POLICY Example Family');
    expect(screen.getByTestId('suppress-summary')).toHaveTextContent('suricata prefix "ET POLICY Example Family" · host:ws-1 · ip 203.0.113.9');
    await userEvent.clear(prefix);
    await userEvent.type(prefix, 'SID:1 ET');
    await userEvent.type(screen.getByLabelText('Reason'), 'noisy family');
    await userEvent.click(screen.getByRole('button', { name: 'Suppress' }));
    expect(await screen.findByText(/Signature prefix must be at least 4 characters/)).toBeInTheDocument();
    expect(api.find('POST', '/api/v1/suppressions')).toHaveLength(0);
    await userEvent.clear(prefix);
    await userEvent.type(prefix, 'SID:2027865 ET POLICY Example');
    await userEvent.click(screen.getByRole('button', { name: 'Suppress' }));
    await waitFor(() => expect(api.find('POST', '/api/v1/suppressions')).toHaveLength(1));
    expect(api.find('POST', '/api/v1/suppressions')[0].body).toMatchObject({
      match_kind: 'signature_prefix', match_value: 'ET POLICY Example', scope_type: 'host', scope_id: 'ws-1', target_type: 'ip', target_value: '203.0.113.9', dismiss_review_id: 'rev-1',
    });
  });
});

describe('XSS safety', () => {
  it('renders hostile server strings as text only', async () => {
    const evil = '<img src=x onerror="window.__pwned=1">';
    open(detail({ target: evil, evidence_json: JSON.stringify({ signature: evil, src_ip: '<b>x</b>', src_port: 1 }) }, {
      host: { id: 'ws-1', network_id: 'net-a', display_name: '<script>window.__pwned=2</script>', context: { summary: evil, triage_guidance: evil } },
      resolved_domains: [evil],
    }));
    await screen.findByTestId('evidence-card');
    expect(document.querySelector('img')).toBeNull();
    expect(document.querySelector('script')).toBeNull();
    expect(document.querySelector('b:not(:is(.kv b, .context-guidance b, .bulk-count b))')).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    expect(screen.getAllByText(evil, { exact: false }).length).toBeGreaterThan(0);
    // Raw JSON viewer escapes payloads too (tokenized into spans).
    const raw = document.querySelector('details[data-details="metadata"] pre.json')!;
    expect(raw.textContent).toContain('onerror');
    expect(raw.querySelector('img')).toBeNull();
  });
});
