import { describe, expect, it } from 'vitest';
import { bulkFilterRequest, endpoint, groupDrillQuery, groupFilterParams, resolvedDomains, reviewBaseQuery, reviewSID, stripSIDPrefix } from './review';
import { buildHash, mergeParams, parseHash } from './route';
import type { ReviewItem } from '../types/api';

describe('bulkFilterRequest (ported from TestAuditM6ConsoleBulkFilterBody)', () => {
  it('"Open" confirms all-in-network with no filter', () => {
    const { body } = bulkFilterRequest({}, 'open', 'net-p', 500);
    expect(body.confirm_all_in_network).toBe(true);
    expect(body.filter).toBeUndefined();
    expect(body).toMatchObject({ network_id: 'net-p', limit: 500 });
  });
  it.each(['new', 'needs_human'])('a single status chip (%s) is sent as filter.status, never confirm_all', st => {
    const { body } = bulkFilterRequest({}, st, 'net-p', 500);
    expect(body.confirm_all_in_network).toBeUndefined();
    expect(body.filter).toEqual({ status: st });
  });
  it('combines host_id with the status', () => {
    const { body, desc } = bulkFilterRequest({ host_id: 'ws-1' }, 'agent_triaged', 'net-p', 500);
    expect(body.filter).toEqual({ status: 'agent_triaged', host_id: 'ws-1' });
    expect(desc).toContain('host_id=ws-1');
  });
});

describe('group drill-down', () => {
  const base = reviewBaseQuery({ reason: 'first_seen', domain: 'a.example' }, 'open', 'net-a');
  it('intersects list filters and keeps the base', () => {
    const q = groupDrillQuery(base, { host_id: 'h1', trigger_reasons: ['raw_ip'], domains: ['b.example'], l4_proto: '' });
    expect(q.trigger_reason).toBe('first_seen,raw_ip');
    expect(q.domain).toBe('a.example,b.example');
    expect(q.host_id).toBe('h1');
    expect(q.l4_proto).toBe('');
    expect(q.network_id).toBe('net-a');
  });
  it('Filter params drop group/paging keys', () => {
    const p = groupFilterParams({ group_by: 'host', gsort: 'risk', goffset: '50', review: 'r1', status: 'open' }, { host_id: 'h1', ids_sid: 2001 });
    expect(p).toEqual({ status: 'open', host_id: 'h1', ids_sid: '2001' });
  });
  it('blank l4_proto is a meaningful exact filter', () => {
    expect(reviewBaseQuery({ l4_proto: '' }, 'open', '').l4_proto).toBe('');
    expect(reviewBaseQuery({}, 'open', '').l4_proto).toBeUndefined();
  });
});

describe('evidence helpers', () => {
  it('brackets IPv6 endpoints', () => {
    expect(endpoint('2001:db8::1', 443)).toBe('[2001:db8::1]:443');
    expect(endpoint('192.0.2.1', 51515)).toBe('192.0.2.1:51515');
    expect(endpoint('192.0.2.1', 0)).toBe('192.0.2.1');
    expect(endpoint('', 1)).toBeNull();
  });
  it('normalizes resolved_domains (strings / objects, trimmed, deduped)', () => {
    expect(resolvedDomains([' a.example ', { domain: 'b.example' }, { name: 'a.example' }, 7, null])).toEqual(['a.example', 'b.example']);
    expect(resolvedDomains('nope')).toEqual([]);
  });
  it('strips a leading SID:n from signature prefixes', () => {
    expect(stripSIDPrefix('SID:2027865 ET POLICY Foo')).toBe('ET POLICY Foo');
    expect(stripSIDPrefix('  sid:1   ET X')).toBe('ET X');
  });
  it('reviewSID prefers a signal for the same target, then evidence, never an unrelated signal', () => {
    const it0 = { target: 'x.example', trigger_reasons: ['ids_alert'] } as ReviewItem;
    expect(reviewSID(it0, [{ signal_type: 'ids', severity: 1, source: 'suricata', signature_or_scenario: 'SID:9 other', domain: 'other.example' }], { signature: 'SID:42 ET Foo', dst_ip: '192.0.2.7' }))
      .toEqual({ sid: 42, source: 'suricata', ip: '192.0.2.7', signature: 'SID:42 ET Foo' });
    expect(reviewSID(it0, [{ signal_type: 'ids', severity: 1, source: 'suricata', signature_or_scenario: 'SID:7 ET Bar', domain: 'x.example', indicator: '198.51.100.4' }], null))
      .toEqual({ sid: 7, source: 'suricata', ip: '198.51.100.4', signature: 'SID:7 ET Bar' });
    expect(reviewSID(it0, [], { signature: 'no sid' })).toBeNull();
  });
});

describe('hash routing (bookmark compatibility)', () => {
  it('parses legacy bookmarks', () => {
    expect(parseHash('#/reviews?review=abc-123')).toEqual({ name: 'reviews', params: { review: 'abc-123' } });
    expect(parseHash('#/hosts?q=eth&host=net-a/ws-1')).toEqual({ name: 'hosts', params: { q: 'eth', host: 'net-a/ws-1' } });
    expect(parseHash('#/nope')).toEqual({ name: 'overview', params: {} });
    expect(parseHash('')).toEqual({ name: 'overview', params: {} });
  });
  it('builds hashes, keeping blank l4_proto only', () => {
    expect(buildHash('reviews', { status: 'open', q: '', l4_proto: '', offset: undefined })).toBe('#/reviews?status=open&l4_proto=');
    expect(mergeParams({ a: '1', b: '2' }, { a: '', c: 3 })).toEqual({ b: '2', c: '3' });
  });
});
