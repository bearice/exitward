import { describe, expect, it } from 'vitest';
import { cidrList } from './lists';
import { buildExemptionBody, buildSuppressionBody, type SuppressionForm } from './suppression';

const form = (patch: Partial<SuppressionForm>): SuppressionForm => ({
  network_id: 'net-a', source: 'suricata', match_kind: 'sid', match_value: '', scope_type: 'host', scope_id: 'ws-1',
  target_type: 'domain_exact', target_value: 'x.example', ttl_sec: 86400, reason: 'benign', ...patch,
});

describe('buildSuppressionBody', () => {
  it('normalizes SID values', () => {
    expect(buildSuppressionBody(form({ match_value: 'SID:2027865' })).match_value).toBe('2027865');
    expect(() => buildSuppressionBody(form({ match_value: 'abc' }))).toThrow(/positive integer/);
  });
  it('signature_prefix strips a leading SID:n and enforces 4 characters', () => {
    const b = buildSuppressionBody(form({ match_kind: 'signature_prefix', match_value: 'SID:2027865 ET POLICY Example Family' }));
    expect(b).toMatchObject({ match_kind: 'signature_prefix', match_value: 'ET POLICY Example Family' });
    expect(() => buildSuppressionBody(form({ match_kind: 'signature_prefix', match_value: 'SID:1 ET' }))).toThrow(/at least 4 characters/);
  });
  it('network scope uses the network id; any target clears the value', () => {
    const b = buildSuppressionBody(form({ match_kind: 'scenario_exact', match_value: 'crowdsecurity/ssh-bf', scope_type: 'network', scope_id: '', target_type: 'any', target_value: 'ignored' }));
    expect(b).toMatchObject({ scope_id: 'net-a', target_value: '', match_value: 'crowdsecurity/ssh-bf' });
  });
});

describe('flow exemption dst_cidrs', () => {
  it('cidrList trims, splits on comma / whitespace / newline and dedupes', () => {
    expect(cidrList(' 192.0.2.0/24,\n2001:db8::/32  192.0.2.0/24 ,, ')).toEqual(['192.0.2.0/24', '2001:db8::/32']);
  });
  it('dst_cidrs is sent only when non-empty', () => {
    const base = { network_id: 'net-a', scope_type: 'host', scope_id: ' ws-1 ', proto: 'udp', src_ports: '', dst_ports: '3478, 19302', src_port_ranges: '', dst_port_ranges: '30300-30599', skip_baseline: 'true', ttl_sec: '0', reason: ' p2p ' };
    expect(buildExemptionBody({ ...base, dst_cidrs: '' })).not.toHaveProperty('dst_cidrs');
    expect(buildExemptionBody({ ...base, dst_cidrs: '198.51.100.0/24\n198.51.100.0/24' })).toEqual({
      network_id: 'net-a', scope_type: 'host', scope_id: 'ws-1', proto: 'udp', src_ports: [], dst_ports: [3478, 19302],
      src_port_ranges: [], dst_port_ranges: ['30300-30599'], skip_baseline: true, ttl_sec: 0, reason: 'p2p', dst_cidrs: ['198.51.100.0/24'],
    });
  });
});
