package store

import (
	"net/netip"
	"strings"
	"time"
)

// Reverse-DNS bounds for get_review_detail resolved_domains. The lookup walks
// idx_dns_net_resolved_ip_observed (network_id, resolved_ip, observed_at
// DESC) over at most ReverseDNSScanRows newest rows inside the window, then
// keeps the ReverseDNSMaxDomains most recently seen distinct qnames.
const (
	ReverseDNSWindow     = 7 * 24 * time.Hour
	ReverseDNSMaxDomains = 20
	ReverseDNSScanRows   = 2000
)

// ReverseDNSTarget returns the canonical IP to reverse-resolve for a review
// and whether the lookup applies: only raw_ip reviews whose target is an IP
// literal (never the cardinality overflow placeholder or a domain).
func ReverseDNSTarget(r ReviewItemRecord) (string, bool) {
	if r.TargetType != "raw_ip" {
		return "", false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(r.Target))
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}
