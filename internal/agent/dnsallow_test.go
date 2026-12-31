package agent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

type fakeSnap struct {
	mu  sync.Mutex
	b   *protocol.AgentPolicyBundle
	sha string
}

func (f *fakeSnap) Snapshot() (*protocol.AgentPolicyBundle, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.b, f.sha
}

type fakeDNSSender struct {
	mu      sync.Mutex
	batches [][]protocol.NFTHelperDNSObservation
	err     error
	block   chan struct{}
}

func (f *fakeDNSSender) DNSAllow(ctx context.Context, req protocol.NFTHelperDNSAllowRequest) (*protocol.NFTHelperDNSAllowResponse, error) {
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batches = append(f.batches, append([]protocol.NFTHelperDNSObservation(nil), req.Observations...))
	if f.err != nil {
		return nil, f.err
	}
	return &protocol.NFTHelperDNSAllowResponse{Applied: len(req.Observations)}, nil
}

func (f *fakeDNSSender) snapshot() [][]protocol.NFTHelperDNSObservation {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]protocol.NFTHelperDNSObservation(nil), f.batches...)
}

func dnsTestBundle() *protocol.AgentPolicyBundle {
	return &protocol.AgentPolicyBundle{Content: protocol.AgentPolicyContent{
		Hosts: []protocol.PolicyHost{
			{ID: "ws-a", Role: "workstation", Mode: "enforce_whitelist"},
			{ID: "iot-o", Role: "iot", Mode: "observe"},
			{ID: "pods", Role: "server", Mode: "enforce_whitelist"},
		},
		AddressBindings: []protocol.PolicyAddressBinding{{HostID: "ws-a", IP: "192.0.2.10"}, {HostID: "iot-o", IP: "192.0.2.20"}},
		CIDRBindings:    []protocol.PolicyCIDRBinding{{HostID: "pods", CIDR: "10.42.0.0/16"}},
	}}
}

func dnsEvent(client, qname string, answers ...protocol.DNSRR) protocol.TelemetryEvent {
	return protocol.TelemetryEvent{Kind: protocol.EventKindDNSObservation, DNS: &protocol.DNSObservation{ClientIP: client, QName: qname, Answers: answers}}
}

func TestDNSAllowSyncerFilterAndExtract(t *testing.T) {
	snd := &fakeDNSSender{}
	s := NewDNSAllowSyncer(snd, &fakeSnap{b: dnsTestBundle(), sha: "s1"}, 16, 32, time.Hour, time.Second)
	s.Offer([]protocol.TelemetryEvent{
		dnsEvent("192.0.2.10", "api.example.com",
			protocol.DNSRR{RRType: "CNAME", RData: "edge.example.net", TTLSec: 30},
			protocol.DNSRR{RRType: "A", RData: "203.0.113.5", TTLSec: 300},
			protocol.DNSRR{RRType: "aaaa", RData: "2001:db8::5", TTLSec: 60}),
		dnsEvent("192.0.2.20", "api.example.com", protocol.DNSRR{RRType: "A", RData: "203.0.113.5", TTLSec: 300}), // observe host
		dnsEvent("192.0.2.10", "nx.example.com"), // no answers
		dnsEvent("10.42.7.9", "svc.example.org", protocol.DNSRR{RRType: "A", RData: "203.0.113.7", TTLSec: 10}), // CIDR-bound enforced host
		{Kind: protocol.EventKindFlowSummary},
	})
	st := s.Stats()
	if st.Queued != 2 || st.Filtered != 1 || st.Dropped != 0 {
		t.Fatalf("stats: %+v", st)
	}
	first := <-s.queue
	if first.ClientIP != "192.0.2.10" || len(first.Answers) != 2 || first.Answers[0] != (protocol.NFTHelperDNSAnswer{IP: "203.0.113.5", TTLSec: 300}) ||
		first.Answers[1].IP != "2001:db8::5" {
		t.Fatalf("extracted observation: %+v", first)
	}

	// No verified policy: nothing is relayed.
	s2 := NewDNSAllowSyncer(snd, &fakeSnap{}, 16, 32, time.Hour, time.Second)
	s2.Offer([]protocol.TelemetryEvent{dnsEvent("192.0.2.10", "api.example.com", protocol.DNSRR{RRType: "A", RData: "203.0.113.5"})})
	if st := s2.Stats(); st.Queued != 0 || st.Filtered != 1 {
		t.Fatalf("no policy must filter everything: %+v", st)
	}
}

func TestDNSAllowSyncerNonBlockingOverflow(t *testing.T) {
	snd := &fakeDNSSender{}
	s := NewDNSAllowSyncer(snd, &fakeSnap{b: dnsTestBundle(), sha: "s1"}, 4, 32, time.Hour, time.Second)
	var evs []protocol.TelemetryEvent
	for i := 0; i < 10; i++ {
		evs = append(evs, dnsEvent("192.0.2.10", fmt.Sprintf("h%d.example.com", i), protocol.DNSRR{RRType: "A", RData: "203.0.113.5", TTLSec: 60}))
	}
	done := make(chan struct{})
	go func() { s.Offer(evs); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Offer must never block on a full queue")
	}
	if st := s.Stats(); st.Queued != 4 || st.Dropped != 6 {
		t.Fatalf("overflow accounting: %+v", st)
	}
	if a := s.Adapter(); a.Name != "dns_allow" || a.Drops != 6 {
		t.Fatalf("adapter: %+v", a)
	}
}

func TestDNSAllowSyncerBatching(t *testing.T) {
	snd := &fakeDNSSender{}
	s := NewDNSAllowSyncer(snd, &fakeSnap{b: dnsTestBundle(), sha: "s1"}, 256, 32, 50*time.Millisecond, time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, nil)
	var evs []protocol.TelemetryEvent
	for i := 0; i < 70; i++ {
		evs = append(evs, dnsEvent("192.0.2.10", fmt.Sprintf("h%d.example.com", i), protocol.DNSRR{RRType: "A", RData: "203.0.113.5", TTLSec: 60}))
	}
	s.Offer(evs)
	deadline := time.Now().Add(3 * time.Second)
	for {
		total := 0
		for _, b := range snd.snapshot() {
			if len(b) > 32 {
				t.Fatalf("batch exceeds 32: %d", len(b))
			}
			total += len(b)
		}
		if total == 70 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not all observations flushed: %d", total)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if bs := snd.snapshot(); len(bs) < 3 || len(bs[0]) != 32 || len(bs[1]) != 32 {
		t.Fatalf("expected two full batches then a timed flush: %v", len(bs))
	}
	if st := s.Stats(); st.Sent != 70 || st.Applied != 70 {
		t.Fatalf("stats: %+v", st)
	}
	if a := s.Adapter(); a.Status != "ok" || a.EventsRead != 70 {
		t.Fatalf("adapter: %+v", a)
	}

	// Helper errors degrade the adapter without stopping the loop.
	snd.mu.Lock()
	snd.err = errors.New("helper down")
	snd.mu.Unlock()
	s.Offer(evs[:1])
	deadline = time.Now().Add(3 * time.Second)
	for s.Adapter().Status != "degraded" {
		if time.Now().After(deadline) {
			t.Fatal("helper failure must degrade the adapter")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDNSAllowSyncerSlowHelperNeverBlocksOffer(t *testing.T) {
	snd := &fakeDNSSender{block: make(chan struct{})}
	defer close(snd.block)
	s := NewDNSAllowSyncer(snd, &fakeSnap{b: dnsTestBundle(), sha: "s1"}, 8, 2, 10*time.Millisecond, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx, nil)
	var evs []protocol.TelemetryEvent
	for i := 0; i < 100; i++ {
		evs = append(evs, dnsEvent("192.0.2.10", fmt.Sprintf("h%d.example.com", i), protocol.DNSRR{RRType: "A", RData: "203.0.113.5", TTLSec: 60}))
	}
	start := time.Now()
	for i := 0; i < 10; i++ {
		s.Offer(evs)
	}
	if time.Since(start) > time.Second {
		t.Fatal("a stuck helper must not slow the collector")
	}
	if st := s.Stats(); st.Dropped == 0 || st.Queued+st.Dropped != 1000 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestDNSAllowSyncConfig(t *testing.T) {
	cfg := config.EnforcementConfig{DNSAllowSync: true}
	cfg.ApplyDefaults()
	if err := cfg.Validate(true); err == nil {
		t.Fatal("dns_allow_sync without enforcement.enabled must fail")
	}
	cfg.Enabled = true
	if err := cfg.Validate(true); err != nil {
		t.Fatal(err)
	}
}
