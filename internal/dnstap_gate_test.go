package integration_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/adapters/dnstap"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/store"
)

// TestDNSTapToTIHitGate drives dnstap frames through the receiver and the
// correlator: the dnstap DNS observation attributes a later raw flow to its
// domain, which matches a domain-scoped external decision (ti_hit).
func TestDNSTapToTIHitGate(t *testing.T) {
	eachStore(t, func(t *testing.T, st store.Store) {
		ctx := context.Background()
		cfg := tiConfig("http://127.0.0.1:9")
		now := time.Now().UTC()
		mustT(t, st.ApplyExternalDecisionDelta(ctx, "lapi-test", tiNet, []store.ExternalDecisionRecord{
			{DecisionID: "77", Origin: "lists", Scope: "domain", Value: "c2.example.org", Scenario: "lists:c2", ExpiresAt: now.Add(time.Hour)},
		}, nil, true, 1, now))

		rx, err := dnstap.New(dnstap.Options{ListenAddr: "tcp://127.0.0.1:0", LocalCIDRs: cfg.Networks[0].LocalCIDRs, SensorInstanceID: "dnstap-1"})
		if err != nil {
			t.Fatal(err)
		}
		at := now.Add(-2 * time.Minute)
		msg := dnstap.BuildDNSResponse(1, 0, "c2.example.org", dnstap.TypeA, []dnstap.RR{
			{Name: "c2.example.org", Type: dnstap.TypeA, TTL: 300, Addr: netip.MustParseAddr("203.0.113.77")},
		})
		client := netip.MustParseAddr("192.0.2.21").As4()
		resolver := netip.MustParseAddr("192.0.2.1").As4()
		frame := dnstap.EncodeFrame(&dnstap.Frame{Message: &dnstap.Message{
			Type: dnstap.MessageClientResponse, SocketFamily: dnstap.SocketFamilyINET,
			QueryAddress: client[:], ResponseAddress: resolver[:],
			ResponseTimeSec: uint64(at.Unix()), ResponseMessage: msg,
		}})
		if !rx.HandleFrame(frame, now) {
			t.Fatalf("frame not queued (parse errors %d)", rx.ParseErrors())
		}
		events := rx.Drain(10)
		if len(events) != 1 {
			t.Fatalf("drained %d events", len(events))
		}

		e := &tiEnv{st: st, cor: correlator.New(st, cfg), gw: &authz.AgentPrincipal{AgentID: "gw-ti", NetworkID: tiNet, Name: "GW TI", Role: "ingest_only"}}
		mustT(t, e.cor.SeedStaticInventory(ctx))
		e.ingest(t, events...)
		recs, err := st.LookupRecentDNS(ctx, tiNet, "ws-1", "203.0.113.77", at.Add(time.Second), time.Hour)
		if err != nil || len(recs) != 1 || recs[0].QName != "c2.example.org" || recs[0].DNSTTLSec != 300 || recs[0].SensorSource != "dnstap-1" {
			t.Fatalf("dnstap dns observation not stored: %+v %v", recs, err)
		}
		e.ingest(t, tiFlow(at.Add(time.Second), "192.0.2.21", "203.0.113.77", 443))
		if _, ok := tiReviews(t, st)["ws-1|c2.example.org"]; !ok {
			t.Fatalf("expected domain ti_hit via dnstap attribution, have %v", mapKeys(tiReviews(t, st)))
		}
		if rev, err := st.GetLatestRevision(ctx, tiNet); err == nil && rev != nil {
			t.Fatal("ti_hit must not publish policy revisions")
		}
	})
}
