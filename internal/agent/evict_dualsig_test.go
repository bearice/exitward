package agent

import (
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/protocol/policytest"
)

func TestFlowEvictorDualModeRejectsEachTamperedSignature(t *testing.T) {
	f := newEvictFixture(t)
	ml := policytest.NewMLKey(t)
	ws := protocol.PolicyHost{ID: "ws-1", Role: "workstation", Mode: "enforce_whitelist"}
	valid := policytest.AddMLDSA65(t, f.env(1, []protocol.PolicyHost{ws}), ml)
	tampers := policytest.MLDSATampers(t, valid, ml)
	for k, v := range policytest.EdTampers(t, valid) {
		tampers[k] = v
	}
	for name, env := range tampers {
		ev, err := NewFlowEvictor(EvictorOptions{Trust: policytest.DualTrust(t, f.pub, ml), MaxClockSkew: time.Minute, Now: f.now})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ev.policyFor(env, f.now()); err == nil {
			t.Errorf("evictor accepted %s", name)
		}
	}
	ev, _ := NewFlowEvictor(EvictorOptions{Trust: policytest.DualTrust(t, f.pub, ml), MaxClockSkew: time.Minute, Now: f.now})
	if _, err := ev.policyFor(valid, f.now()); err != nil {
		t.Fatal(err)
	}
	ed, _ := NewFlowEvictor(EvictorOptions{Trust: policytest.EdTrustWithML(t, f.pub, ml), MaxClockSkew: time.Minute, Now: f.now})
	if _, err := ed.policyFor(valid.WithoutMLDSA65(), f.now()); err != nil {
		t.Fatalf("ed25519 mode rejected legacy envelope: %v", err)
	}
}
