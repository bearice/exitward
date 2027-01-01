package proxy

import (
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/protocol/policytest"
)

func TestProxyDualModeRejectsEachTamperedSignature(t *testing.T) {
	ml := policytest.NewMLKey(t)
	e := newE2EClock(t, "", "", nil, func(o *Options) { o.Trust = policytest.DualTrust(t, o.PublicKey, ml) })
	now := time.Now().UTC().Truncate(time.Second)
	valid := policytest.AddMLDSA65(t, signEnvelope(t, e.priv, mkBundle(e.pub, bundleSpec{rev: 1, issued: now, hosts: []protocol.PolicyHost{wsHost}, addrs: []protocol.PolicyAddressBinding{wsBind}})), ml)
	tampers := policytest.MLDSATampers(t, valid, ml)
	for k, v := range policytest.EdTampers(t, valid) {
		tampers[k] = v
	}
	for name, env := range tampers {
		if _, err := e.srv.ActivateEnvelope(env); err == nil {
			t.Errorf("proxy accepted %s", name)
		}
		if e.srv.ActiveBundleSHA256() != "" {
			t.Fatalf("%s activated a generation", name)
		}
	}
	if d, err := e.srv.ActivateEnvelope(valid); err != nil || d != valid.SHA256 {
		t.Fatalf("valid dual envelope: %v", err)
	}
}

func TestProxyEd25519ModeIgnoresMLDSA(t *testing.T) {
	ml := policytest.NewMLKey(t)
	e := newE2EClock(t, "", "", nil, func(o *Options) { o.Trust = policytest.EdTrustWithML(t, o.PublicKey, ml) })
	now := time.Now().UTC().Truncate(time.Second)
	valid := policytest.AddMLDSA65(t, signEnvelope(t, e.priv, mkBundle(e.pub, bundleSpec{rev: 1, issued: now})), ml)
	if _, err := e.srv.ActivateEnvelope(policytest.MLDSATampers(t, valid, ml)["mldsa_flipped_bit"]); err != nil {
		t.Fatal(err)
	}
}
