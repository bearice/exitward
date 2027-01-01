package dnsrpz

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol/policytest"
)

func TestRPZDualModeRejectsEachTamperedSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ml := policytest.NewMLKey(t)
	now := time.Now().UTC().Truncate(time.Second)
	valid := policytest.AddMLDSA65(t, signedEnv(t, priv, pub, 1, now, fixtureRules("")), ml)
	tampers := policytest.MLDSATampers(t, valid, ml)
	for k, v := range policytest.EdTampers(t, valid) {
		tampers[k] = v
	}
	dir := t.TempDir()
	x, err := New(Options{Path: filepath.Join(dir, "z.rpz"), StatePath: filepath.Join(dir, "st.json"), Trust: policytest.DualTrust(t, pub, ml),
		MaxClockSkew: time.Minute, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for name, env := range tampers {
		if err := x.Export(context.Background(), env); err == nil {
			t.Errorf("rpz exported %s", name)
		}
		if _, err := os.Stat(filepath.Join(dir, "z.rpz")); err == nil {
			t.Fatalf("%s published a zone", name)
		}
	}
	if err := x.Export(context.Background(), valid); err != nil {
		t.Fatal(err)
	}
}
