package config

import "testing"

func TestEnforcementConfig(t *testing.T) {
	var c EnforcementConfig
	c.ApplyDefaults()
	if c.Enabled || c.HelperSocket != DefaultNFTHelperSocket || c.TimeoutSec != 10 {
		t.Fatalf("defaults %+v", c)
	}
	if err := c.Validate(false); err != nil {
		t.Fatalf("disabled must validate: %v", err)
	}
	c.Enabled = true
	if c.Validate(false) == nil {
		t.Fatal("enforcement without policy_sync must fail")
	}
	if err := c.Validate(true); err != nil {
		t.Fatal(err)
	}
	c.HelperSocket = "relative.sock"
	if c.Validate(true) == nil {
		t.Fatal("relative socket must fail")
	}
	c.HelperSocket, c.TimeoutSec = DefaultNFTHelperSocket, 0
	if c.Validate(true) == nil {
		t.Fatal("timeout 0 must fail")
	}
}
