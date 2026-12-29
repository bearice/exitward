package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/bearice/exitward/internal/adapters/conntrack"
	"github.com/bearice/exitward/internal/agent"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/spool"
)

func TestBuildHealthReportsConntrackAdapter(t *testing.T) {
	sp, err := spool.Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	off, _ := agent.NewAlertController(config.AlertControlConfig{})
	cw, err := conntrack.NewWatcher(conntrack.Config{LocalCIDRs: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	h := buildHealth(sp, nil, "", nil, nil, nil, cw, off)
	if len(h.AdapterStatuses) != 1 {
		t.Fatalf("adapters: %+v", h.AdapterStatuses)
	}
	a := h.AdapterStatuses[0]
	if a.Name != "conntrack_netlink" || a.Status != "ok" || a.Drops != 0 {
		t.Fatalf("conntrack adapter: %+v", a)
	}
	raw, _ := json.Marshal(h)
	if !strings.Contains(string(raw), `"name":"conntrack_netlink"`) || strings.Contains(string(raw), `"drops"`) {
		t.Fatalf("health json: %s", raw)
	}
	// Disabled conntrack adds no adapter entry.
	if h := buildHealth(sp, nil, "", nil, nil, nil, nil, off); len(h.AdapterStatuses) != 0 {
		t.Fatalf("unexpected adapters: %+v", h.AdapterStatuses)
	}
}
