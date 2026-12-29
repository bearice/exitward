package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
)

type syncResp struct {
	body   string
	header string
}

// TestAlertSyncRejectsIncompleteSnapshots covers M5: an empty object, a
// missing/null filters field, a missing network, a missing/malformed digest
// or a mismatching ETag never clears the active server filter set or updates
// the conditional-request state; an explicit empty array with valid metadata
// still clears it.
func TestAlertSyncRejectsIncompleteSnapshots(t *testing.T) {
	var cur atomic.Pointer[syncResp]
	var lastINM atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastINM.Store(r.Header.Get("If-None-Match"))
		c := cur.Load()
		if c.header != "" {
			w.Header().Set("ETag", c.header)
		}
		_, _ = w.Write([]byte(c.body))
	}))
	defer srv.Close()
	mk := func(network string, filters []protocol.AlertControlFilter) syncResp {
		snap := protocol.AlertControlSnapshot{NetworkID: network, Filters: filters}
		snap.SHA256 = protocol.AlertFiltersDigest(filters)
		snap.ETag = `"` + snap.SHA256 + `"`
		b, _ := json.Marshal(snap)
		return syncResp{body: string(b), header: snap.ETag}
	}
	valid := mk("net-p", []protocol.AlertControlFilter{{ID: "f1", Reason: "r", Action: "drop", SID: 7}})
	ctl, err := NewAlertController(config.AlertControlConfig{})
	if err != nil {
		t.Fatal(err)
	}
	s := NewAlertSyncer(srv.Client(), srv.URL, "tok", ctl)
	cur.Store(&valid)
	if changed, err := s.SyncOnce(context.Background()); err != nil || !changed || ctl.ServerFilterCount() != 1 {
		t.Fatalf("valid: %v %v %d", changed, err, ctl.ServerFilterCount())
	}
	etag := s.etag

	empty := mk("net-p", []protocol.AlertControlFilter{})
	bad := []syncResp{
		{body: `{}`, header: valid.header},
		{body: `{"network_id":"net-p","filters":null,"sha256":"` + empty.header[1:65] + `","etag":` + empty.header + `}`, header: empty.header},
		{body: `{"network_id":"net-p","sha256":"` + empty.header[1:65] + `","etag":"` + empty.header[1:65] + `"}`, header: empty.header},
		{body: `{"network_id":"net-p","filters":{},"sha256":"x"}`, header: empty.header},
		{body: `{"network_id":"","filters":[],"sha256":"` + empty.header[1:65] + `","etag":"\"` + empty.header[1:65] + `\""}`, header: empty.header},
		{body: `{"network_id":"net-p","filters":[]}`, header: empty.header},
		{body: empty.body, header: ""},
		{body: empty.body, header: valid.header},
		mk("net-other", []protocol.AlertControlFilter{}),
	}
	for i := range bad {
		cur.Store(&bad[i])
		if changed, err := s.SyncOnce(context.Background()); err == nil || changed {
			t.Fatalf("case %d (%s): changed=%v err=%v", i, bad[i].body, changed, err)
		}
		if ctl.ServerFilterCount() != 1 || s.etag != etag || s.sha != valid.header[1:65] {
			t.Fatalf("case %d wiped state: count=%d etag=%q", i, ctl.ServerFilterCount(), s.etag)
		}
	}
	// The next request still revalidates with the last good ETag.
	cur.Store(&empty)
	if changed, err := s.SyncOnce(context.Background()); err != nil || !changed || ctl.ServerFilterCount() != 0 {
		t.Fatalf("explicit empty array must clear: %v %v %d", changed, err, ctl.ServerFilterCount())
	}
	if lastINM.Load() != etag {
		t.Fatalf("If-None-Match = %v, want %s", lastINM.Load(), etag)
	}
}
