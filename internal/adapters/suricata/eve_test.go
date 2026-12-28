package suricata

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bearice/exitward/internal/protocol"
)

func TestFollowerHandlesPartialLinesRotationAndCopytruncate(t *testing.T) {
	dir := t.TempDir()
	evePath := filepath.Join(dir, "eve.json")

	line1 := `{"timestamp":"2026-12-28T10:00:00.000000+0000","flow_id":90071992547409931,"event_type":"tls","src_ip":"192.0.2.10","src_port":51234,"dest_ip":"198.51.100.72","dest_port":443,"proto":"TCP","tls":{"sni":"api.example.org","version":"TLS 1.3","ja4":"t13d1516h2"}}` + "\n"
	partial := `{"timestamp":"2026-12-28T10:00:01.000000+0000","flow_id":90071992547409932,"event_type":"quic"`
	if err := os.WriteFile(evePath, []byte(line1+partial), 0o640); err != nil {
		t.Fatal(err)
	}

	f, err := NewFollower(evePath, "sensor-a", "run-1", "lan-pre-nat", []string{"192.0.2.0/24"}, 1<<20, Cursor{})
	if err != nil {
		t.Fatal(err)
	}

	evs, cur1, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 {
		t.Fatalf("want 1 complete event, got %d", len(evs))
	}
	if evs[0].SensorFlowID != "90071992547409931" {
		t.Fatalf("lossless 64-bit flow_id failed: got %q", evs[0].SensorFlowID)
	}
	if cur1.Offset != int64(len(line1)) {
		t.Fatalf("cursor advanced past partial line: got %d want %d", cur1.Offset, len(line1))
	}
	// Cursor must not mutate internally until CommitCursor is called.
	if f.Cursor().Offset != 0 {
		t.Fatalf("follower mutated cursor before CommitCursor")
	}
	f.CommitCursor(cur1)

	rest := `,"src_ip":"192.0.2.10","src_port":51235,"dest_ip":"198.51.100.73","dest_port":443,"proto":"UDP","quic":{"sni":"quic.example.org","version":"1"}}` + "\n"
	fh, err := os.OpenFile(evePath, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fh.WriteString(rest)
	_ = fh.Close()

	evs, cur2, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Kind != protocol.EventKindL7Observation || evs[0].L7.AppProto != "quic" {
		t.Fatalf("expected completed QUIC event, got %+v", evs)
	}
	f.CommitCursor(cur2)

	// Simulate copytruncate (smaller file size, same inode).
	line3 := `{"timestamp":"2026-12-28T10:00:05.000000+0000","flow_id":42,"event_type":"stats","stats":{"capture":{"kernel_packets":1000,"kernel_drops":7}}}` + "\n"
	if err := os.WriteFile(evePath, []byte(line3), 0o640); err != nil {
		t.Fatal(err)
	}
	evs, cur3, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || f.CaptureDrops() != 7 {
		t.Fatalf("expected copytruncate recovery & capture drops=7, got %d events drops=%d", len(evs), f.CaptureDrops())
	}
	f.CommitCursor(cur3)

	// Simulate rename rotation + Suricata 8 DNS v3 detailed answer with queries[].rrname.
	_ = os.Rename(evePath, evePath+".1")
	line4 := `{"timestamp":"2026-12-28T10:00:09.000000+0000","flow_id":99,"event_type":"dns","src_ip":"192.0.2.1","src_port":53,"dest_ip":"192.0.2.10","dest_port":54321,"proto":"UDP","dns":{"version":3,"type":"answer","rcode":"NOERROR","queries":[{"rrname":"v3.example.org","rrtype":"A"}],"answers":[{"rrname":"v3.example.org","rrtype":"A","ttl":120,"rdata":"198.51.100.88"}]}}` + "\n"
	if err := os.WriteFile(evePath, []byte(line4), 0o640); err != nil {
		t.Fatal(err)
	}
	evs, cur4, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	f.CommitCursor(cur4)
	if len(evs) != 1 || evs[0].Kind != protocol.EventKindDNSObservation || evs[0].DNS.QName != "v3.example.org" || evs[0].DNS.ClientIP != "192.0.2.10" || len(evs[0].DNS.Answers) != 1 {
		t.Fatalf("expected Suricata 8 DNS v3 parse, got %+v", evs)
	}
}
