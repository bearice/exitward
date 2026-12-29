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
	defer f.Close()

	evs, cur1, _, err := f.ReadBatch(10, 1<<20)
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

	evs, cur2, _, err := f.ReadBatch(10, 1<<20)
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
	evs, cur3, _, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || f.CaptureDrops() != 7 {
		t.Fatalf("expected copytruncate recovery & capture drops=7, got %d events drops=%d", len(evs), f.CaptureDrops())
	}
	f.CommitCursor(cur3)

	// Simulate copytruncate + regrowth BEYOND saved offset (prefix fingerprint must detect it!).
	regrown1 := `{"timestamp":"2026-12-28T10:00:06.000000+0000","flow_id":43,"event_type":"tls","src_ip":"192.0.2.10","src_port":51236,"dest_ip":"198.51.100.74","dest_port":443,"proto":"TCP","tls":{"sni":"regrown1.example.org"}}` + "\n"
	regrown2 := `{"timestamp":"2026-12-28T10:00:07.000000+0000","flow_id":44,"event_type":"tls","src_ip":"192.0.2.10","src_port":51237,"dest_ip":"198.51.100.75","dest_port":443,"proto":"TCP","tls":{"sni":"regrown2.example.org"}}` + "\n"
	if err := os.WriteFile(evePath, []byte(regrown1+regrown2), 0o640); err != nil {
		t.Fatal(err)
	}
	evs, cur3b, _, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[0].L7.SNI != "regrown1.example.org" || evs[1].L7.SNI != "regrown2.example.org" {
		t.Fatalf("expected rapid copytruncate+regrowth recovery of 2 events, got %+v", evs)
	}
	f.CommitCursor(cur3b)

	// Simulate unread tail appended to old inode BEFORE rename rotation + new file created.
	tail1 := `{"timestamp":"2026-12-28T10:00:08.000000+0000","flow_id":45,"event_type":"tls","src_ip":"192.0.2.10","src_port":51238,"dest_ip":"198.51.100.76","dest_port":443,"proto":"TCP","tls":{"sni":"old-tail.example.org"}}` + "\n"
	fhTail, err := os.OpenFile(evePath, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fhTail.WriteString(tail1)
	_ = fhTail.Close()

	_ = os.Rename(evePath, evePath+".1")
	line4 := `{"timestamp":"2026-12-28T10:00:09.000000+0000","flow_id":99,"event_type":"dns","src_ip":"192.0.2.1","src_port":53,"dest_ip":"192.0.2.10","dest_port":54321,"proto":"UDP","dns":{"version":3,"type":"response","rcode":"NOERROR","queries":[{"rrname":"v3.example.org","rrtype":"A"}],"answers":[{"rrname":"v3.example.org","rrtype":"A","ttl":120,"rdata":"198.51.100.88"}]}}` + "\n"
	line5 := `{"timestamp":"2026-12-28T10:00:10.000000+0000","flow_id":100,"event_type":"dns","src_ip":"192.0.2.1","src_port":53,"dest_ip":"192.0.2.10","dest_port":54322,"proto":"UDP","dns":{"version":2,"type":"answer","rrname":"v2.example.org","rrtype":"A","rcode":"NOERROR","answers":[{"rrname":"v2.example.org","rrtype":"A","ttl":60,"rdata":"198.51.100.89"}]}}` + "\n"
	if err := os.WriteFile(evePath, []byte(line4+line5), 0o640); err != nil {
		t.Fatal(err)
	}

	// First ReadBatch must drain unread tail from old FD and report hasMore=true!
	evsTail, curTail, hasMoreTail, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(evsTail) != 1 || evsTail[0].L7.SNI != "old-tail.example.org" || !hasMoreTail {
		t.Fatalf("expected old-tail drained before rotation switch with hasMore=true, got %+v hasMore=%v", evsTail, hasMoreTail)
	}
	// Simulate failed append (do NOT commit yet): retry must re-read old-tail cleanly!
	evsRetry, curRetry, _, err := f.ReadBatch(10, 1<<20)
	if err != nil || len(evsRetry) != 1 || evsRetry[0].L7.SNI != "old-tail.example.org" || curRetry != curTail {
		t.Fatalf("expected uncommitted retry to re-read old-tail, got %+v err=%v", evsRetry, err)
	}
	f.CommitCursor(curTail)

	// Next ReadBatch switches to new inode and reads line4 + line5 (and tests byte-limit hasMore).
	evsSmall, curSmall, hasMoreSmall, err := f.ReadBatch(10, 200)
	if err != nil || len(evsSmall) != 1 || !hasMoreSmall {
		t.Fatalf("expected byte-limited batch to return 1 event with hasMore=true, got %d hasMore=%v err=%v", len(evsSmall), hasMoreSmall, err)
	}
	f.CommitCursor(curSmall)

	evsRest, curRest, hasMoreRest, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	f.CommitCursor(curRest)
	if hasMoreRest || len(evsRest) != 1 || evsSmall[0].Kind != protocol.EventKindDNSObservation || evsSmall[0].DNS.QName != "v3.example.org" || evsSmall[0].DNS.ClientIP != "192.0.2.10" || len(evsSmall[0].DNS.Answers) != 1 || evsRest[0].DNS.QName != "v2.example.org" {
		t.Fatalf("expected Suricata DNS v3 (response) and v2 (answer) parse, got small=%+v rest=%+v hasMore=%v", evsSmall, evsRest, hasMoreRest)
	}
}

func TestFollowerStartAtEndAndAlertEgressFiltering(t *testing.T) {
	dir := t.TempDir()
	evePath := filepath.Join(dir, "eve.json")

	oldLine := `{"timestamp":"2026-12-28T09:00:00.000000+0000","flow_id":1,"event_type":"tls","src_ip":"192.0.2.10","src_port":50000,"dest_ip":"198.51.100.10","dest_port":443,"proto":"TCP","tls":{"sni":"old.example.org"}}` + "\n"
	if err := os.WriteFile(evePath, []byte(oldLine), 0o640); err != nil {
		t.Fatal(err)
	}
	f, err := NewFollower(evePath, "sensor-a", "run-1", "lan-pre-nat", []string{"192.0.2.0/24"}, 1<<20, Cursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.SetStartAtEnd(true)

	// First read must skip oldLine and seek to EOF.
	evs, cur, _, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 0 || cur.Offset != int64(len(oldLine)) {
		t.Fatalf("expected start_at_end seek to %d with 0 events, got offset=%d events=%d", len(oldLine), cur.Offset, len(evs))
	}
	f.CommitCursor(cur)

	// Append east-west alert (dropped), multicast alert (dropped), and external alert (kept with SID metadata).
	eastWestAlert := `{"timestamp":"2026-12-28T10:01:00.000000+0000","flow_id":2,"event_type":"alert","src_ip":"192.0.2.1","src_port":40000,"dest_ip":"192.0.2.10","dest_port":8440,"proto":"TCP","alert":{"signature_id":3300303,"signature":"Internal HTTP","category":"Policy","severity":1}}` + "\n"
	mcastAlert := `{"timestamp":"2026-12-28T10:01:01.000000+0000","flow_id":3,"event_type":"alert","src_ip":"192.0.2.10","src_port":5353,"dest_ip":"224.0.0.251","dest_port":5353,"proto":"UDP","alert":{"signature_id":3300153,"signature":"mDNS","category":"Policy","severity":2}}` + "\n"
	extAlert := `{"timestamp":"2026-12-28T10:01:02.000000+0000","flow_id":4,"event_type":"alert","src_ip":"192.0.2.10","src_port":51000,"dest_ip":"203.0.113.50","dest_port":443,"proto":"TCP","alert":{"signature_id":900123,"signature":"Test C2","category":"Malware","severity":1}}` + "\n"
	fh, err := os.OpenFile(evePath, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fh.WriteString(eastWestAlert + mcastAlert + extAlert)
	_ = fh.Close()

	evs, cur2, _, err := f.ReadBatch(10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	f.CommitCursor(cur2)
	if len(evs) != 1 || evs[0].Kind != protocol.EventKindExternalSignal || evs[0].Signal.Indicator != "203.0.113.50" || evs[0].Signal.Metadata["sid"] != "900123" {
		t.Fatalf("expected only external alert with sid=900123, got %+v", evs)
	}
}
