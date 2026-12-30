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
	// src_port is carried so the server can normalize response-direction alerts.
	if evs[0].Signal.SrcPort != 51000 || evs[0].Signal.DstPort != 443 {
		t.Fatalf("alert ports: src=%d dst=%d", evs[0].Signal.SrcPort, evs[0].Signal.DstPort)
	}
}

func TestParseAlertL7DomainExtraction(t *testing.T) {
	prefixes := []string{"192.0.2.0/24"}
	f, err := NewFollower(filepath.Join(t.TempDir(), "unused.json"), "sensor-a", "run-1", "lan-pre-nat", prefixes, 1<<20, Cursor{})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		line       string
		wantInd    string
		wantDomain string
		wantSource string
	}{
		{
			name:       "tls_sni",
			line:       `{"timestamp":"2026-12-28T10:00:00.000000+0000","flow_id":101,"event_type":"alert","src_ip":"192.0.2.10","src_port":51000,"dest_ip":"198.51.100.10","dest_port":443,"proto":"TCP","alert":{"signature_id":3301086,"signature":"TLS Policy Alert","category":"Policy","severity":2},"tls":{"sni":"CDN.Example.COM.","version":"TLS 1.3"}}`,
			wantInd:    "198.51.100.10",
			wantDomain: "cdn.example.com",
			wantSource: "tls_sni",
		},
		{
			name:       "quic_sni",
			line:       `{"timestamp":"2026-12-28T10:00:01.000000+0000","flow_id":102,"event_type":"alert","src_ip":"192.0.2.10","src_port":51001,"dest_ip":"198.51.100.11","dest_port":443,"proto":"UDP","alert":{"signature_id":3312700,"signature":"QUIC Alert","category":"Policy","severity":2},"quic":{"sni":"QUIC.Example.ORG"}}`,
			wantInd:    "198.51.100.11",
			wantDomain: "quic.example.org",
			wantSource: "quic_sni",
		},
		{
			name:       "http_host_with_port",
			line:       `{"timestamp":"2026-12-28T10:00:02.000000+0000","flow_id":103,"event_type":"alert","src_ip":"192.0.2.10","src_port":51002,"dest_ip":"198.51.100.12","dest_port":8443,"proto":"TCP","alert":{"signature_id":3301087,"signature":"HTTP Alert","category":"Policy","severity":2},"http":{"hostname":"App.Example.NET:8443","http_method":"GET","status":200}}`,
			wantInd:    "198.51.100.12",
			wantDomain: "app.example.net",
			wantSource: "http_host",
		},
		{
			name:       "http_host_ipv6_bracketed_ignored",
			line:       `{"timestamp":"2026-12-28T10:00:03.000000+0000","flow_id":104,"event_type":"alert","src_ip":"192.0.2.10","src_port":51003,"dest_ip":"198.51.100.13","dest_port":8080,"proto":"TCP","alert":{"signature_id":3301088,"signature":"HTTP IPv6 Host","category":"Policy","severity":3},"http":{"hostname":"[2001:db8::1]:8080"}}`,
			wantInd:    "198.51.100.13",
			wantDomain: "",
			wantSource: "",
		},
		{
			name:       "http_host_ipv4_with_port_ignored",
			line:       `{"timestamp":"2026-12-28T10:00:04.000000+0000","flow_id":105,"event_type":"alert","src_ip":"192.0.2.10","src_port":51004,"dest_ip":"203.0.113.42","dest_port":8080,"proto":"TCP","alert":{"signature_id":3301089,"signature":"HTTP IPv4 Host","category":"Policy","severity":3},"http":{"hostname":"203.0.113.42:8080"}}`,
			wantInd:    "203.0.113.42",
			wantDomain: "",
			wantSource: "",
		},
		{
			name:       "http_host_malformed_url_rejected",
			line:       `{"timestamp":"2026-12-28T10:00:04.100000+0000","flow_id":1051,"event_type":"alert","src_ip":"192.0.2.10","src_port":51004,"dest_ip":"203.0.113.42","dest_port":80,"proto":"TCP","alert":{"signature_id":3301089,"signature":"HTTP URL Host","category":"Policy","severity":3},"http":{"hostname":"http://example.com"}}`,
			wantInd:    "203.0.113.42",
			wantDomain: "",
			wantSource: "",
		},
		{
			name:       "http_host_non_numeric_port_rejected",
			line:       `{"timestamp":"2026-12-28T10:00:04.200000+0000","flow_id":1052,"event_type":"alert","src_ip":"192.0.2.10","src_port":51004,"dest_ip":"203.0.113.42","dest_port":80,"proto":"TCP","alert":{"signature_id":3301089,"signature":"HTTP Bad Port","category":"Policy","severity":3},"http":{"hostname":"example.com:notaport"}}`,
			wantInd:    "203.0.113.42",
			wantDomain: "",
			wantSource: "",
		},
		{
			name:       "http_host_port_with_path_rejected",
			line:       `{"timestamp":"2026-12-28T10:00:04.300000+0000","flow_id":1053,"event_type":"alert","src_ip":"192.0.2.10","src_port":51004,"dest_ip":"203.0.113.42","dest_port":80,"proto":"TCP","alert":{"signature_id":3301089,"signature":"HTTP Port Path","category":"Policy","severity":3},"http":{"hostname":"example.com:80/foo"}}`,
			wantInd:    "203.0.113.42",
			wantDomain: "",
			wantSource: "",
		},
		{
			name:       "http_host_out_of_range_port_rejected",
			line:       `{"timestamp":"2026-12-28T10:00:04.400000+0000","flow_id":1054,"event_type":"alert","src_ip":"192.0.2.10","src_port":51004,"dest_ip":"203.0.113.42","dest_port":80,"proto":"TCP","alert":{"signature_id":3301089,"signature":"HTTP Port 99999","category":"Policy","severity":3},"http":{"hostname":"example.com:99999"}}`,
			wantInd:    "203.0.113.42",
			wantDomain: "",
			wantSource: "",
		},
		{
			name:       "http_host_zero_port_rejected",
			line:       `{"timestamp":"2026-12-28T10:00:04.500000+0000","flow_id":1055,"event_type":"alert","src_ip":"192.0.2.10","src_port":51004,"dest_ip":"203.0.113.42","dest_port":80,"proto":"TCP","alert":{"signature_id":3301089,"signature":"HTTP Port 0","category":"Policy","severity":3},"http":{"hostname":"example.com:0"}}`,
			wantInd:    "203.0.113.42",
			wantDomain: "",
			wantSource: "",
		},
		{
			name:       "dns_v2_rrname",
			line:       `{"timestamp":"2026-12-28T10:00:05.000000+0000","flow_id":106,"event_type":"alert","src_ip":"192.0.2.10","src_port":51005,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","alert":{"signature_id":3301090,"signature":"DNS v2 Alert","category":"Policy","severity":2},"dns":{"version":2,"type":"query","rrname":"Query-V2.Example.COM."}}`,
			wantInd:    "198.51.100.53",
			wantDomain: "query-v2.example.com",
			wantSource: "dns_qname",
		},
		{
			name:       "dns_v3_queries",
			line:       `{"timestamp":"2026-12-28T10:00:06.000000+0000","flow_id":107,"event_type":"alert","src_ip":"192.0.2.10","src_port":51006,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","alert":{"signature_id":3301091,"signature":"DNS v3 Alert","category":"Policy","severity":2},"dns":{"version":3,"type":"query","queries":[{"rrname":"Query-V3.Example.ORG","rrtype":"A"}]}}`,
			wantInd:    "198.51.100.53",
			wantDomain: "query-v3.example.org",
			wantSource: "dns_qname",
		},
		{
			name:       "dns_alert_singular_query_array",
			line:       `{"timestamp":"2026-12-28T10:00:06.500000+0000","flow_id":1071,"event_type":"alert","src_ip":"192.0.2.10","src_port":51006,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","alert":{"signature_id":3301091,"signature":"DNS Singular Query Alert","category":"Policy","severity":2},"dns":{"query":[{"type":"query","rrname":"Singular-Query.Example.NET.","rrtype":"A"}]}}`,
			wantInd:    "198.51.100.53",
			wantDomain: "singular-query.example.net",
			wantSource: "dns_qname",
		},
		{
			name:       "dns_skips_invalid_rrname_to_valid_answer",
			line:       `{"timestamp":"2026-12-28T10:00:06.800000+0000","flow_id":1072,"event_type":"alert","src_ip":"192.0.2.10","src_port":51006,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","alert":{"signature_id":3301091,"signature":"DNS Invalid Candidate Fallback","category":"Policy","severity":2},"dns":{"rrname":".","queries":[{"rrname":"198.51.100.53"}],"query":[{"rrname":"."}],"answers":[{"rrname":"."},{"rrname":"Recovered.Example.ORG"}]}}`,
			wantInd:    "198.51.100.53",
			wantDomain: "recovered.example.org",
			wantSource: "dns_qname",
		},
		{
			name:       "priority_tls_over_quic_http_dns",
			line:       `{"timestamp":"2026-12-28T10:00:07.000000+0000","flow_id":108,"event_type":"alert","src_ip":"192.0.2.10","src_port":51007,"dest_ip":"198.51.100.14","dest_port":443,"proto":"TCP","alert":{"signature_id":3301092,"signature":"Multi L7","category":"Policy","severity":2},"tls":{"sni":"tls.example.com"},"quic":{"sni":"quic.example.com"},"http":{"hostname":"http.example.com:443"},"dns":{"rrname":"dns.example.com"}}`,
			wantInd:    "198.51.100.14",
			wantDomain: "tls.example.com",
			wantSource: "tls_sni",
		},
		{
			name:       "invalid_tls_sni_falls_through_to_http_host",
			line:       `{"timestamp":"2026-12-28T10:00:08.000000+0000","flow_id":109,"event_type":"alert","src_ip":"192.0.2.10","src_port":51008,"dest_ip":"198.51.100.15","dest_port":443,"proto":"TCP","alert":{"signature_id":3301093,"signature":"IP SNI Fallback","category":"Policy","severity":2},"tls":{"sni":"198.51.100.15"},"http":{"hostname":"fallback.example.com:443"}}`,
			wantInd:    "198.51.100.15",
			wantDomain: "fallback.example.com",
			wantSource: "http_host",
		},
		{
			name:       "alert_without_l7_fields",
			line:       `{"timestamp":"2026-12-28T10:00:09.000000+0000","flow_id":110,"event_type":"alert","src_ip":"192.0.2.10","src_port":51009,"dest_ip":"203.0.113.42","dest_port":443,"proto":"TCP","alert":{"signature_id":3301094,"signature":"Raw IP Alert","category":"Malware","severity":1}}`,
			wantInd:    "203.0.113.42",
			wantDomain: "",
			wantSource: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev, ok, err := ParseEveLine([]byte(tc.line), "sensor-a", "run-1", "lan-pre-nat", f.localPrefixes)
			if err != nil {
				t.Fatalf("ParseEveLine error: %v", err)
			}
			if !ok || ev.Kind != protocol.EventKindExternalSignal || ev.Signal == nil {
				t.Fatalf("expected external_signal event, got ok=%v ev=%+v", ok, ev)
			}
			if ev.Signal.Indicator != tc.wantInd {
				t.Errorf("Indicator = %q, want %q", ev.Signal.Indicator, tc.wantInd)
			}
			if ev.Signal.Domain != tc.wantDomain {
				t.Errorf("Domain = %q, want %q", ev.Signal.Domain, tc.wantDomain)
			}
			if ev.Signal.DomainSource != tc.wantSource {
				t.Errorf("DomainSource = %q, want %q", ev.Signal.DomainSource, tc.wantSource)
			}
			if tc.wantDomain != "" {
				if ev.Signal.Metadata["domain"] != tc.wantDomain {
					t.Errorf("Metadata[domain] = %q, want %q", ev.Signal.Metadata["domain"], tc.wantDomain)
				}
				if ev.Signal.Metadata["domain_source"] != tc.wantSource {
					t.Errorf("Metadata[domain_source] = %q, want %q", ev.Signal.Metadata["domain_source"], tc.wantSource)
				}
			} else {
				if _, exists := ev.Signal.Metadata["domain"]; exists {
					t.Errorf("unexpected Metadata[domain] = %q", ev.Signal.Metadata["domain"])
				}
				if _, exists := ev.Signal.Metadata["domain_source"]; exists {
					t.Errorf("unexpected Metadata[domain_source] = %q", ev.Signal.Metadata["domain_source"])
				}
			}
		})
	}
}
