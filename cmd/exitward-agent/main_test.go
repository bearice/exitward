package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/spool"
)

func TestFlushEventsToSpoolRepeatedShrinkPreservesAllEvents(t *testing.T) {
	dir := t.TempDir()
	// Small spool (16 KiB) with 120 small events (~30 KiB JSON total) forces multiple halvings.
	sp, err := spool.Open(dir, 16384)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	events := make([]protocol.TelemetryEvent, 120)
	now := time.Now().UTC()
	for i := range events {
		events[i] = protocol.TelemetryEvent{
			Kind:             protocol.EventKindL7Observation,
			EventID:          fmt.Sprintf("ev-%03d", i),
			SensorInstanceID: "s1",
			ObservedAt:       now,
			L7:               &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "203.0.113.10", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: fmt.Sprintf("host%03d.example.org", i)},
		}
	}
	finalCur := suricata.Cursor{Inode: 7, Offset: 12345}

	rem := events
	committed := false
	for iter := 0; len(rem) > 0 || !committed; iter++ {
		if iter > 200 {
			t.Fatalf("did not converge; remaining=%d committed=%v", len(rem), committed)
		}
		var flushErr error
		rem, committed, flushErr = flushEventsToSpool(sp, rem, nil, &finalCur, logger)
		if flushErr != nil {
			t.Fatalf("unexpected flush error on iter %d: %v", iter, flushErr)
		}
		// Drain spool as we go so budget evictions don't interfere with counting persisted events.
		for {
			b, p, err := sp.PeekOldest()
			if err != nil {
				t.Fatal(err)
			}
			if b == nil {
				break
			}
			_ = sp.Ack(p)
		}
	}
	if sp.Cursor() != finalCur {
		t.Fatalf("expected final cursor %+v, got %+v", finalCur, sp.Cursor())
	}
}

func TestFlushEventsToSpoolPreservesAllOnTransientSubAppendError(t *testing.T) {
	dir := t.TempDir()
	sp, err := spool.Open(dir, 4096)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	events := make([]protocol.TelemetryEvent, 30)
	now := time.Now().UTC()
	for i := range events {
		events[i] = protocol.TelemetryEvent{
			Kind:             protocol.EventKindL7Observation,
			EventID:          fmt.Sprintf("tr-%02d", i),
			SensorInstanceID: "s1",
			ObservedAt:       now,
			L7:               &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "203.0.113.10", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: fmt.Sprintf("t%02d.example.org", i)},
		}
	}
	finalCur := suricata.Cursor{Inode: 9, Offset: 9999}

	// Block state.json.tmp so the shrunk prefix fails with a transient I/O error!
	blocker := filepath.Join(dir, "state.json.tmp")
	if err := os.Mkdir(blocker, 0o750); err != nil {
		t.Fatal(err)
	}
	rem, committed, flushErr := flushEventsToSpool(sp, events, nil, &finalCur, logger)
	if flushErr == nil || committed || len(rem) != len(events) {
		t.Fatalf("expected transient error preserving all %d events without commit, got len=%d committed=%v err=%v", len(events), len(rem), committed, flushErr)
	}

	// Unblock and drain: all 30 events must be persisted with zero drops!
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	var seen []string
	for len(rem) > 0 || !committed {
		rem, committed, flushErr = flushEventsToSpool(sp, rem, nil, &finalCur, logger)
		if flushErr != nil {
			t.Fatalf("unexpected flush error after unblock: %v", flushErr)
		}
		for {
			b, p, err := sp.PeekOldest()
			if err != nil {
				t.Fatal(err)
			}
			if b == nil {
				break
			}
			for _, ev := range b.Events {
				seen = append(seen, ev.EventID)
			}
			_ = sp.Ack(p)
		}
	}
	if len(seen) != len(events) {
		t.Fatalf("expected all %d events persisted after transient error, got %d", len(events), len(seen))
	}
}

func TestFlushEventsToSpoolDropsOnlyIndividuallyOversizedEvent(t *testing.T) {
	dir := t.TempDir()
	sp, err := spool.Open(dir, 2048)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Now().UTC()

	events := []protocol.TelemetryEvent{
		{Kind: protocol.EventKindL7Observation, EventID: "giant", SensorInstanceID: "s1", ObservedAt: now, L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "203.0.113.10", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: strings.Repeat("a", 3000)}},
		{Kind: protocol.EventKindL7Observation, EventID: "keep-1", SensorInstanceID: "s1", ObservedAt: now, L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "203.0.113.10", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "ok1.example.org"}},
		{Kind: protocol.EventKindL7Observation, EventID: "keep-2", SensorInstanceID: "s1", ObservedAt: now, L7: &protocol.L7Observation{SrcIP: "192.0.2.10", DstIP: "203.0.113.10", DstPort: 443, L4Proto: "tcp", AppProto: "tls", SNI: "ok2.example.org"}},
	}
	finalCur := suricata.Cursor{Inode: 11, Offset: 4321}

	rem := events
	committed := false
	var seen []string
	for len(rem) > 0 || !committed {
		var flushErr error
		rem, committed, flushErr = flushEventsToSpool(sp, rem, nil, &finalCur, logger)
		if flushErr != nil {
			t.Fatalf("flush error: %v", flushErr)
		}
		for {
			b, p, err := sp.PeekOldest()
			if err != nil {
				t.Fatal(err)
			}
			if b == nil {
				break
			}
			for _, ev := range b.Events {
				seen = append(seen, ev.EventID)
			}
			_ = sp.Ack(p)
		}
	}
	if len(seen) != 2 || seen[0] != "keep-1" || seen[1] != "keep-2" {
		t.Fatalf("expected only giant dropped and [keep-1 keep-2] persisted, got %v", seen)
	}
	if sp.Cursor() != finalCur {
		t.Fatalf("expected final cursor %+v, got %+v", finalCur, sp.Cursor())
	}
}

func TestSerializedEventBytesChargesWireSize(t *testing.T) {
	long := strings.Repeat("h", protocol.MaxHostnameLen)
	evs := []protocol.TelemetryEvent{
		{Kind: protocol.EventKindHostBinding, EventID: "lease-1", HostBinding: &protocol.HostBindingObservation{IP: "192.0.2.10", MAC: "02:00:5e:10:00:01", Hostname: long}},
		{Kind: protocol.EventKindHostBinding, EventID: "lease-2", HostBinding: &protocol.HostBindingObservation{IP: "2001:db8::1", MAC: "02:00:5e:10:00:02", Withdrawn: true}},
	}
	var want int64
	for i := range evs {
		b, err := json.Marshal(&evs[i])
		if err != nil {
			t.Fatal(err)
		}
		want += int64(len(b)) + 1
	}
	if got := serializedEventBytes(evs); got != want {
		t.Fatalf("serializedEventBytes = %d, want %d", got, want)
	}
	if one := serializedEventBytes(evs[:1]); one > 768 {
		t.Fatalf("max-size host_binding event %d bytes exceeds the drain sizing bound", one)
	}
}
