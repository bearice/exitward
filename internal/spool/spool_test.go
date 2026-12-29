package spool

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/protocol"
)

func TestSpoolSingleSequenceOnCheckpointFailureAndRecovery(t *testing.T) {
	dir := t.TempDir()
	sp, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}

	// Commit batch 1 normally.
	ev1 := []protocol.TelemetryEvent{{Kind: protocol.EventKindL7Observation, EventID: "e1", SensorInstanceID: "s1", ObservedAt: time.Now().UTC()}}
	cur1 := suricata.Cursor{Inode: 10, Offset: 100}
	b1, err := sp.Append(ev1, nil, &cur1)
	if err != nil || b1.BatchSeq != 1 {
		t.Fatalf("batch 1 failed: %+v err=%v", b1, err)
	}

	// Block state.json.tmp by creating a directory with that name so checkpoint rename fails.
	blocker := filepath.Join(dir, "state.json.tmp")
	if err := os.Mkdir(blocker, 0o750); err != nil {
		t.Fatal(err)
	}

	ev2 := []protocol.TelemetryEvent{{Kind: protocol.EventKindL7Observation, EventID: "e2", SensorInstanceID: "s1", ObservedAt: time.Now().UTC()}}
	cur2 := suricata.Cursor{Inode: 10, Offset: 250}
	for attempt := 0; attempt < 4; attempt++ {
		if _, err := sp.Append(ev2, nil, &cur2); err == nil {
			t.Fatalf("attempt %d unexpectedly succeeded while state.json.tmp was blocked", attempt)
		}
		// Uncommitted batch 2 MUST NOT be visible to PeekOldest yet.
		files, _, _ := sp.scanBatchFilesLocked()
		if len(files) != 1 {
			t.Fatalf("expected only batch 1 deliverable during checkpoint failure, got %v", files)
		}
	}

	// Remove blocker and retry Append: MUST publish EXACTLY ONE batch with BatchSeq == 2!
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	b2, err := sp.Append(ev2, nil, &cur2)
	if err != nil {
		t.Fatalf("retry after unblocking failed: %v", err)
	}
	if b2.BatchSeq != 2 {
		t.Fatalf("expected single BatchSeq=2 after retries, got %d", b2.BatchSeq)
	}
	files, _, _ := sp.scanBatchFilesLocked()
	if len(files) != 2 {
		t.Fatalf("expected exactly 2 batch files on disk (seq 1 & 2), got %v", files)
	}
	if sp.Cursor() != cur2 {
		t.Fatalf("expected cursor %+v, got %+v", cur2, sp.Cursor())
	}

	// Simulate crash AFTER state.json committed seq=3 but BEFORE pending-3 -> batch-3 rename.
	pending3 := filepath.Join(dir, "pending-00000000000000000003.json")
	if err := os.WriteFile(pending3, []byte(`{"schema_version":"v1","boot_epoch":"`+sp.state.BootEpoch+`","batch_seq":3,"payload_sha256":"abc","events":[]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	sp.state.NextSeq = 4
	if err := sp.saveStateLocked(sp.state); err != nil {
		t.Fatal(err)
	}
	// Also place an orphan pending-4 (>= NextSeq=4) that must be removed on recovery.
	orphan4 := filepath.Join(dir, "pending-00000000000000000004.json")
	if err := os.WriteFile(orphan4, []byte(`{}`), 0o640); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dir, 1<<20)
	if err != nil {
		t.Fatalf("reopen spool: %v", err)
	}
	files, _, maxSeq := reopened.scanBatchFilesLocked()
	if len(files) != 3 || maxSeq != 3 {
		t.Fatalf("expected pending-3 promoted and orphan-4 deleted (3 files, maxSeq=3), got %v maxSeq=%d", files, maxSeq)
	}
	if _, err := os.Stat(orphan4); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected orphan pending-4 removed on recovery, stat err=%v", err)
	}
}

func TestSpoolErrBatchTooLarge(t *testing.T) {
	dir := t.TempDir()
	sp, err := Open(dir, 128)
	if err != nil {
		t.Fatal(err)
	}
	ev := []protocol.TelemetryEvent{{Kind: protocol.EventKindL7Observation, EventID: "oversize-event", SensorInstanceID: "s1", ObservedAt: time.Now().UTC()}}
	_, err = sp.Append(ev, nil, nil)
	if !errors.Is(err, ErrBatchTooLarge) {
		t.Fatalf("expected ErrBatchTooLarge, got %v", err)
	}
}
