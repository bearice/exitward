package spool

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/protocol"
)

type State struct {
	BootEpoch   string          `json:"boot_epoch"`
	NextSeq     int64           `json:"next_seq"`
	Cursor      suricata.Cursor `json:"cursor"`
	Evictions   int64           `json:"evictions"`
	Quarantined int64           `json:"quarantined"`
}

// Spool provides a bounded, crash-safe on-disk queue of immutable IngestBatches
// with atomic source-cursor checkpointing, directory fsync, sequence recovery,
// and quarantine for permanently rejected or corrupt batches.
type Spool struct {
	mu       sync.Mutex
	dir      string
	maxBytes int64
	state    State
}

func Open(dir string, maxBytes int64) (*Spool, error) {
	if maxBytes <= 0 {
		maxBytes = 64 << 20
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir spool dir: %w", err)
	}
	sp := &Spool{dir: dir, maxBytes: maxBytes}
	if err := sp.loadAndRecover(); err != nil {
		return nil, err
	}
	return sp, nil
}

func (s *Spool) loadAndRecover() error {
	path := filepath.Join(s.dir, "state.json")
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		s.state = State{
			BootEpoch: uuid.NewString(),
			NextSeq:   1,
		}
	} else if err != nil {
		return fmt.Errorf("read spool state: %w", err)
	} else if err := json.Unmarshal(b, &s.state); err != nil {
		return fmt.Errorf("parse spool state: %w", err)
	}
	if s.state.BootEpoch == "" {
		s.state.BootEpoch = uuid.NewString()
	}
	if s.state.NextSeq <= 0 {
		s.state.NextSeq = 1
	}

	// Recover NextSeq above any batch file already on disk (protects against crash between batch write & state rename).
	files, _, maxSeq := s.scanBatchFilesLocked()
	if maxSeq >= s.state.NextSeq {
		s.state.NextSeq = maxSeq + 1
	}
	_ = files
	return s.saveStateLocked()
}

func (s *Spool) saveStateLocked() error {
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(s.dir, "state.json"), b)
}

func (s *Spool) Cursor() suricata.Cursor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Cursor
}

func (s *Spool) Evictions() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Evictions
}

func (s *Spool) Quarantined() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Quarantined
}

func (s *Spool) TotalBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, total, _ := s.scanBatchFilesLocked()
	return total
}

// Append persists an immutable batch file first, then atomically advances NextSeq and optional Cursor.
// Pass updateCursor=false when appending heartbeat-only batches so an existing file cursor is never overwritten.
func (s *Spool) Append(events []protocol.TelemetryEvent, health *protocol.AgentHealth, newCursor *suricata.Cursor) (*protocol.IngestBatch, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	hash, err := protocol.ComputeEventsHash(events)
	if err != nil {
		return nil, err
	}
	seq := s.state.NextSeq
	batch := &protocol.IngestBatch{
		SchemaVersion: protocol.SchemaVersionV1,
		BootEpoch:     s.state.BootEpoch,
		BatchSeq:      seq,
		PayloadSHA256: hash,
		SentAt:        time.Now().UTC(),
		Events:        events,
		Health:        health,
	}
	data, err := json.Marshal(batch)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > s.maxBytes {
		return nil, fmt.Errorf("single batch size %d exceeds spool max_bytes %d", len(data), s.maxBytes)
	}

	batchPath := filepath.Join(s.dir, fmt.Sprintf("batch-%020d.json", seq))
	if err := atomicWriteFile(batchPath, data); err != nil {
		return nil, err
	}

	s.state.NextSeq = seq + 1
	if newCursor != nil {
		s.state.Cursor = *newCursor
	}
	if err := s.enforceBudgetLocked(batchPath); err != nil {
		return nil, err
	}
	if err := s.saveStateLocked(); err != nil {
		return nil, err
	}
	return batch, nil
}

func (s *Spool) PeekOldest() (*protocol.IngestBatch, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	files, _, _ := s.scanBatchFilesLocked()
	if len(files) == 0 {
		return nil, "", nil
	}
	path := files[0]
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	var batch protocol.IngestBatch
	if err := json.Unmarshal(b, &batch); err != nil {
		return nil, path, fmt.Errorf("corrupt spool batch %s: %w", filepath.Base(path), err)
	}
	return &batch, path, nil
}

func (s *Spool) Ack(batchPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if batchPath == "" {
		return nil
	}
	if err := os.Remove(batchPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = syncDir(s.dir)
	return nil
}

// Quarantine moves a permanently rejected (4xx) or corrupt batch out of the FIFO queue
// without silently discarding evidence.
func (s *Spool) Quarantine(batchPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if batchPath == "" {
		return nil
	}
	qDir := filepath.Join(s.dir, "quarantine")
	if err := os.MkdirAll(qDir, 0o750); err != nil {
		return err
	}
	dst := filepath.Join(qDir, filepath.Base(batchPath))
	if err := os.Rename(batchPath, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.state.Quarantined++
	_ = syncDir(s.dir)
	return s.saveStateLocked()
}

func (s *Spool) enforceBudgetLocked(keepPath string) error {
	files, total, _ := s.scanBatchFilesLocked()
	for total > s.maxBytes && len(files) > 1 {
		victim := files[0]
		if victim == keepPath {
			break
		}
		info, err := os.Stat(victim)
		var sz int64
		if err == nil {
			sz = info.Size()
		}
		if err := os.Remove(victim); err == nil || errors.Is(err, os.ErrNotExist) {
			total -= sz
			s.state.Evictions++
		}
		files = files[1:]
	}
	return nil
}

func (s *Spool) scanBatchFilesLocked() ([]string, int64, int64) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, 0, 0
	}
	type item struct {
		seq  int64
		path string
		size int64
	}
	var items []item
	var total int64
	var maxSeq int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "batch-") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		numStr := strings.TrimSuffix(strings.TrimPrefix(e.Name(), "batch-"), ".json")
		seq, err := strconv.ParseInt(numStr, 10, 64)
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		total += info.Size()
		if seq > maxSeq {
			maxSeq = seq
		}
		items = append(items, item{seq: seq, path: filepath.Join(s.dir, e.Name()), size: info.Size()})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].seq < items[j].seq })
	paths := make([]string, len(items))
	for i, it := range items {
		paths[i] = it.path
	}
	return paths, total, maxSeq
}

func atomicWriteFile(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	_ = d.Close()
	return err
}
