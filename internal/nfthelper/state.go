package nfthelper

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

// highWater is the helper's own rollback/equivocation reference, derived only
// from a verified signed envelope (never from bare, attacker-editable numbers).
type highWater struct {
	AgentID              string
	NetworkID            string
	PolicyRevision       int64
	PolicyRevisionSHA256 string
	StateVersion         int64
	IssuedAt             string
	BundleSHA256         string
}

func highWaterOf(b *protocol.AgentPolicyBundle, bundleSHA string) highWater {
	return highWater{AgentID: b.AgentID, NetworkID: b.NetworkID, PolicyRevision: b.PolicyRevision,
		PolicyRevisionSHA256: b.PolicyRevisionSHA256, StateVersion: b.StateVersion, IssuedAt: b.IssuedAt, BundleSHA256: bundleSHA}
}

var (
	errIdentity             = errors.New("agent policy identity mismatch")
	errRollback             = errors.New("agent policy rollback rejected")
	errRevisionEquivocation = errors.New("policy revision equivocation rejected")
	errBundleEquivocation   = errors.New("agent policy bundle equivocation rejected")
)

// checkHighWater accepts next when it is identical to (idempotent re-delivery)
// or strictly newer than old, mirroring the agent PolicySyncer rules.
func checkHighWater(old *highWater, next highWater) error {
	if old == nil {
		return nil
	}
	if old.AgentID != next.AgentID || old.NetworkID != next.NetworkID {
		return errIdentity
	}
	oldIssued, err1 := time.Parse(time.RFC3339Nano, old.IssuedAt)
	nextIssued, err2 := time.Parse(time.RFC3339Nano, next.IssuedAt)
	if err1 != nil || err2 != nil {
		return errRollback
	}
	if next.PolicyRevision < old.PolicyRevision || next.StateVersion < old.StateVersion || nextIssued.Before(oldIssued) {
		return errRollback
	}
	if next.PolicyRevision == old.PolicyRevision && next.PolicyRevisionSHA256 != old.PolicyRevisionSHA256 {
		return errRevisionEquivocation
	}
	if next.PolicyRevision == old.PolicyRevision && next.StateVersion == old.StateVersion && next.IssuedAt == old.IssuedAt && next.BundleSHA256 != old.BundleSHA256 {
		return errBundleEquivocation
	}
	return nil
}

// saveAtomicJSON writes v as 0600 JSON via temp file + fsync + rename + dir fsync.
func saveAtomicJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".nft-helper-hwm-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
