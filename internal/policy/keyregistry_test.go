package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

type fakeRegistry struct {
	keys           []store.SigningKeyRecord
	revEd, revML   string
	recordedCalled int
}

func (f *fakeRegistry) LatestRevisionKeyIDs(context.Context) (string, string, error) {
	return f.revEd, f.revML, nil
}
func (f *fakeRegistry) ListSigningKeys(context.Context) ([]store.SigningKeyRecord, error) {
	return append([]store.SigningKeyRecord(nil), f.keys...), nil
}
func (f *fakeRegistry) RecordSigningKey(_ context.Context, rec store.SigningKeyRecord, retire string) error {
	f.recordedCalled++
	for i := range f.keys {
		if f.keys[i].Algorithm == rec.Algorithm && f.keys[i].KeyID == retire && f.keys[i].RetiredAt == nil {
			t := rec.FirstUsedAt
			f.keys[i].RetiredAt = &t
		}
	}
	for i := range f.keys {
		if f.keys[i].Algorithm == rec.Algorithm && f.keys[i].KeyID == rec.KeyID {
			f.keys[i].RetiredAt = nil
			return nil
		}
	}
	f.keys = append(f.keys, rec)
	return nil
}
func (f *fakeRegistry) active(alg string) string {
	id := ""
	for _, k := range f.keys {
		if k.Algorithm == alg && k.RetiredAt == nil {
			id = k.KeyID
		}
	}
	return id
}

var t0 = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func load(t *testing.T, cfg config.PolicyConfig, dir string, reg *fakeRegistry, at time.Time) (*Signer, error) {
	t.Helper()
	return LoadSigner(context.Background(), cfg, dir, reg, nil, at)
}

func TestKeyRegistryFreshInstallAndUpgrade(t *testing.T) {
	// Fresh install: both keys generated and recorded.
	dir := t.TempDir()
	reg := &fakeRegistry{}
	s, err := load(t, config.PolicyConfig{}, dir, reg, t0)
	if err != nil {
		t.Fatal(err)
	}
	if reg.active(AlgorithmEd25519) != s.KeyID() || reg.active(AlgorithmMLDSA65) != s.MLDSA65KeyID() {
		t.Fatalf("registry: %+v", reg.keys)
	}
	// Restart: same keys, no error.
	if s2, err := load(t, config.PolicyConfig{}, dir, reg, t0.Add(time.Hour)); err != nil || s2.MLDSA65KeyID() != s.MLDSA65KeyID() {
		t.Fatalf("restart: %v", err)
	}
	// Upgrade from v0.14.0: Ed25519 file and revisions exist, empty registry.
	up := t.TempDir()
	if _, err := GenerateKeyFile(filepath.Join(up, signingKeyFile), AlgorithmEd25519); err != nil {
		t.Fatal(err)
	}
	pre, err := LoadOrCreateSigner(config.PolicyConfig{}, up) // reads the Ed25519 file only... and creates ML-DSA
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(up, mldsa65SigningKeyFile)) // back to a v0.14.0 data dir
	reg2 := &fakeRegistry{revEd: pre.KeyID()}
	s3, err := load(t, config.PolicyConfig{}, up, reg2, t0)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if s3.KeyID() != pre.KeyID() || reg2.active(AlgorithmEd25519) != pre.KeyID() || reg2.active(AlgorithmMLDSA65) != s3.MLDSA65KeyID() {
		t.Fatalf("upgrade registry: %+v", reg2.keys)
	}
}

func TestKeyRegistryRefusesSilentReplacement(t *testing.T) {
	dir := t.TempDir()
	reg := &fakeRegistry{}
	s, err := load(t, config.PolicyConfig{}, dir, reg, t0)
	if err != nil {
		t.Fatal(err)
	}
	mlPath := filepath.Join(dir, mldsa65SigningKeyFile)
	backup, _ := os.ReadFile(mlPath)
	// Lost ML-DSA key file: error, and no new file is created.
	_ = os.Remove(mlPath)
	_, err = load(t, config.PolicyConfig{}, dir, reg, t0.Add(time.Hour))
	if err == nil || !strings.Contains(err.Error(), "refusing to generate") || !strings.Contains(err.Error(), s.MLDSA65KeyID()) ||
		!strings.Contains(err.Error(), "mldsa65_rotate_from_key_id") {
		t.Fatalf("lost ML-DSA key: %v", err)
	}
	if _, err := os.Stat(mlPath); !os.IsNotExist(err) {
		t.Fatal("a new key file was created after refusing")
	}
	// Restore from backup: works again.
	_ = os.WriteFile(mlPath, backup, 0o600)
	if _, err := load(t, config.PolicyConfig{}, dir, reg, t0.Add(time.Hour)); err != nil {
		t.Fatalf("restored key: %v", err)
	}
	// Configured env var that is unset: error, no fallback.
	if _, err := load(t, config.PolicyConfig{MLDSA65SigningKeyEnv: "EXITWARD_TEST_UNSET_MLDSA"}, dir, reg, t0); err == nil || !strings.Contains(err.Error(), "unset or empty") {
		t.Fatalf("unset ML-DSA env: %v", err)
	}
	// A different key file (e.g. wrong path) without acknowledgement: error.
	other := filepath.Join(dir, "other.pem")
	if _, err := GenerateKeyFile(other, AlgorithmMLDSA65); err != nil {
		t.Fatal(err)
	}
	if _, err := load(t, config.PolicyConfig{MLDSA65SigningKeyPath: other}, dir, reg, t0); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("different ML-DSA key: %v", err)
	}
	// Lost Ed25519 key file: the same protection.
	edPath := filepath.Join(dir, signingKeyFile)
	_ = os.Remove(edPath)
	if _, err := load(t, config.PolicyConfig{}, dir, reg, t0); err == nil || !strings.Contains(err.Error(), "Ed25519") || !strings.Contains(err.Error(), "rotate_from_key_id") {
		t.Fatalf("lost Ed25519 key: %v", err)
	}
	if _, err := os.Stat(edPath); !os.IsNotExist(err) {
		t.Fatal("a new Ed25519 key file was created after refusing")
	}
}

func TestKeyRegistryEd25519PreRegistryLossAndEnvFallback(t *testing.T) {
	// v0.14.0 install whose Ed25519 file was lost before the upgrade: stored
	// revisions name another key, so generating is refused.
	dir := t.TempDir()
	reg := &fakeRegistry{revEd: "c8adf026f7246f25"}
	if _, err := load(t, config.PolicyConfig{}, dir, reg, t0); err == nil || !strings.Contains(err.Error(), "c8adf026f7246f25") {
		t.Fatalf("pre-registry Ed25519 loss: %v", err)
	}
	// An existing file that differs from the latest revision (a v0.14.0-era
	// manual key swap) is accepted with a warning: history cannot tell.
	if _, err := GenerateKeyFile(filepath.Join(dir, signingKeyFile), AlgorithmEd25519); err != nil {
		t.Fatal(err)
	}
	if _, err := load(t, config.PolicyConfig{}, dir, reg, t0); err != nil {
		t.Fatal(err)
	}
	// Ed25519 env configured but unset keeps the v0.14.0 file fallback.
	if _, err := load(t, config.PolicyConfig{SigningKeyEnv: "EXITWARD_TEST_UNSET_ED"}, dir, reg, t0); err != nil {
		t.Fatalf("Ed25519 env fallback: %v", err)
	}
}

func TestKeyRegistryDeliberateRotation(t *testing.T) {
	dir := t.TempDir()
	reg := &fakeRegistry{}
	s, err := load(t, config.PolicyConfig{}, dir, reg, t0)
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(dir, "ml.next.pem")
	k, err := GenerateKeyFile(next, AlgorithmMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.PolicyConfig{MLDSA65SigningKeyPath: next, MLDSA65RotateFromKeyID: s.MLDSA65KeyID()}
	s2, err := load(t, cfg, dir, reg, t0.Add(time.Hour))
	if err != nil || s2.MLDSA65KeyID() != k.KeyID || reg.active(AlgorithmMLDSA65) != k.KeyID {
		t.Fatalf("rotation: %v %+v", err, reg.keys)
	}
	// The stale acknowledgement is harmless on later starts...
	if _, err := load(t, cfg, dir, reg, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// ...and cannot bring back the retired key or hide a lost new key.
	if _, err := load(t, config.PolicyConfig{MLDSA65RotateFromKeyID: s.MLDSA65KeyID()}, dir, reg, t0); err == nil {
		t.Fatal("retired key accepted again")
	}
	_ = os.Remove(next)
	if _, err := load(t, cfg, dir, reg, t0); err == nil {
		t.Fatal("lost rotated key silently regenerated")
	}
}

func TestKeyRegistryEd25519DeliberateRotation(t *testing.T) {
	dir := t.TempDir()
	reg := &fakeRegistry{}
	s, err := load(t, config.PolicyConfig{}, dir, reg, t0)
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(dir, "ed.next.pem")
	k, err := GenerateKeyFile(next, AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := load(t, config.PolicyConfig{SigningKeyPath: next}, dir, reg, t0); err == nil {
		t.Fatal("unacknowledged Ed25519 rotation accepted")
	}
	s2, err := load(t, config.PolicyConfig{SigningKeyPath: next, RotateFromKeyID: s.KeyID()}, dir, reg, t0.Add(time.Hour))
	if err != nil || s2.KeyID() != k.KeyID || reg.active(AlgorithmEd25519) != k.KeyID || s2.MLDSA65KeyID() != s.MLDSA65KeyID() {
		t.Fatalf("Ed25519 rotation: %v %+v", err, reg.keys)
	}
}

// Re-review B2: rotate_from set with a missing (e.g. mistyped) new key path
// must not generate a random key and retire the active one.
func TestKeyRegistryRotationNeverGenerates(t *testing.T) {
	for _, alg := range []string{AlgorithmMLDSA65, AlgorithmEd25519} {
		t.Run(alg, func(t *testing.T) {
			dir := t.TempDir()
			reg := &fakeRegistry{}
			s, err := load(t, config.PolicyConfig{}, dir, reg, t0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := GenerateKeyFile(filepath.Join(dir, "next.pem"), alg); err != nil {
				t.Fatal(err)
			}
			typo := filepath.Join(dir, "nxet.pem")
			cfg := config.PolicyConfig{MLDSA65SigningKeyPath: typo, MLDSA65RotateFromKeyID: s.MLDSA65KeyID()}
			activeBefore := reg.active(AlgorithmMLDSA65)
			if alg == AlgorithmEd25519 {
				cfg = config.PolicyConfig{SigningKeyPath: typo, RotateFromKeyID: s.KeyID()}
				activeBefore = reg.active(AlgorithmEd25519)
			}
			recorded := reg.recordedCalled
			_, err = load(t, cfg, dir, reg, t0.Add(time.Hour))
			if err == nil || !strings.Contains(err.Error(), "a rotation never generates a key") {
				t.Fatalf("rotation with a missing key file must fail: %v", err)
			}
			if _, serr := os.Stat(typo); !os.IsNotExist(serr) {
				t.Fatal("a key file was created during a rotation")
			}
			if reg.recordedCalled != recorded || reg.active(alg) != activeBefore {
				t.Fatalf("registry changed: %+v", reg.keys)
			}
			// An unreadable new key is an error too, and changes nothing.
			if err := os.WriteFile(typo, []byte("garbage"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := load(t, cfg, dir, reg, t0.Add(time.Hour)); err == nil || reg.recordedCalled != recorded {
				t.Fatalf("unreadable rotation key: %v", err)
			}
		})
	}
}
