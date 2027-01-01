// Package policy implements Exitward's transactional policy-write service:
// scoped idempotency, network state_version CAS, protected-host two-step
// confirmation, temporary-grant guards, immutable audit, and Ed25519 + ML-DSA-65 signed
// desired-policy revisions with an expiry reaper.
package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/store"
)

const (
	signingKeyFile        = "policy_signing_ed25519.pem"
	mldsa65SigningKeyFile = "policy_signing_mldsa65.pem"
)

// Signer holds the policy signing keys: the Ed25519 key (unchanged since
// v0.14.0; it also derives the confirmation-token key) and the ML-DSA-65 key.
// Every signed object gets both signatures over the same payload bytes.
type Signer struct {
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	keyID string
	ml    *mldsa.PrivateKey
	mlPub *mldsa.PublicKey
	mlID  string
	// confirmKey authenticates stateless protected-host confirmation tokens.
	// It stays derived from the Ed25519 seed so upgrading keeps outstanding
	// tokens valid.
	confirmKey []byte
}

// NewSigner wraps existing private keys.
func NewSigner(priv ed25519.PrivateKey, ml *mldsa.PrivateKey) *Signer {
	pub := priv.Public().(ed25519.PublicKey)
	mac := hmac.New(sha256.New, priv.Seed())
	mac.Write([]byte("exitward/confirmation-token/v1"))
	mlPub := ml.PublicKey()
	return &Signer{
		priv:       priv,
		pub:        pub,
		keyID:      protocol.ExpectedKeyID(pub),
		ml:         ml,
		mlPub:      mlPub,
		mlID:       protocol.MLDSA65KeyID(mlPub),
		confirmKey: mac.Sum(nil),
	}
}

// GenerateSigner creates an ephemeral in-memory signer (tests).
func GenerateSigner() (*Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return NewSigner(priv, ml), nil
}

// LoadOrCreateSigner resolves both signing keys without consulting the key
// registry (tests and tools). The server uses LoadSigner.
func LoadOrCreateSigner(cfg config.PolicyConfig, fallbackDir string) (*Signer, error) {
	return LoadSigner(context.Background(), cfg, fallbackDir, nil, nil, time.Now().UTC())
}

// KeyRegistry is the persisted record of which signing keys the server has
// used (store.Store implements it).
type KeyRegistry interface {
	LatestRevisionKeyIDs(ctx context.Context) (string, string, error)
	ListSigningKeys(ctx context.Context) ([]store.SigningKeyRecord, error)
	RecordSigningKey(ctx context.Context, rec store.SigningKeyRecord, retireKeyID string) error
}

// keySpec describes how one algorithm's key is configured.
type keySpec struct {
	alg, label, envOpt, envName, pathOpt, path, rotateOpt, rotateFrom string
	active                                                            *store.SigningKeyRecord
	revKeyID                                                          string
}

// LoadSigner resolves both signing keys. For each algorithm the order is:
//  1. the env var (policy.signing_key_env / policy.mldsa65_signing_key_env):
//     base64 or hex seed (Ed25519 also accepts the 64-byte private key)
//  2. the PEM PKCS#8 path (policy.signing_key_path /
//     policy.mldsa65_signing_key_path)
//  3. <policy.data_dir or fallbackDir>/policy_signing_ed25519.pem or
//     policy_signing_mldsa65.pem
//
// With a registry, a key file is generated only when no key of that
// algorithm was ever used (fresh install, or the first start after the
// upgrade that introduced ML-DSA-65). If the registry records an active key
// and the configured key is missing or different, startup fails with
// instructions, unless policy.rotate_from_key_id /
// policy.mldsa65_rotate_from_key_id names that active key (a deliberate
// rotation, which retires it). A lost key file can therefore never silently
// turn into a new key that pinned gateways reject.
func LoadSigner(ctx context.Context, cfg config.PolicyConfig, fallbackDir string, reg KeyRegistry, logger *slog.Logger, now time.Time) (*Signer, error) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	dir := cfg.DataDir
	if dir == "" {
		dir = fallbackDir
	}
	if dir == "" {
		dir = "."
	}
	ed := keySpec{alg: AlgorithmEd25519, label: "Ed25519", envOpt: "policy.signing_key_env", envName: cfg.SigningKeyEnv,
		pathOpt: "policy.signing_key_path", path: cfg.SigningKeyPath, rotateOpt: "policy.rotate_from_key_id", rotateFrom: strings.TrimSpace(cfg.RotateFromKeyID)}
	ml := keySpec{alg: AlgorithmMLDSA65, label: "ML-DSA-65", envOpt: "policy.mldsa65_signing_key_env", envName: cfg.MLDSA65SigningKeyEnv,
		pathOpt: "policy.mldsa65_signing_key_path", path: cfg.MLDSA65SigningKeyPath, rotateOpt: "policy.mldsa65_rotate_from_key_id", rotateFrom: strings.TrimSpace(cfg.MLDSA65RotateFromKeyID)}
	if ed.path == "" {
		ed.path = filepath.Join(dir, signingKeyFile)
	}
	if ml.path == "" {
		ml.path = filepath.Join(dir, mldsa65SigningKeyFile)
	}
	if reg != nil {
		keys, err := reg.ListSigningKeys(ctx)
		if err != nil {
			return nil, fmt.Errorf("read policy signing key registry: %w", err)
		}
		for i := range keys {
			k := &keys[i]
			if k.RetiredAt != nil {
				continue
			}
			switch k.Algorithm {
			case AlgorithmEd25519:
				if ed.active == nil || k.FirstUsedAt.After(ed.active.FirstUsedAt) {
					ed.active = k
				}
			case AlgorithmMLDSA65:
				if ml.active == nil || k.FirstUsedAt.After(ml.active.FirstUsedAt) {
					ml.active = k
				}
			}
		}
		if ed.revKeyID, ml.revKeyID, err = reg.LatestRevisionKeyIDs(ctx); err != nil {
			return nil, fmt.Errorf("read latest revision key ids: %w", err)
		}
	}
	edKey, edRetire, err := loadKey(&ed, reg != nil, logger)
	if err != nil {
		return nil, err
	}
	mlKey, mlRetire, err := loadKey(&ml, reg != nil, logger)
	if err != nil {
		return nil, err
	}
	sg := NewSigner(edKey.(ed25519.PrivateKey), mlKey.(*mldsa.PrivateKey))
	if reg != nil {
		for _, r := range []struct {
			alg, id, pub, retire string
		}{{AlgorithmEd25519, sg.KeyID(), sg.PublicKeyBase64(), edRetire}, {AlgorithmMLDSA65, sg.MLDSA65KeyID(), sg.MLDSA65PublicKeyBase64(), mlRetire}} {
			if err := reg.RecordSigningKey(ctx, store.SigningKeyRecord{Algorithm: r.alg, KeyID: r.id, PublicKeyB64: r.pub, FirstUsedAt: now}, r.retire); err != nil {
				return nil, fmt.Errorf("record policy signing key: %w", err)
			}
			if r.retire != "" {
				logger.Warn("policy signing key rotated deliberately", "algorithm", r.alg, "retired_key_id", r.retire, "key_id", r.id)
			}
		}
	}
	return sg, nil
}

// loadKey loads (or, when allowed, generates) one algorithm's key and checks
// it against the registry. It returns the key and the key id to retire.
func loadKey(k *keySpec, checked bool, logger *slog.Logger) (any, string, error) {
	var key any
	if k.envName != "" {
		raw := envValue(k.envName)
		switch {
		case raw != "" && k.alg == AlgorithmEd25519:
			priv, err := parseRawKey(raw)
			if err != nil {
				return nil, "", fmt.Errorf("%s %s: %w", k.envOpt, k.envName, err)
			}
			key = priv
		case raw != "":
			priv, err := parseRawMLDSA65Seed(raw)
			if err != nil {
				return nil, "", fmt.Errorf("%s %s: %w", k.envOpt, k.envName, err)
			}
			key = priv
		case k.alg == AlgorithmMLDSA65:
			// New option: an unset variable (e.g. a missing secret) is an
			// error, never a reason to fall back to another key.
			return nil, "", fmt.Errorf("%s names %s, but it is unset or empty; provide the seed or remove the option", k.envOpt, k.envName)
		default:
			// v0.14.0 fell back to the key file here; keep that for existing
			// installs (the registry check below still catches a different key).
			logger.Warn("policy signing key env var is unset or empty; using the key file", "env", k.envName, "path", k.path)
		}
	}
	if key == nil {
		b, err := os.ReadFile(k.path)
		switch {
		case err == nil:
			if key, err = parsePEMKey(b, k.alg); err != nil {
				return nil, "", fmt.Errorf("policy %s signing key %s: %w", k.label, k.path, err)
			}
		case errors.Is(err, os.ErrNotExist):
			if checked {
				if err := k.mayGenerate(); err != nil {
					return nil, "", err
				}
			}
			if key, err = loadOrCreateKeyFile(k.path, k.alg); err != nil {
				return nil, "", fmt.Errorf("policy %s signing key %s: %w", k.label, k.path, err)
			}
			logger.Warn("generated a NEW policy signing key; back it up", "algorithm", k.alg, "path", k.path, "key_id", keyIDOf(key))
		default:
			return nil, "", fmt.Errorf("read policy %s signing key %s: %w", k.label, k.path, err)
		}
	}
	if !checked {
		return key, "", nil
	}
	id := keyIDOf(key)
	switch {
	case k.active == nil:
		if k.revKeyID != "" && k.revKeyID != id {
			logger.Warn("policy signing key differs from the key of the latest stored revision (no registry entry yet)", "algorithm", k.alg, "key_id", id, "revision_key_id", k.revKeyID)
		}
		return key, "", nil
	case k.active.KeyID == id:
		return key, "", nil
	case k.rotateFrom == k.active.KeyID:
		return key, k.active.KeyID, nil
	default:
		return nil, "", fmt.Errorf("policy %s signing key mismatch: the configured key has key_id %s, but key_id %s has been in use since %s and gateways may pin it. "+
			"Restore the original key (file %s or %s) from backup; or, to rotate on purpose, pin the new public key on every gateway first and set %s: %s",
			k.label, id, k.active.KeyID, k.active.FirstUsedAt.Format(time.RFC3339), k.path, k.envOpt, k.rotateOpt, k.active.KeyID)
	}
}

// mayGenerate refuses to create a key when one was already in use.
func (k *keySpec) mayGenerate() error {
	if k.rotateFrom != "" {
		// A rotation installs a key made with policy-keygen whose public key
		// gateways already pin; a random key here would lock them out.
		return fmt.Errorf("policy %s signing key file %s is missing, and %s is set: a rotation never generates a key. "+
			"Create the new key at that path with exitward-cli policy-keygen (and pin its public key on every gateway) before restarting, or correct %s; nothing was changed",
			k.label, k.path, k.rotateOpt, k.pathOpt)
	}
	if k.active != nil {
		return fmt.Errorf("policy %s signing key file %s is missing, but key_id %s has been in use since %s and gateways may pin it; refusing to generate a new key. "+
			"Restore the file (or set %s) from backup; or, to rotate on purpose, pin the new public key on every gateway first and set %s: %s",
			k.label, k.path, k.active.KeyID, k.active.FirstUsedAt.Format(time.RFC3339), k.envOpt, k.rotateOpt, k.active.KeyID)
	}
	if k.active == nil && k.revKeyID != "" {
		return fmt.Errorf("policy %s signing key file %s is missing, but stored revisions were signed by key_id %s; refusing to generate a new key. "+
			"Restore the file from backup; or, to replace the key on purpose, create one with exitward-cli policy-keygen and set %s",
			k.label, k.path, k.revKeyID, k.pathOpt)
	}
	return nil
}

func keyIDOf(key any) string {
	switch k := key.(type) {
	case ed25519.PrivateKey:
		return protocol.ExpectedKeyID(k.Public().(ed25519.PublicKey))
	case *mldsa.PrivateKey:
		return protocol.MLDSA65KeyID(k.PublicKey())
	}
	return ""
}

// Algorithm names accepted by GenerateKeyFile (exitward-cli policy-keygen).
const (
	AlgorithmEd25519 = protocol.AlgorithmEd25519
	AlgorithmMLDSA65 = protocol.AlgorithmMLDSA65
)

func envValue(name string) string {
	if name == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv(name))
}

func generateKey(alg string) (any, error) {
	switch alg {
	case AlgorithmEd25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case AlgorithmMLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	default:
		return nil, fmt.Errorf("unknown algorithm %q (want %s or %s)", alg, AlgorithmEd25519, AlgorithmMLDSA65)
	}
}

// loadOrCreateKeyFile reads a PKCS#8 PEM key of the given algorithm, or
// atomically creates one (0600, O_EXCL; a lost creation race loads the
// winner's key).
func loadOrCreateKeyFile(path, alg string) (any, error) {
	if b, err := os.ReadFile(path); err == nil {
		return parsePEMKey(b, alg)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create signing key dir: %w", err)
	}
	k, err := writeNewKeyFile(path, alg)
	if errors.Is(err, os.ErrExist) {
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, rerr
		}
		return parsePEMKey(b, alg)
	}
	return k, err
}

// writeNewKeyFile generates a key and writes it as PKCS#8 PEM with O_EXCL and
// mode 0600. It never overwrites an existing file.
func writeNewKeyFile(path, alg string) (any, error) {
	priv, err := generateKey(alg)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(pemBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	// Make the directory entry durable before the caller registers the key,
	// so a power loss cannot leave a registered key without its file.
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		serr := d.Sync()
		_ = d.Close()
		if serr != nil {
			return nil, fmt.Errorf("sync key directory: %w", serr)
		}
	} else {
		return nil, fmt.Errorf("open key directory: %w", err)
	}
	return priv, nil
}

// GeneratedKey describes a freshly generated signing key file.
type GeneratedKey struct {
	Algorithm    string
	KeyID        string
	PublicKeyB64 string // raw public key, base64 (what verifiers pin inline)
	PublicKeyPEM []byte // PKIX "PUBLIC KEY" PEM (what verifiers pin as a file)
}

// GenerateKeyFile creates a new private key at path (0600, refusing to
// overwrite) for key rotation and returns only public material.
func GenerateKeyFile(path, alg string) (*GeneratedKey, error) {
	priv, err := writeNewKeyFile(path, alg)
	if err != nil {
		return nil, err
	}
	var pub any
	out := &GeneratedKey{Algorithm: alg}
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		p := k.Public().(ed25519.PublicKey)
		pub, out.KeyID, out.PublicKeyB64 = p, protocol.ExpectedKeyID(p), base64.StdEncoding.EncodeToString(p)
	case *mldsa.PrivateKey:
		p := k.PublicKey()
		pub, out.KeyID, out.PublicKeyB64 = p, protocol.MLDSA65KeyID(p), base64.StdEncoding.EncodeToString(p.Bytes())
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	out.PublicKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return out, nil
}

func parsePEMKey(b []byte, alg string) (any, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block found")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	switch alg {
	case AlgorithmEd25519:
		if priv, ok := k.(ed25519.PrivateKey); ok {
			return priv, nil
		}
		return nil, errors.New("PEM key is not Ed25519")
	case AlgorithmMLDSA65:
		if priv, ok := k.(*mldsa.PrivateKey); ok && priv.PublicKey().Parameters() == mldsa.MLDSA65() {
			return priv, nil
		}
		return nil, errors.New("PEM key is not ML-DSA-65")
	}
	return nil, fmt.Errorf("unknown algorithm %q", alg)
}

func decodeRaw(raw string) ([]byte, error) {
	if hb, err := hex.DecodeString(raw); err == nil {
		return hb, nil
	} else if bb, err := base64.StdEncoding.DecodeString(raw); err == nil {
		return bb, nil
	}
	return nil, errors.New("expected hex or base64 encoded key")
}

func parseRawKey(raw string) (ed25519.PrivateKey, error) {
	b, err := decodeRaw(raw)
	if err != nil {
		return nil, err
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		return ed25519.NewKeyFromSeed(b[:ed25519.SeedSize]), nil
	default:
		return nil, fmt.Errorf("key must be %d or %d bytes, got %d", ed25519.SeedSize, ed25519.PrivateKeySize, len(b))
	}
}

func parseRawMLDSA65Seed(raw string) (*mldsa.PrivateKey, error) {
	b, err := decodeRaw(raw)
	if err != nil {
		return nil, err
	}
	if len(b) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("ml-dsa-65 seed must be %d bytes, got %d", mldsa.PrivateKeySize, len(b))
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), b)
}

func (s *Signer) KeyID() string                { return s.keyID }
func (s *Signer) PublicKey() ed25519.PublicKey { return s.pub }

// PublicKeyBase64 returns the raw 32-byte public key, base64-encoded.
func (s *Signer) PublicKeyBase64() string { return base64.StdEncoding.EncodeToString(s.pub) }

// MLDSA65KeyID / MLDSA65PublicKey / MLDSA65PublicKeyBase64 describe the
// ML-DSA-65 key (raw 1952-byte public key for the base64 form).
func (s *Signer) MLDSA65KeyID() string               { return s.mlID }
func (s *Signer) MLDSA65PublicKey() *mldsa.PublicKey { return s.mlPub }
func (s *Signer) MLDSA65PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(s.mlPub.Bytes())
}

// MLDSA65PublicKeyPEM returns the PKIX "PUBLIC KEY" PEM, the preferred form
// for verifiers' mldsa65_public_key_files.
func (s *Signer) MLDSA65PublicKeyPEM() string {
	der, err := x509.MarshalPKIXPublicKey(s.mlPub)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// PublicKeyInfo describes one signing public key for the REST API, MCP and
// the Console. Context is the ML-DSA-65 signing context for agent policy.
type PublicKeyInfo struct {
	Algorithm    string `json:"algorithm"`
	KeyID        string `json:"key_id"`
	PublicKeyB64 string `json:"public_key_b64"`
	PublicKeyPEM string `json:"public_key_pem,omitempty"`
	Context      string `json:"mldsa_context_agent_policy,omitempty"`
}

// PublicKeys lists both signing keys, Ed25519 first.
func (s *Signer) PublicKeys() []PublicKeyInfo {
	edDER, _ := x509.MarshalPKIXPublicKey(s.pub)
	return []PublicKeyInfo{
		{Algorithm: AlgorithmEd25519, KeyID: s.keyID, PublicKeyB64: s.PublicKeyBase64(),
			PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edDER}))},
		{Algorithm: AlgorithmMLDSA65, KeyID: s.mlID, PublicKeyB64: s.MLDSA65PublicKeyBase64(),
			PublicKeyPEM: s.MLDSA65PublicKeyPEM(), Context: protocol.MLDSA65ContextAgentPolicy},
	}
}

// Trust is the server's own trust set (its current keys, both required), used
// to re-verify stored revisions before publishing them.
func (s *Signer) Trust() *protocol.PolicyTrust {
	t, err := protocol.NewPolicyTrust(protocol.SignatureModeDual, []ed25519.PublicKey{s.pub}, []*mldsa.PublicKey{s.mlPub})
	if err != nil {
		panic(err) // keys were validated at construction
	}
	return t
}

// Sign signs payload with Ed25519 and returns (sha256 hex, base64 signature).
func (s *Signer) Sign(payload []byte) (string, string) {
	sum := sha256.Sum256(payload)
	sig := ed25519.Sign(s.priv, payload)
	return hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(sig)
}

// DualSignature is a payload digest plus both signatures over the same bytes.
type DualSignature struct {
	SHA256           string
	SignatureEd25519 string
	SignatureMLDSA65 string
	MLDSA65KeyID     string
}

// SignDual signs the exact payload bytes with both keys; ctx is the ML-DSA-65
// context string (protocol.MLDSA65Context*).
func (s *Signer) SignDual(payload []byte, ctx string) (DualSignature, error) {
	sum, edSig := s.Sign(payload)
	mlSig, err := s.ml.Sign(nil, payload, &mldsa.Options{Context: ctx})
	if err != nil {
		return DualSignature{}, err
	}
	return DualSignature{SHA256: sum, SignatureEd25519: edSig, SignatureMLDSA65: base64.StdEncoding.EncodeToString(mlSig), MLDSA65KeyID: s.mlID}, nil
}

func (s *Signer) mac(b []byte) []byte {
	m := hmac.New(sha256.New, s.confirmKey)
	m.Write(b)
	return m.Sum(nil)
}
