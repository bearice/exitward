// Package policy implements Exitward's transactional policy-write service:
// scoped idempotency, network state_version CAS, protected-host two-step
// confirmation, temporary-grant guards, immutable audit, and Ed25519-signed
// desired-policy revisions with an expiry reaper.
package policy

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bearice/exitward/internal/config"
)

const signingKeyFile = "policy_signing_ed25519.pem"

// Signer holds the Ed25519 policy-revision signing key.
type Signer struct {
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	keyID string
	// confirmKey authenticates stateless protected-host confirmation tokens.
	confirmKey []byte
}

// NewSigner wraps an existing private key.
func NewSigner(priv ed25519.PrivateKey) *Signer {
	pub := priv.Public().(ed25519.PublicKey)
	kid := sha256.Sum256(pub)
	mac := hmac.New(sha256.New, priv.Seed())
	mac.Write([]byte("exitward/confirmation-token/v1"))
	return &Signer{
		priv:       priv,
		pub:        pub,
		keyID:      hex.EncodeToString(kid[:8]),
		confirmKey: mac.Sum(nil),
	}
}

// GenerateSigner creates an ephemeral in-memory signer (tests).
func GenerateSigner() (*Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return NewSigner(priv), nil
}

// LoadOrCreateSigner resolves the signing key in priority order:
//  1. policy.signing_key_env (base64 or hex 32-byte seed / 64-byte private key)
//  2. policy.signing_key_path (PEM PKCS#8); generated with 0600 perms if missing
//  3. <policy.data_dir or fallbackDir>/policy_signing_ed25519.pem (generated if missing)
func LoadOrCreateSigner(cfg config.PolicyConfig, fallbackDir string) (*Signer, error) {
	if cfg.SigningKeyEnv != "" {
		if raw := strings.TrimSpace(os.Getenv(cfg.SigningKeyEnv)); raw != "" {
			priv, err := parseRawKey(raw)
			if err != nil {
				return nil, fmt.Errorf("policy.signing_key_env %s: %w", cfg.SigningKeyEnv, err)
			}
			return NewSigner(priv), nil
		}
	}
	path := cfg.SigningKeyPath
	if path == "" {
		dir := cfg.DataDir
		if dir == "" {
			dir = fallbackDir
		}
		if dir == "" {
			dir = "."
		}
		path = filepath.Join(dir, signingKeyFile)
	}
	if b, err := os.ReadFile(path); err == nil {
		priv, err := parsePEMKey(b)
		if err != nil {
			return nil, fmt.Errorf("policy signing key %s: %w", path, err)
		}
		return NewSigner(priv), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read policy signing key: %w", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create signing key dir: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			// Lost a creation race: load the winner's key.
			b, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil, rerr
			}
			p, perr := parsePEMKey(b)
			if perr != nil {
				return nil, perr
			}
			return NewSigner(p), nil
		}
		return nil, fmt.Errorf("write policy signing key: %w", err)
	}
	if _, err := f.Write(pemBytes); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return NewSigner(priv), nil
}

func parsePEMKey(b []byte) (ed25519.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block found")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("PEM key is not Ed25519")
	}
	return priv, nil
}

func parseRawKey(raw string) (ed25519.PrivateKey, error) {
	var b []byte
	if hb, err := hex.DecodeString(raw); err == nil {
		b = hb
	} else if bb, err := base64.StdEncoding.DecodeString(raw); err == nil {
		b = bb
	} else {
		return nil, errors.New("expected hex or base64 encoded key")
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

func (s *Signer) KeyID() string                { return s.keyID }
func (s *Signer) PublicKey() ed25519.PublicKey { return s.pub }

// PublicKeyBase64 returns the raw 32-byte public key, base64-encoded.
func (s *Signer) PublicKeyBase64() string { return base64.StdEncoding.EncodeToString(s.pub) }

// Sign signs payload and returns (sha256 hex, base64 signature).
func (s *Signer) Sign(payload []byte) (string, string) {
	sum := sha256.Sum256(payload)
	sig := ed25519.Sign(s.priv, payload)
	return hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(sig)
}

func (s *Signer) mac(b []byte) []byte {
	m := hmac.New(sha256.New, s.confirmKey)
	m.Write(b)
	return m.Sum(nil)
}
