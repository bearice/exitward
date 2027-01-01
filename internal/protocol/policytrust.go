package protocol

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// SignatureMode selects which policy signatures a verifier requires.
//
// SignatureModeEd25519 (the default) requires a valid Ed25519 signature from a
// pinned key; an ML-DSA-65 signature, when present and keys are pinned, is
// checked and reported but never causes a rejection. SignatureModeDual
// requires both a valid Ed25519 and a valid ML-DSA-65 signature, each from a
// pinned key; a missing, empty, malformed or wrong second signature is
// rejected.
type SignatureMode string

const (
	SignatureModeEd25519 SignatureMode = "ed25519"
	SignatureModeDual    SignatureMode = "ed25519+mldsa65"
)

// ML-DSA-65 context strings (FIPS 204 ctx) give each signed object its own
// domain, so a signature over one object type can never verify as another.
// Both signatures always cover the exact same payload bytes. The Ed25519
// signature has no context: its format is fixed by v0.14.0 verifiers.
const (
	MLDSA65ContextAgentPolicy    = "exitward/agent-policy/v1"
	MLDSA65ContextPolicyRevision = "exitward/policy-revision/v1"
)

// AlgorithmEd25519 and AlgorithmMLDSA65 are the algorithm names published by
// the REST API, MCP and logs.
const (
	AlgorithmEd25519 = "ed25519"
	AlgorithmMLDSA65 = "ml-dsa-65"
)

// ParseSignatureMode maps a config value to a mode; "" means ed25519.
func ParseSignatureMode(s string) (SignatureMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", string(SignatureModeEd25519):
		return SignatureModeEd25519, nil
	case string(SignatureModeDual):
		return SignatureModeDual, nil
	default:
		return "", fmt.Errorf("signature_mode must be %q or %q (got %q)", SignatureModeEd25519, SignatureModeDual, s)
	}
}

// MLDSA65KeyID is the hex of the first 8 bytes of SHA-256 over the raw
// 1952-byte ML-DSA-65 public key, the same construction as ExpectedKeyID.
func MLDSA65KeyID(pub *mldsa.PublicKey) string {
	sum := sha256.Sum256(pub.Bytes())
	return hex.EncodeToString(sum[:8])
}

// PolicyTrust is the single verification policy shared by every consumer of
// signed policy (agent syncer, nft-helper, proxy, evictor, exporters and the
// server's revision relay). It pins one or more keys per algorithm so keys can
// be rotated without an outage: any pinned Ed25519 key together with any
// pinned ML-DSA-65 key is accepted.
type PolicyTrust struct {
	mode    SignatureMode
	ed      map[string]ed25519.PublicKey
	ml      map[string]*mldsa.PublicKey
	edOrder []string
	mlOrder []string
}

// NewPolicyTrust validates and builds a trust set. At least one Ed25519 key is
// always required (the payload key_id names it); dual mode also requires at
// least one ML-DSA-65 key.
func NewPolicyTrust(mode SignatureMode, ed []ed25519.PublicKey, ml []*mldsa.PublicKey) (*PolicyTrust, error) {
	if mode == "" {
		mode = SignatureModeEd25519
	}
	if mode != SignatureModeEd25519 && mode != SignatureModeDual {
		return nil, fmt.Errorf("unknown signature mode %q", mode)
	}
	t := &PolicyTrust{mode: mode, ed: map[string]ed25519.PublicKey{}, ml: map[string]*mldsa.PublicKey{}}
	for _, k := range ed {
		if len(k) != ed25519.PublicKeySize {
			return nil, errors.New("invalid ed25519 public key size")
		}
		id := ExpectedKeyID(k)
		if _, dup := t.ed[id]; dup {
			return nil, fmt.Errorf("ed25519 key %s is pinned more than once", id)
		}
		t.ed[id] = append(ed25519.PublicKey(nil), k...)
		t.edOrder = append(t.edOrder, id)
	}
	for _, k := range ml {
		if k == nil || k.Parameters() != mldsa.MLDSA65() {
			return nil, errors.New("pinned ML-DSA public key must be ML-DSA-65")
		}
		id := MLDSA65KeyID(k)
		if _, dup := t.ml[id]; dup {
			return nil, fmt.Errorf("ml-dsa-65 key %s is pinned more than once", id)
		}
		t.ml[id] = k
		t.mlOrder = append(t.mlOrder, id)
	}
	if len(t.ed) == 0 {
		return nil, errors.New("policy trust requires at least one pinned Ed25519 public key")
	}
	if mode == SignatureModeDual && len(t.ml) == 0 {
		return nil, fmt.Errorf("signature_mode %q requires at least one pinned ML-DSA-65 public key", mode)
	}
	return t, nil
}

// Ed25519Trust is shorthand for the v0.14.0 behaviour: one pinned Ed25519 key,
// ML-DSA not required.
func Ed25519Trust(pub ed25519.PublicKey) (*PolicyTrust, error) {
	return NewPolicyTrust(SignatureModeEd25519, []ed25519.PublicKey{pub}, nil)
}

func (t *PolicyTrust) Mode() SignatureMode { return t.mode }

// RequiresMLDSA65 reports whether the verifier currently requires both signatures.
func (t *PolicyTrust) RequiresMLDSA65() bool { return t.mode == SignatureModeDual }

// Ed25519KeyIDs and MLDSA65KeyIDs list the pinned key ids in config order.
func (t *PolicyTrust) Ed25519KeyIDs() []string { return append([]string(nil), t.edOrder...) }
func (t *PolicyTrust) MLDSA65KeyIDs() []string { return append([]string(nil), t.mlOrder...) }

// FloorOnly returns a copy that only requires the Ed25519 signature. It exists
// solely for reading a persisted rollback high-water mark: a stored envelope
// written before ML-DSA was required (or before the server signed with it)
// must still be able to raise the rollback floor after the setting changes,
// otherwise an upgrade would discard the floor or block policy. A floor can
// only make a verifier refuse older policy; it never authorises enforcement,
// so callers must verify any bundle they enforce with the full trust.
func (t *PolicyTrust) FloorOnly() *PolicyTrust {
	c := *t
	c.mode = SignatureModeEd25519
	return &c
}

// SignatureCheck reports which pinned keys verified a payload.
type SignatureCheck struct {
	Ed25519KeyID string
	// MLDSA65KeyID is set when an ML-DSA-65 signature verified against a
	// pinned key, in either mode.
	MLDSA65KeyID string
	// MLDSA65Error explains why the ML-DSA-65 signature did not verify
	// (missing, malformed, unknown key or wrong). Empty when it verified.
	MLDSA65Error string
}

// MLDSA65Verified reports whether a valid ML-DSA-65 signature was present.
func (c SignatureCheck) MLDSA65Verified() bool { return c.MLDSA65KeyID != "" }

// VerifySignatures checks both signatures over the exact payload bytes.
// edKeyID is the key_id from inside the signed payload (it selects the pinned
// Ed25519 key; an attacker cannot change it without breaking the signature).
// mlKeyID is the unsigned envelope hint selecting the pinned ML-DSA-65 key;
// editing it can only cause a rejection. ctx is the ML-DSA-65 context string.
func (t *PolicyTrust) VerifySignatures(payload []byte, edKeyID, edSigB64, mlKeyID, mlSigB64, ctx string) (SignatureCheck, error) {
	var res SignatureCheck
	pub, ok := t.ed[edKeyID]
	if !ok {
		return res, fmt.Errorf("ed25519 key_id %q is not pinned", edKeyID)
	}
	sig, err := base64.StdEncoding.DecodeString(edSigB64)
	if err != nil {
		return res, fmt.Errorf("decode ed25519 signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, payload, sig) {
		return res, errors.New("ed25519 signature verification failed")
	}
	res.Ed25519KeyID = edKeyID
	if mlErr := t.verifyMLDSA65(payload, mlKeyID, mlSigB64, ctx); mlErr != nil {
		res.MLDSA65Error = mlErr.Error()
		if t.mode == SignatureModeDual {
			return res, mlErr
		}
	} else {
		res.MLDSA65KeyID = mlKeyID
	}
	return res, nil
}

func (t *PolicyTrust) verifyMLDSA65(payload []byte, keyID, sigB64, ctx string) error {
	if sigB64 == "" {
		return errors.New("ml-dsa-65 signature missing")
	}
	if len(t.ml) == 0 {
		return errors.New("no ml-dsa-65 public key pinned")
	}
	pub, ok := t.ml[keyID]
	if !ok {
		return fmt.Errorf("ml-dsa-65 key_id %q is not pinned", keyID)
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("decode ml-dsa-65 signature: %w", err)
	}
	if len(sig) != mldsa.MLDSA65SignatureSize {
		return errors.New("ml-dsa-65 signature has the wrong length")
	}
	if err := mldsa.Verify(pub, payload, sig, &mldsa.Options{Context: ctx}); err != nil {
		return errors.New("ml-dsa-65 signature verification failed")
	}
	return nil
}

// ResolveTrust returns trust, or an Ed25519-only trust for the single key pub
// when trust is nil (the component-options shorthand used before key sets).
func ResolveTrust(trust *PolicyTrust, pub ed25519.PublicKey) (*PolicyTrust, error) {
	if trust != nil {
		return trust, nil
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("pinned policy trust (or ed25519 public key) required")
	}
	return Ed25519Trust(pub)
}
