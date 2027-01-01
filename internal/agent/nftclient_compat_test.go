package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/nfthelper"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/protocol/policytest"
)

// v014Envelope is the exact v0.14.0 envelope struct the old helper decodes
// with DisallowUnknownFields.
type v014Envelope struct {
	PayloadJSON      json.RawMessage `json:"payload_json"`
	SHA256           string          `json:"sha256"`
	SignatureEd25519 string          `json:"signature_ed25519"`
}

// serveHelper runs a helper on a unix socket. legacy makes /v1/stage decode
// like a v0.14.0 helper (strict, no ML-DSA fields, same error format).
func serveHelper(t *testing.T, mutate func(*nfthelper.Config), legacy bool) (sock string, pub ed25519.PublicKey, priv ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ = ed25519.GenerateKey(rand.Reader)
	dir, err := os.MkdirTemp("", "nftc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock = filepath.Join(dir, "h.sock")
	gid := 990
	hcfg := &nfthelper.Config{SocketPath: sock, AllowedGID: &gid, PublicKey: base64.StdEncoding.EncodeToString(pub),
		HWMPath: filepath.Join(dir, "policy.hwm"), NetworkID: "net-e2e", DryRun: true, NFTPath: mustExe(t),
		LocalCIDRs: []string{"192.0.2.0/24"}, GatewayIPs: []string{"192.0.2.1"}, StrictBootstrapCIDRs: []string{"192.0.2.128/25"}}
	if mutate != nil {
		mutate(hcfg)
	}
	hcfg.ApplyDefaults()
	if err := hcfg.Validate(); err != nil {
		t.Fatal(err)
	}
	srv, err := nfthelper.NewServer(hcfg, &countingRunner{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if legacy {
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != protocol.NFTHelperStagePath {
				inner.ServeHTTP(w, r)
				return
			}
			var env v014Envelope
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&env); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(protocol.NFTHelperError{Error: fmt.Errorf("decode request: %w", err).Error()})
				return
			}
			resp, err := srv.Stage(r.Context(), protocol.AgentPolicyEnvelope{PayloadJSON: env.PayloadJSON, SHA256: env.SHA256, SignatureEd25519: env.SignatureEd25519})
			if err != nil {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(protocol.NFTHelperError{Error: err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(resp)
		})
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: h}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	return sock, pub, priv
}

func compatEnvelope(t *testing.T, pub ed25519.PublicKey, priv ed25519.PrivateKey, ml *policytest.MLKey) protocol.AgentPolicyEnvelope {
	now := time.Now().UTC().Truncate(time.Second)
	return policytest.Sign(t, protocol.AgentPolicyBundle{SchemaVersion: protocol.AgentPolicySchemaV1, AgentID: "gw-e2e", NetworkID: "net-e2e",
		PolicyRevision: 1, PolicyRevisionSHA256: "rev-1", StateVersion: 1, IssuedAt: now.Format(time.RFC3339Nano),
		ValidUntil: now.Add(time.Hour).Format(time.RFC3339Nano), KeyID: protocol.ExpectedKeyID(pub), Enforcement: protocol.EnforcementDesiredOnly,
		Content: protocol.AgentPolicyContent{Hosts: []protocol.PolicyHost{}, AddressBindings: []protocol.PolicyAddressBinding{},
			CIDRBindings: []protocol.PolicyCIDRBinding{}, Rules: []protocol.PolicyRule{}, MandatoryDenies: []protocol.PolicyMandatoryDeny{}}}, priv, ml)
}

// New agent, old (v0.14.0) helper: e.g. a NixOS switch restarted the agent
// first. The agent falls back to the legacy envelope and policy still applies.
func TestNFTClientNewAgentOldHelperFallsBackToLegacyEnvelope(t *testing.T) {
	sock, pub, priv := serveHelper(t, nil, true)
	ml := policytest.NewMLKey(t)
	env := compatEnvelope(t, pub, priv, &ml)
	c := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: sock, TimeoutSec: 5})
	src := &staticEnvelope{}
	src.set(env)
	if err := c.Reconcile(context.Background(), src); err != nil {
		t.Fatalf("new agent vs old helper: %v", err)
	}
	st, err := c.HelperStatus(context.Background())
	if err != nil || st.BundleSHA256 != env.SHA256 || st.Mode != "dry_run" {
		t.Fatalf("helper status %+v %v", st, err)
	}
}

// New agent, new helper in dual mode: no fallback needed, mode is reported.
// A stripped envelope (what the fallback or a compromised agent would send)
// is refused by the helper's own config.
func TestNFTClientNewHelperDualModeDecidesItself(t *testing.T) {
	ml := policytest.NewMLKey(t)
	sock, pub, priv := serveHelper(t, func(c *nfthelper.Config) {
		c.SignatureMode = string(protocol.SignatureModeDual)
		c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(ml.Pub.Bytes())}
	}, false)
	env := compatEnvelope(t, pub, priv, &ml)
	c := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: sock, TimeoutSec: 5})
	src := &staticEnvelope{}
	src.set(env.WithoutMLDSA65()) // old agent, or a downgrade attempt
	if err := c.Reconcile(context.Background(), src); err == nil || !strings.Contains(err.Error(), "ml-dsa-65") {
		t.Fatalf("dual-mode helper accepted an envelope without ML-DSA: %v", err)
	}
	src.set(env)
	if err := c.Reconcile(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	if a := c.Adapter(); a.Counters["signature_requires_mldsa65"] != 1 {
		t.Fatalf("helper mode not surfaced: %+v", a)
	}
}

// Old agent (relays the v0.14.0 envelope) with a new helper in the default
// mode keeps working.
func TestNFTClientOldAgentNewHelperDefaultMode(t *testing.T) {
	sock, pub, priv := serveHelper(t, nil, false)
	c := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: sock, TimeoutSec: 5})
	src := &staticEnvelope{}
	src.set(compatEnvelope(t, pub, priv, nil))
	if err := c.Reconcile(context.Background(), src); err != nil {
		t.Fatal(err)
	}
	if a := c.Adapter(); a.Counters["signature_requires_mldsa65"] != 0 {
		t.Fatalf("adapter %+v", a)
	}
}

// The helper's own ML-DSA-65 verdict is surfaced while it is still in
// ed25519 mode, so a wrong pin shows up before the switch.
func TestNFTClientSurfacesHelperMLDSAPinCheck(t *testing.T) {
	ml, wrong := policytest.NewMLKey(t), policytest.NewMLKey(t)
	for _, tc := range []struct {
		name string
		pin  policytest.MLKey
		want int64
	}{{"right pin", ml, 1}, {"wrong pin", wrong, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			sock, pub, priv := serveHelper(t, func(c *nfthelper.Config) {
				c.MLDSA65PublicKeys = []string{base64.StdEncoding.EncodeToString(tc.pin.Pub.Bytes())}
			}, false)
			c := NewNFTClient(config.EnforcementConfig{Enabled: true, HelperSocket: sock, TimeoutSec: 5})
			src := &staticEnvelope{}
			src.set(compatEnvelope(t, pub, priv, &ml))
			if err := c.Reconcile(context.Background(), src); err != nil {
				t.Fatal(err)
			}
			a := c.Adapter()
			if v, ok := a.Counters["signature_mldsa65_verified"]; !ok || v != tc.want || a.Counters["signature_requires_mldsa65"] != 0 {
				t.Fatalf("adapter %+v", a)
			}
		})
	}
}
