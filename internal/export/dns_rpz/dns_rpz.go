// Package dnsrpz exports Exitward's unconditional global DOMAIN denies as a
// DNS Response Policy Zone (ARCHITECTURE.md §5.4 "Optional RPZ Exporter",
// Phase 3D). Disabled by default.
//
// Contract:
//   - Only unconditional global exact_domain / suffix_domain denies of a
//     verified signed bundle are exported (package globaldeny). Host- and
//     role-scoped denies, conditional denies, denies shadowed by an
//     override_allow, and ip_cidr denies are not.
//   - exact_domain "a.example" -> "a.example CNAME ." (NXDOMAIN);
//     suffix_domain "*.example" -> "*.example CNAME ." (strict subdomains,
//     never the apex, matching Exitward's suffix semantics).
//   - The SOA serial is persisted atomically BEFORE the zone is written and
//     strictly increases on every write, including a policy rollback or a
//     content revert to an earlier zone, and across restarts and clock
//     steps backwards: serial = max(last + 1, unix seconds).
//   - desired_digest (what the zone should contain, serial excluded) and
//     applied_digest (what was last written and reloaded) are tracked
//     separately; the zone is rewritten only when they differ.
//   - Writes are atomic (temp + fsync + rename + directory fsync). An
//     optional Reloader (no subprocesses in this package) notifies the
//     resolver; resolvers that watch the file need none.
package dnsrpz

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/export/globaldeny"
	"github.com/bearice/exitward/internal/protocol"
)

// AdapterName is the AgentHealth adapter for this exporter.
const AdapterName = "dns_rpz_export"

// Reloader tells the resolver to reload the zone.
type Reloader interface {
	Reload(ctx context.Context, zone string, serial uint32) error
}

// Options configures an Exporter.
type Options struct {
	Path      string
	StatePath string
	Zone      string // absolute origin, e.g. "rpz.exitward."
	TTL       int
	// Trust is the pinned policy trust; PublicKey is the legacy
	// Ed25519-only shorthand.
	Trust        *protocol.PolicyTrust
	PublicKey    ed25519.PublicKey
	MaxClockSkew time.Duration
	Reloader     Reloader
	Now          func() time.Time
	Logger       *slog.Logger
}

// State is persisted at StatePath.
type State struct {
	Serial         uint32 `json:"serial"`
	DesiredDigest  string `json:"desired_digest"`
	AppliedDigest  string `json:"applied_digest"`
	PolicyRevision int64  `json:"policy_revision"`
	UpdatedAt      string `json:"updated_at"`
}

// Exporter writes RPZ zone generations.
type Exporter struct {
	opts Options

	mu        sync.Mutex
	st        State
	lastError string
	writes    int64
}

// New validates opts and loads the persisted serial / digests.
func New(opts Options) (*Exporter, error) {
	if !filepath.IsAbs(opts.Path) || !filepath.IsAbs(opts.StatePath) || opts.Path == opts.StatePath {
		return nil, errors.New("dns_rpz: path and state_path must be distinct absolute paths")
	}
	trust, err := protocol.ResolveTrust(opts.Trust, opts.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("dns_rpz: %w", err)
	}
	opts.Trust = trust
	if opts.Zone == "" {
		opts.Zone = "rpz.exitward."
	}
	if !strings.HasSuffix(opts.Zone, ".") {
		return nil, errors.New("dns_rpz: zone must be absolute (end in '.')")
	}
	if _, ok := zoneName(strings.TrimSuffix(opts.Zone, ".")); !ok {
		return nil, errors.New("dns_rpz: invalid zone name")
	}
	if opts.TTL <= 0 {
		opts.TTL = 60
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	for _, p := range []string{opts.Path, opts.StatePath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
	}
	x := &Exporter{opts: opts}
	raw, err := os.ReadFile(opts.StatePath)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &x.st); err != nil {
			// A corrupt state file must never reset the serial downwards:
			// refuse to run until an operator repairs it.
			return nil, fmt.Errorf("dns_rpz: corrupt state %s: %w", opts.StatePath, err)
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, err
	}
	return x, nil
}

func zoneName(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_') {
			return "", false
		}
	}
	return strings.ToLower(s), true
}

// State returns a copy of the persisted state.
func (x *Exporter) State() State {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.st
}

// Adapter reports exporter health for AgentHealth.
func (x *Exporter) Adapter() protocol.Adapter {
	x.mu.Lock()
	defer x.mu.Unlock()
	a := protocol.Adapter{Name: AdapterName, Status: "ok", LastError: x.lastError, EventsRead: x.writes}
	if x.lastError != "" || (x.st.DesiredDigest != "" && x.st.DesiredDigest != x.st.AppliedDigest) {
		a.Status = "degraded"
	}
	return a
}

// records returns the RPZ owner names (relative to the zone) in order.
func records(set globaldeny.Set) []string {
	var out []string
	for _, e := range set.ExactDomains {
		out = append(out, e.Value)
	}
	for _, e := range set.SuffixDomains {
		out = append(out, "*."+e.Value)
	}
	return out
}

// Render returns the zone text for owners at serial.
func (x *Exporter) Render(owners []string, serial uint32, set globaldeny.Set, desired string) []byte {
	var b strings.Builder
	ttl := strconv.Itoa(x.opts.TTL)
	fmt.Fprintf(&b, "; Exitward DNS RPZ: unconditional global domain denies only. Generated; do not edit.\n")
	fmt.Fprintf(&b, "; policy_revision=%d bundle_sha256=%s desired_digest=%s\n", set.PolicyRevision, set.BundleSHA256, desired)
	fmt.Fprintf(&b, "$ORIGIN %s\n$TTL %s\n", strings.ToLower(x.opts.Zone), ttl)
	fmt.Fprintf(&b, "@ IN SOA localhost. hostmaster.localhost. ( %d 3600 600 86400 %s )\n", serial, ttl)
	b.WriteString("@ IN NS localhost.\n")
	for _, o := range owners {
		fmt.Fprintf(&b, "%s IN CNAME .\n", o)
	}
	return []byte(b.String())
}

// Export verifies env and rewrites the zone when the desired content
// differs from what was last applied.
func (x *Exporter) Export(ctx context.Context, env protocol.AgentPolicyEnvelope) error {
	err := x.export(ctx, env)
	x.mu.Lock()
	if err != nil {
		x.lastError = err.Error()
	} else {
		x.lastError = ""
	}
	x.mu.Unlock()
	return err
}

func (x *Exporter) export(ctx context.Context, env protocol.AgentPolicyEnvelope) error {
	now := x.opts.Now()
	b, err := globaldeny.VerifyEnvelope(x.opts.Trust, env, now, x.opts.MaxClockSkew)
	if err != nil {
		return fmt.Errorf("dns_rpz: %w", err)
	}
	set := globaldeny.Select(b, env.SHA256)
	owners := records(set)
	desired := globaldeny.Digest(struct {
		Zone   string
		TTL    int
		Owners []string
	}{strings.ToLower(x.opts.Zone), x.opts.TTL, owners})

	x.mu.Lock()
	st := x.st
	x.mu.Unlock()
	if _, err := os.Stat(x.opts.Path); err == nil && st.AppliedDigest == desired {
		if st.DesiredDigest != desired {
			st.DesiredDigest = desired
			_ = x.persist(st)
		}
		return nil
	}
	if st.Serial == math.MaxUint32 {
		return errors.New("dns_rpz: SOA serial space exhausted; reset requires operator action")
	}
	serial := st.Serial + 1
	if u := now.Unix(); u > int64(serial) && u < math.MaxUint32 {
		serial = uint32(u)
	}
	// Burn the serial durably before the zone can be observed with it.
	st.Serial, st.DesiredDigest, st.PolicyRevision, st.UpdatedAt = serial, desired, b.PolicyRevision, now.Format(time.RFC3339Nano)
	if err := x.persist(st); err != nil {
		return err
	}
	if err := globaldeny.WriteFileAtomic(x.opts.Path, x.Render(owners, serial, set, desired), 0o644); err != nil {
		return err
	}
	if x.opts.Reloader != nil {
		if err := x.opts.Reloader.Reload(ctx, x.opts.Zone, serial); err != nil {
			return fmt.Errorf("dns_rpz: reload serial %d: %w", serial, err)
		}
	}
	st.AppliedDigest = desired
	if err := x.persist(st); err != nil {
		return err
	}
	x.mu.Lock()
	x.writes++
	x.mu.Unlock()
	if x.opts.Logger != nil {
		x.opts.Logger.Info("dns rpz zone written", "zone", x.opts.Zone, "serial", serial, "policy_revision", b.PolicyRevision,
			"records", len(owners), "skipped", len(set.Skipped))
	}
	return nil
}

func (x *Exporter) persist(st State) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := globaldeny.WriteFileAtomic(x.opts.StatePath, raw, 0o600); err != nil {
		return err
	}
	x.mu.Lock()
	x.st = st
	x.mu.Unlock()
	return nil
}

// EnvelopeSource yields the current verified policy envelope.
type EnvelopeSource interface {
	CurrentEnvelope() (protocol.AgentPolicyEnvelope, bool)
}

// Run exports the current envelope once per interval until ctx ends.
func (x *Exporter) Run(ctx context.Context, src EnvelopeSource, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if env, ok := src.CurrentEnvelope(); ok {
			if err := x.Export(ctx, env); err != nil && x.opts.Logger != nil && ctx.Err() == nil {
				x.opts.Logger.Warn("dns rpz export failed", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
