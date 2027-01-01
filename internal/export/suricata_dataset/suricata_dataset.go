// Package suricatadataset exports Exitward's unconditional global denies as
// Suricata dataset files (ARCHITECTURE.md §5.2 "Optional Inline Dataset
// Exporter", Phase 3D). Disabled by default.
//
// Contract:
//   - Only unconditional global denies of a verified signed bundle are
//     exported (see package globaldeny); host- and role-scoped denies are
//     refused and listed as skipped in the manifest.
//   - The exporter only ever ADDS deny entries. It never exports allows or
//     exceptions and therefore never lifts the strict UDP/443 rejection of
//     enforce_whitelist hosts (§4.1); the manifest records that invariant.
//   - Each generation is staged in its own versioned directory
//     (<dir>/v-<digest>/), then published by one atomic swap of the
//     <dir>/current symlink and <dir>/manifest.json (temp + fsync + rename).
//     Suricata rules reference <dir>/current/<file>.
//   - An injectable Reloader (e.g. SocketReloader, which speaks Suricata's
//     unix-command protocol; no subprocesses) and Canary verify the swap.
//     On failure the previous generation is restored. desired_digest and
//     applied_digest are tracked separately.
package suricatadataset

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/export/globaldeny"
	"github.com/bearice/exitward/internal/protocol"
)

// AdapterName is the AgentHealth adapter for this exporter.
const AdapterName = "suricata_dataset_export"

// Dataset file names (inside the version directory).
const (
	DomainsFile  = "exitward-deny-domains.lst"
	SuffixesFile = "exitward-deny-suffixes.lst"
	IPsFile      = "exitward-deny-ips.lst"
	ManifestFile = "manifest.json"
	CurrentLink  = "current"
	stateFile    = "state.json"
	schema       = "exitward.suricata_dataset.v1"
	keepVersions = 2
)

// Dataset describes one exported file.
type Dataset struct {
	Name string `json:"name"`
	// Type is the Suricata dataset type: "string" (base64-encoded lines)
	// or "ip" (one literal IPv4/IPv6 address per line).
	Type   string `json:"type"`
	File   string `json:"file"` // relative to the export dir, via "current/"
	Match  string `json:"match"`
	Count  int    `json:"count"`
	SHA256 string `json:"sha256"`
}

// Manifest is the published description of one generation.
type Manifest struct {
	Schema         string               `json:"schema"`
	Version        string               `json:"version"`
	DesiredDigest  string               `json:"desired_digest"`
	PolicyRevision int64                `json:"policy_revision"`
	BundleSHA256   string               `json:"bundle_sha256"`
	GeneratedAt    string               `json:"generated_at"`
	Datasets       []Dataset            `json:"datasets"`
	Skipped        []globaldeny.Skipped `json:"skipped"`
	Invariants     map[string]bool      `json:"invariants"`
	Unexported     []globaldeny.Entry   `json:"unexported_prefixes"`
}

// Reloader asks Suricata to pick up the newly published generation.
type Reloader interface {
	Reload(ctx context.Context, m Manifest) error
}

// Canary verifies the published generation is live.
type Canary interface {
	Verify(ctx context.Context, dir string, m Manifest) error
}

// Options configures an Exporter.
type Options struct {
	Dir string
	// Trust is the pinned policy trust; PublicKey is the legacy
	// Ed25519-only shorthand.
	Trust        *protocol.PolicyTrust
	PublicKey    ed25519.PublicKey
	MaxClockSkew time.Duration
	Reloader     Reloader // nil: no reload (Suricata picks files up on its own restart)
	Canary       Canary   // nil: FileCanary
	Now          func() time.Time
	Logger       *slog.Logger
}

// Exporter writes dataset generations.
type Exporter struct {
	opts Options

	mu        sync.Mutex
	desired   string
	applied   string
	revision  int64
	lastError string
	exports   int64
}

type state struct {
	AppliedDigest string `json:"applied_digest"`
	Version       string `json:"version"`
	UpdatedAt     string `json:"updated_at"`
}

// New validates opts, creates Dir and loads the persisted applied digest.
func New(opts Options) (*Exporter, error) {
	if !filepath.IsAbs(opts.Dir) {
		return nil, errors.New("suricata_dataset: dir must be absolute")
	}
	trust, err := protocol.ResolveTrust(opts.Trust, opts.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("suricata_dataset: %w", err)
	}
	opts.Trust = trust
	if opts.Canary == nil {
		opts.Canary = FileCanary{}
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if err := os.MkdirAll(opts.Dir, 0o755); err != nil {
		return nil, err
	}
	x := &Exporter{opts: opts}
	if raw, err := os.ReadFile(filepath.Join(opts.Dir, stateFile)); err == nil {
		var st state
		if json.Unmarshal(raw, &st) == nil {
			x.applied = st.AppliedDigest
		}
	}
	return x, nil
}

// Status is (desired digest, applied digest, last error).
func (x *Exporter) Status() (desired, applied, lastErr string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.desired, x.applied, x.lastError
}

// Adapter reports exporter health for AgentHealth.
func (x *Exporter) Adapter() protocol.Adapter {
	x.mu.Lock()
	defer x.mu.Unlock()
	a := protocol.Adapter{Name: AdapterName, Status: "ok", LastError: x.lastError, EventsRead: x.exports}
	if x.lastError != "" || (x.desired != "" && x.desired != x.applied) {
		a.Status = "degraded"
	}
	return a
}

func b64Lines(vals []string) []byte {
	var b strings.Builder
	for _, v := range vals {
		b.WriteString(base64.StdEncoding.EncodeToString([]byte(v)))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// render builds the dataset files and manifest for a selected set.
func render(set globaldeny.Set, now time.Time) (Manifest, map[string][]byte) {
	var domains, suffixes, ips []string
	for _, e := range set.ExactDomains {
		domains = append(domains, e.Value)
	}
	for _, e := range set.SuffixDomains {
		// Leading dot: a strict-subdomain match ("*.base", never the apex),
		// for rules using the dotprefix transform with endswith.
		suffixes = append(suffixes, "."+e.Value)
	}
	var unexported []globaldeny.Entry
	for _, e := range set.Prefixes {
		var p = e.Value
		if i := strings.IndexByte(p, '/'); i >= 0 {
			addr, bits := p[:i], p[i+1:]
			full := "32"
			if strings.Contains(addr, ":") {
				full = "128"
			}
			if bits != full {
				// Suricata ip datasets hold addresses, not prefixes: a wider
				// CIDR stays enforced by the helper / proxy only.
				unexported = append(unexported, e)
				continue
			}
			p = addr
		}
		ips = append(ips, p)
	}
	files := map[string][]byte{DomainsFile: b64Lines(domains), SuffixesFile: b64Lines(suffixes), IPsFile: []byte(joinLines(ips))}
	if unexported == nil {
		unexported = []globaldeny.Entry{}
	}
	m := Manifest{Schema: schema, PolicyRevision: set.PolicyRevision, BundleSHA256: set.BundleSHA256, GeneratedAt: now.Format(time.RFC3339Nano),
		Datasets: []Dataset{
			{Name: "exitward-deny-domains", Type: "string", File: CurrentLink + "/" + DomainsFile, Match: "exact", Count: len(domains), SHA256: sha(files[DomainsFile])},
			{Name: "exitward-deny-suffixes", Type: "string", File: CurrentLink + "/" + SuffixesFile, Match: "dot_suffix", Count: len(suffixes), SHA256: sha(files[SuffixesFile])},
			{Name: "exitward-deny-ips", Type: "ip", File: CurrentLink + "/" + IPsFile, Match: "exact", Count: len(ips), SHA256: sha(files[IPsFile])},
		},
		Skipped:    set.Skipped,
		Unexported: unexported,
		Invariants: map[string]bool{
			"global_unconditional_denies_only": true,
			"never_exports_allows":             true,
			"udp443_strict_reject_unchanged":   true,
		}}
	// The desired digest covers exactly what Suricata will enforce.
	m.DesiredDigest = globaldeny.Digest(struct {
		D []Dataset
		S []globaldeny.Skipped
		U []globaldeny.Entry
	}{m.Datasets, m.Skipped, m.Unexported})
	m.Version = "v-" + m.DesiredDigest[:16]
	return m, files
}

func joinLines(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	return strings.Join(vals, "\n") + "\n"
}

// Export verifies env, selects global denies and publishes them if the
// desired digest differs from the applied one. It is idempotent.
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
		return fmt.Errorf("suricata_dataset: %w", err)
	}
	x.mu.Lock()
	if b.PolicyRevision < x.revision {
		x.mu.Unlock()
		return errors.New("suricata_dataset: policy rollback rejected")
	}
	x.mu.Unlock()
	m, files := render(globaldeny.Select(b, env.SHA256), now)
	x.mu.Lock()
	x.desired, x.revision = m.DesiredDigest, b.PolicyRevision
	applied := x.applied
	x.mu.Unlock()

	dir := x.opts.Dir
	cur, _ := os.Readlink(filepath.Join(dir, CurrentLink))
	if applied == m.DesiredDigest && cur == m.Version {
		return nil
	}

	// Stage the version directory (files and its own manifest copy).
	vdir := filepath.Join(dir, m.Version)
	if err := os.MkdirAll(vdir, 0o755); err != nil {
		return err
	}
	for name, data := range files {
		if err := globaldeny.WriteFileAtomic(filepath.Join(vdir, name), data, 0o644); err != nil {
			return err
		}
	}
	mraw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	mraw = append(mraw, '\n')
	if err := globaldeny.WriteFileAtomic(filepath.Join(vdir, ManifestFile), mraw, 0o644); err != nil {
		return err
	}
	if err := globaldeny.SyncDir(vdir); err != nil {
		return err
	}

	// Publish: one atomic link swap plus one atomic manifest swap.
	prevManifest, _ := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err := swapLink(dir, m.Version); err != nil {
		return err
	}
	if err := globaldeny.WriteFileAtomic(filepath.Join(dir, ManifestFile), mraw, 0o644); err != nil {
		return err
	}
	verr := error(nil)
	if x.opts.Reloader != nil {
		verr = x.opts.Reloader.Reload(ctx, m)
	}
	if verr == nil {
		verr = x.opts.Canary.Verify(ctx, dir, m)
	}
	if verr != nil {
		// Roll back to the previous generation (best effort) so Suricata
		// never keeps half-verified state; applied_digest is unchanged.
		switch {
		case cur != "" && cur != m.Version:
			_ = swapLink(dir, cur)
			if prevManifest != nil {
				_ = globaldeny.WriteFileAtomic(filepath.Join(dir, ManifestFile), prevManifest, 0o644)
			}
			if x.opts.Reloader != nil {
				_ = x.opts.Reloader.Reload(ctx, m)
			}
		case cur == "":
			// No previous generation: unpublish rather than keep it.
			_ = os.Remove(filepath.Join(dir, CurrentLink))
			_ = os.Remove(filepath.Join(dir, ManifestFile))
			_ = globaldeny.SyncDir(dir)
		}
		return fmt.Errorf("suricata_dataset: generation %s not applied: %w", m.Version, verr)
	}
	st, _ := json.Marshal(state{AppliedDigest: m.DesiredDigest, Version: m.Version, UpdatedAt: now.Format(time.RFC3339Nano)})
	if err := globaldeny.WriteFileAtomic(filepath.Join(dir, stateFile), st, 0o644); err != nil {
		return err
	}
	x.mu.Lock()
	x.applied = m.DesiredDigest
	x.exports++
	x.mu.Unlock()
	x.gc(m.Version, cur)
	if x.opts.Logger != nil {
		x.opts.Logger.Info("suricata dataset generation applied", "version", m.Version, "policy_revision", m.PolicyRevision,
			"domains", m.Datasets[0].Count, "suffixes", m.Datasets[1].Count, "ips", m.Datasets[2].Count, "skipped", len(m.Skipped))
	}
	return nil
}

// swapLink atomically repoints dir/current at target (a sibling name).
func swapLink(dir, target string) error {
	tmp := filepath.Join(dir, "."+CurrentLink+".tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, CurrentLink)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return globaldeny.SyncDir(dir)
}

// gc removes version directories other than the current and previous one.
func (x *Exporter) gc(current, previous string) {
	ents, err := os.ReadDir(x.opts.Dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if !e.IsDir() || !strings.HasPrefix(n, "v-") || n == current || n == previous {
			continue
		}
		_ = os.RemoveAll(filepath.Join(x.opts.Dir, n))
	}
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
				x.opts.Logger.Warn("suricata dataset export failed", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// FileCanary re-reads every dataset through dir/current and checks it
// matches the manifest digests (the generation Suricata will load).
type FileCanary struct{}

func (FileCanary) Verify(_ context.Context, dir string, m Manifest) error {
	for _, d := range m.Datasets {
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(d.File)))
		if err != nil {
			return err
		}
		if sha(raw) != d.SHA256 {
			return fmt.Errorf("canary: %s digest mismatch", d.File)
		}
	}
	return nil
}

// SocketReloader triggers "reload-rules" over Suricata's unix-command
// socket (JSON protocol 0.2) in pure Go: no suricatasc, no subprocess.
type SocketReloader struct {
	Path    string
	Timeout time.Duration
}

func (r SocketReloader) Reload(ctx context.Context, _ Manifest) error {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", r.Path)
	if err != nil {
		return err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	dec := json.NewDecoder(c)
	enc := json.NewEncoder(c)
	for _, msg := range []any{map[string]string{"version": "0.2"}, map[string]string{"command": "reload-rules"}} {
		if err := enc.Encode(msg); err != nil {
			return err
		}
		var resp struct {
			Return  string          `json:"return"`
			Message json.RawMessage `json:"message"`
		}
		if err := dec.Decode(&resp); err != nil {
			return err
		}
		if resp.Return != "OK" {
			return fmt.Errorf("suricata unix-command: %s %s", resp.Return, string(resp.Message))
		}
	}
	return nil
}
