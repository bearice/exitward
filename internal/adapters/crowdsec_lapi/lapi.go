// Package crowdseclapi mirrors CrowdSec Local API decisions into Exitward's
// external_decisions table, read-only, by polling the bouncer decision stream
// (GET /v1/decisions/stream). Decisions only feed ti_hit reviews; nothing here
// writes egress policy, and nothing is ever pushed back to CrowdSec.
//
// Loop prevention: decisions carrying Exitward provenance (origin "exitward",
// scenario "exitward/..." or "exitward-...") are produced from Exitward's own
// JSONL exports and are skipped so they can never re-trigger reviews.
package crowdseclapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

// ExitwardProvenance is the origin / scenario prefix of Exitward's own exports.
const ExitwardProvenance = "exitward"

// ErrResponseTooLarge reports a stream body above max_response_bytes.
var ErrResponseTooLarge = errors.New("crowdsec lapi response exceeds max_response_bytes")

// ErrMalformedResponse reports a stream body that is not the expected
// {"new": [...]|null, "deleted": [...]|null} envelope.
var ErrMalformedResponse = errors.New("crowdsec lapi response is not a decision stream envelope")

// Decision is one entry of the LAPI decision stream.
type Decision struct {
	ID       int64  `json:"id"`
	UUID     string `json:"uuid"`
	Origin   string `json:"origin"`
	Type     string `json:"type"`
	Scope    string `json:"scope"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Scenario string `json:"scenario"`
}

// StreamResponse is the body of GET /v1/decisions/stream.
type StreamResponse struct {
	New     []Decision `json:"new"`
	Deleted []Decision `json:"deleted"`
}

// DecisionKey is the stable per-instance identity of a decision.
func (d Decision) DecisionKey() string {
	if d.ID > 0 {
		return strconv.FormatInt(d.ID, 10)
	}
	return strings.TrimSpace(d.UUID)
}

// IsExitwardProvenance reports decisions derived from Exitward's own exports.
func IsExitwardProvenance(origin, scenario string) bool {
	if strings.EqualFold(strings.TrimSpace(origin), ExitwardProvenance) {
		return true
	}
	scen := strings.ToLower(strings.TrimSpace(scenario))
	return strings.HasPrefix(scen, ExitwardProvenance+"/") || strings.HasPrefix(scen, ExitwardProvenance+"-")
}

// Stats is a point-in-time snapshot of poller counters.
type Stats struct {
	Polls             int64
	FullSyncs         int64
	Errors            int64
	ConsecutiveErrors int
	Upserted          int64
	Deleted           int64
	SkippedLoop       int64
	SkippedInvalid    int64
	LastError         string
	LastSuccess       time.Time
}

// Poller polls one CrowdSec LAPI and applies decision deltas to a store.
type Poller struct {
	cfg    config.CrowdSecLAPIConfig
	apiKey string
	st     store.Store
	client *http.Client
	now    func() time.Time

	mu          sync.Mutex
	needFull    bool
	lastFull    time.Time
	generation  int64
	stats       Stats
	streamURL   string
	maxBodySize int64
}

// New builds a poller. The API key is resolved from api_key_env (preferred)
// or api_key.
func New(cfg config.CrowdSecLAPIConfig, st store.Store) (*Poller, error) {
	cfg = cfg.WithDefaults()
	key := config.ResolveSecret(cfg.APIKey, cfg.APIKeyEnv)
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("crowdsec_lapi: api key is empty (set api_key or api_key_env)")
	}
	if strings.TrimSpace(cfg.NetworkID) == "" {
		return nil, errors.New("crowdsec_lapi: network_id is required")
	}
	base, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, fmt.Errorf("crowdsec_lapi: invalid url %q", cfg.URL)
	}
	base.Path = strings.TrimRight(base.Path, "/") + "/v1/decisions/stream"
	base.RawQuery, base.Fragment = "", ""
	return &Poller{
		cfg:    cfg,
		apiKey: key,
		st:     st,
		client: &http.Client{
			Timeout: time.Duration(cfg.TimeoutSec) * time.Second,
			// Never follow redirects: the API key must not leak to another origin.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now:         func() time.Time { return time.Now().UTC() },
		needFull:    true,
		streamURL:   base.String(),
		maxBodySize: cfg.MaxResponseBytes,
	}, nil
}

// SetClock overrides the time source (tests).
func (p *Poller) SetClock(now func() time.Time) { p.now = now }

// Stats returns a counters snapshot.
func (p *Poller) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stats
}

// Run polls immediately and then every poll_interval_sec until ctx is done.
func (p *Poller) Run(ctx context.Context, onErr func(error)) {
	interval := time.Duration(p.cfg.PollIntervalSec) * time.Second
	for {
		if err := p.PollOnce(ctx); err != nil && onErr != nil && ctx.Err() == nil {
			onErr(err)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// PollOnce performs one stream request and applies it. It requests a
// startup=true full snapshot on the first poll, immediately after ANY failed
// poll (the stream is relative to the last pull, so a lost/ambiguous delta
// can only be recovered by a full resync), and every resync_interval_sec;
// otherwise an incremental delta. Existing rows are retained until a valid
// full snapshot commits atomically.
func (p *Poller) PollOnce(ctx context.Context) error {
	p.mu.Lock()
	full := p.needFull || p.now().Sub(p.lastFull) >= time.Duration(p.cfg.ResyncIntervalSec)*time.Second
	p.mu.Unlock()

	resp, err := p.fetch(ctx, full)
	if err == nil {
		err = p.apply(ctx, resp, full)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.stats.Polls++
	if err != nil {
		p.stats.Errors++
		p.stats.ConsecutiveErrors++
		p.stats.LastError = err.Error()
		// LAPI may already have advanced our bouncer cursor (failed apply,
		// ambiguous read, decode or size error): the delta is lost, so the
		// next poll must rebuild state with a full snapshot.
		p.needFull = true
		return err
	}
	p.stats.ConsecutiveErrors = 0
	p.stats.LastSuccess = p.now()
	if full {
		p.stats.FullSyncs++
		p.needFull = false
		p.lastFull = p.now()
		p.stats.LastError = ""
	}
	return nil
}

func (p *Poller) fetch(ctx context.Context, startup bool) (*StreamResponse, error) {
	u := p.streamURL + "?startup=" + strconv.FormatBool(startup)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Api-Key", p.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "exitward-crowdsec-lapi/1")
	res, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("crowdsec lapi request: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, p.maxBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("crowdsec lapi read: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		snippet := strings.TrimSpace(string(body[:min(len(body), 256)]))
		return nil, fmt.Errorf("crowdsec lapi HTTP %d: %s", res.StatusCode, snippet)
	}
	if int64(len(body)) > p.maxBodySize {
		return nil, ErrResponseTooLarge
	}
	return decodeStream(body)
}

// decodeStream validates the envelope before decoding: the body must be a
// JSON object carrying both "new" and "deleted" as arrays or null (CrowdSec
// encodes empty lists as null). A top-level null, a non-object, or an
// unrelated object is rejected instead of decoding to an empty snapshot.
func decodeStream(body []byte) (*StreamResponse, error) {
	var env map[string]json.RawMessage
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("crowdsec lapi decode: %w", err)
	}
	if env == nil {
		return nil, fmt.Errorf("%w: null body", ErrMalformedResponse)
	}
	for _, k := range []string{"new", "deleted"} {
		raw, ok := env[k]
		if !ok {
			return nil, fmt.Errorf("%w: missing %q", ErrMalformedResponse, k)
		}
		if t := strings.TrimSpace(string(raw)); t != "null" && !strings.HasPrefix(t, "[") {
			return nil, fmt.Errorf("%w: %q is not an array", ErrMalformedResponse, k)
		}
	}
	var sr StreamResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, fmt.Errorf("crowdsec lapi decode: %w", err)
	}
	return &sr, nil
}

// apply converts a stream response into one atomic store delta.
func (p *Poller) apply(ctx context.Context, sr *StreamResponse, full bool) error {
	now := p.now()
	upserts := make([]store.ExternalDecisionRecord, 0, len(sr.New))
	var skippedLoop, skippedInvalid int64
	for _, d := range sr.New {
		rec, ok, loop := Convert(d, now)
		if loop {
			skippedLoop++
			continue
		}
		if !ok {
			skippedInvalid++
			continue
		}
		upserts = append(upserts, rec)
	}
	deleted := make([]string, 0, len(sr.Deleted))
	for _, d := range sr.Deleted {
		if k := d.DecisionKey(); k != "" {
			deleted = append(deleted, k)
		}
	}

	p.mu.Lock()
	gen := p.generation
	if full || gen == 0 {
		// Generations only need to increase across full syncs, including
		// across restarts: seed from the wall clock.
		gen = max(gen+1, now.UnixMicro())
	}
	p.mu.Unlock()

	if err := p.st.ApplyExternalDecisionDelta(ctx, p.cfg.SourceInstance, p.cfg.NetworkID, upserts, deleted, full, gen, now); err != nil {
		return fmt.Errorf("apply crowdsec decisions: %w", err)
	}

	p.mu.Lock()
	p.generation = gen
	p.stats.Upserted += int64(len(upserts))
	p.stats.Deleted += int64(len(deleted))
	p.stats.SkippedLoop += skippedLoop
	p.stats.SkippedInvalid += skippedInvalid
	p.mu.Unlock()
	return nil
}

// Convert maps a LAPI decision to a store record. ok is false for unusable
// decisions (unsupported scope, malformed value, non-positive duration, no
// id); loop is true for decisions carrying Exitward provenance.
func Convert(d Decision, now time.Time) (rec store.ExternalDecisionRecord, ok bool, loop bool) {
	if IsExitwardProvenance(d.Origin, d.Scenario) {
		return rec, false, true
	}
	key := d.DecisionKey()
	if key == "" {
		return rec, false, false
	}
	scope, value, valid := store.CanonicalDecisionTarget(d.Scope, d.Value)
	if !valid {
		return rec, false, false
	}
	dur, err := time.ParseDuration(strings.TrimSpace(d.Duration))
	if err != nil || dur <= 0 {
		return rec, false, false
	}
	dtype := strings.ToLower(strings.TrimSpace(d.Type))
	if dtype == "" {
		dtype = "ban"
	}
	return store.ExternalDecisionRecord{
		DecisionID:   key,
		Origin:       strings.TrimSpace(d.Origin),
		Scope:        scope,
		Value:        value,
		DecisionType: dtype,
		Scenario:     strings.TrimSpace(d.Scenario),
		ExpiresAt:    now.Add(dur).UTC(),
		UpdatedAt:    now,
	}, true, false
}
