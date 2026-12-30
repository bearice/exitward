package k8s

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/store"
)

// Store is the persistence subset the watcher needs (store.Store satisfies it).
type Store interface {
	CurrentHost(ctx context.Context, networkID, hostID string) (*store.HostRecord, error)
	EnsureObservedHost(ctx context.Context, h store.HostRecord) (bool, error)
	BindHostAddress(ctx context.Context, b store.AddressBinding) error
	CloseSourceBinding(ctx context.Context, networkID, ip, hostID, source string, at time.Time) (bool, error)
	ListActiveBindingsBySource(ctx context.Context, networkID, source string) ([]store.AddressBinding, error)
	ListHostCIDRBindings(ctx context.Context, networkID string) ([]store.HostCIDRBinding, error)
}

// Errors.
var (
	// ErrResponseTooLarge reports a LIST body (or one watch event) above
	// max_response_bytes.
	ErrResponseTooLarge = errors.New("kubernetes api response exceeds max_response_bytes")
	// ErrGone reports an expired resourceVersion (HTTP 410 / watch ERROR
	// 410): the caller must re-LIST from scratch.
	ErrGone = errors.New("kubernetes watch resourceVersion expired (410 Gone)")
)

// StatusError is a non-200 API response.
type StatusError struct {
	Code   int
	Reason string
}

func (e *StatusError) Error() string {
	if e.Code >= 300 && e.Code < 400 {
		return fmt.Sprintf("kubernetes api returned %d (redirects are refused)", e.Code)
	}
	if e.Reason != "" {
		return fmt.Sprintf("kubernetes api returned %d (%s)", e.Code, e.Reason)
	}
	return fmt.Sprintf("kubernetes api returned %d", e.Code)
}

// Stats is a point-in-time snapshot of watcher counters.
type Stats struct {
	Resyncs           int64
	WatchEvents       int64
	Relists410        int64
	Bound             int64
	Closed            int64
	SkippedPrecedence int64
	SkippedOverlap    int64
	Errors            int64
	TrackedPods       int
	ReplicaSetLookup  bool
	LastResourceVer   string
	LastError         string
	LastResync        time.Time
}

type bindKey struct {
	host string // workload host ID (unresolved; the store follows merges)
	ip   netip.Addr
}

type podEntry struct {
	wl  Workload
	ips []netip.Addr
}

// Watcher mirrors Pod IPs of one cluster into k8s_pod address bindings.
// Resync / Watch / Run must not be called concurrently.
type Watcher struct {
	cfg       config.KubernetesConfig
	st        Store
	log       *slog.Logger
	base      *url.URL
	list      *http.Client
	watch     *http.Client
	podCIDRs  []netip.Prefix
	aggregate map[string]bool
	exclude   map[string]bool
	now       func() time.Time
	minBack   time.Duration
	maxBack   time.Duration

	pods      map[string]podEntry // pod UID -> eligible state
	refs      map[bindKey]int     // live Pods per (workload host, ip)
	claims    map[string]string   // host ID -> workload claim key
	hostCache map[string]string   // workload host ID -> merge-resolved host ID
	rsOwners  map[string]string   // nil: ReplicaSet lookup unavailable
	reserved  map[string]bool     // operator-declared host IDs (static_hosts) never adopted
	cidrHosts map[string]bool     // cidr_map host IDs (refreshed every Resync) never adopted
	rsWarned  bool

	mu    sync.Mutex
	stats Stats
}

// New builds a watcher from an enabled kubernetes config. logger may be nil.
func New(cfg config.KubernetesConfig, st Store, logger *slog.Logger) (*Watcher, error) {
	cfg = cfg.WithDefaults()
	if !cfg.Enabled {
		return nil, errors.New("kubernetes: adapter is not enabled")
	}
	if err := cfg.Validate(nil); err != nil {
		return nil, err
	}
	base, err := cfg.ParseAPIURL()
	if err != nil {
		return nil, err
	}
	base.Path = strings.TrimRight(base.Path, "/")
	pool, err := cfg.LoadCAPool()
	if err != nil {
		return nil, err
	}
	pfx, err := cfg.ParsePodCIDRs()
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	transport := &http.Transport{
		// Never route the bearer token through an environment proxy.
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	set := func(list []string) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, ns := range list {
			m[ns] = true
		}
		return m
	}
	return &Watcher{
		cfg:       cfg,
		st:        st,
		log:       logger.With("component", "k8s", "network_id", cfg.NetworkID, "cluster", cfg.ClusterName),
		base:      base,
		list:      &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: noRedirect},
		watch:     &http.Client{Transport: transport, CheckRedirect: noRedirect},
		podCIDRs:  pfx,
		aggregate: set(cfg.NamespaceAggregation),
		exclude:   set(cfg.ExcludeNamespaces),
		now:       func() time.Time { return time.Now().UTC() },
		minBack:   time.Second,
		maxBack:   time.Minute,
		pods:      map[string]podEntry{},
		refs:      map[bindKey]int{},
		claims:    map[string]string{},
		hostCache: map[string]string{},
		reserved:  map[string]bool{},
		cidrHosts: map[string]bool{},
	}, nil
}

// ReserveHostIDs marks operator-declared host IDs (e.g. static_hosts of the
// network, which may legitimately use k8s-* ids such as a cidr_map
// "k8s-pods" host) that a workload must never adopt: a colliding workload
// gets the hashed host ID form instead. Call before Run.
func (w *Watcher) ReserveHostIDs(ids ...string) {
	for _, id := range ids {
		w.reserved[id] = true
	}
}

// SetClock overrides the binding timestamp source (tests).
func (w *Watcher) SetClock(now func() time.Time) { w.now = now }

// SetBackoff overrides the reconnect backoff bounds (tests).
func (w *Watcher) SetBackoff(min, max time.Duration) { w.minBack, w.maxBack = min, max }

// Stats returns a counters snapshot.
func (w *Watcher) Stats() Stats {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.stats
	s.TrackedPods = len(w.pods)
	return s
}

func (w *Watcher) count(f func(*Stats)) {
	w.mu.Lock()
	f(&w.stats)
	w.mu.Unlock()
}

// ---------------------------------------------------------------- HTTP

func (w *Watcher) newRequest(ctx context.Context, path string, q url.Values) (*http.Request, error) {
	u := *w.base
	u.Path = w.base.Path + path
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	token, err := w.cfg.ResolveToken()
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "exitward-k8s-adapter")
	return req, nil
}

// statusErr builds a StatusError from a non-200 response (bounded read; the
// reason comes from a metav1.Status body when present).
func statusErr(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	se := &StatusError{Code: resp.StatusCode}
	var st Status
	if json.Unmarshal(body, &st) == nil && st.Reason != "" {
		se.Reason = st.Reason
	}
	if resp.StatusCode == http.StatusGone {
		return fmt.Errorf("%w: %v", ErrGone, se)
	}
	return se
}

// getList performs a bounded LIST (max_response_bytes, limit+1 read).
func (w *Watcher) getList(ctx context.Context, path string, out any) error {
	req, err := w.newRequest(ctx, path, url.Values{})
	if err != nil {
		return err
	}
	resp, err := w.list.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusErr(resp)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, w.cfg.MaxResponseBytes+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > w.cfg.MaxResponseBytes {
		return ErrResponseTooLarge
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("kubernetes: decode %s: %w", path, err)
	}
	return nil
}

// ---------------------------------------------------------------- pod state

// eligibleIPs returns the canonical, deduplicated, sorted Pod IPs that may be
// bound (nil when the Pod must not hold any binding).
func (w *Watcher) eligibleIPs(p *Pod) []netip.Addr {
	if p.Spec.HostNetwork || w.exclude[p.Metadata.Namespace] || p.Metadata.Namespace == "" || p.Metadata.Name == "" {
		return nil
	}
	switch p.Status.Phase {
	case "Succeeded", "Failed":
		return nil
	}
	raw := make([]string, 0, len(p.Status.PodIPs)+1)
	for _, ip := range p.Status.PodIPs {
		raw = append(raw, ip.IP)
	}
	raw = append(raw, p.Status.PodIP)
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, r := range raw {
		a, err := netip.ParseAddr(strings.TrimSpace(r))
		if err != nil || a.Zone() != "" {
			continue
		}
		a = a.Unmap()
		if seen[a] || !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || !w.inPodCIDRs(a) {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

func (w *Watcher) inPodCIDRs(a netip.Addr) bool {
	for _, p := range w.podCIDRs {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// workloadFor resolves p's workload and applies the host ID collision guard:
// two distinct workloads whose sanitized IDs coincide (e.g. namespace "a-b"
// workload "c" vs namespace "a" workload "b-c") never share a host — the
// later claimant gets the hashed form — and a workload never adopts a
// reserved (static_hosts) or cidr_map host ID.
func (w *Watcher) workloadFor(p *Pod) Workload {
	wl := ResolveWorkload(p, w.rsOwners, w.aggregate)
	key := wl.claimKey()
	owner, claimed := w.claims[wl.HostID]
	if (claimed && owner != key) || w.reserved[wl.HostID] || w.cidrHosts[wl.HostID] {
		alt := hashedID(wl.HostID, key)
		if o2, ok := w.claims[alt]; !ok || o2 == key {
			w.claims[alt] = key
			wl.HostID = alt
			return wl
		}
	}
	w.claims[wl.HostID] = key
	return wl
}

func podKey(p *Pod) string {
	if p.Metadata.UID != "" {
		return p.Metadata.UID
	}
	return p.Metadata.Namespace + "/" + p.Metadata.Name
}

// ensureHost returns the merge-resolved host ID of wl, creating the k8s-*
// host (insert-if-absent, seeded context) when neither it nor a merge
// tombstone exists. An existing host is never modified.
func (w *Watcher) ensureHost(ctx context.Context, wl Workload, at time.Time) (string, error) {
	if id, ok := w.hostCache[wl.HostID]; ok {
		return id, nil
	}
	cur, err := w.st.CurrentHost(ctx, w.cfg.NetworkID, wl.HostID)
	switch {
	case err == nil:
		w.hostCache[wl.HostID] = cur.ID
		return cur.ID, nil
	case !errors.Is(err, store.ErrNotFound):
		return "", err
	}
	created, err := w.st.EnsureObservedHost(ctx, store.HostRecord{
		ID:            wl.HostID,
		NetworkID:     w.cfg.NetworkID,
		DisplayName:   wl.DisplayName,
		Role:          "container",
		Mode:          "observe",
		AgentAutonomy: "suggest_only",
		NameSource:    "auto",
		Context:       SeedContext(wl, w.cfg.ClusterName),
		CreatedAt:     at,
		UpdatedAt:     at,
	})
	if err != nil {
		return "", err
	}
	if created {
		w.log.Info("kubernetes workload host created", "host_id", wl.HostID, "kind", wl.Kind, "workload", wl.DisplayName)
	}
	w.hostCache[wl.HostID] = wl.HostID
	return wl.HostID, nil
}

// bind opens a k8s_pod binding of ip for wl at `at`. Precedence / overlap
// refusals (a static or operator-owned holder) are counted, not errors.
func (w *Watcher) bind(ctx context.Context, wl Workload, ip netip.Addr, at time.Time) error {
	hostID, err := w.ensureHost(ctx, wl, at)
	if err != nil {
		return err
	}
	err = w.st.BindHostAddress(ctx, store.AddressBinding{
		NetworkID:            w.cfg.NetworkID,
		IP:                   ip.String(),
		HostID:               hostID,
		Source:               store.SourceK8sPod,
		ValidFrom:            at,
		SupersedeProvisional: true,
	})
	switch {
	case err == nil:
		w.count(func(s *Stats) { s.Bound++ })
		return nil
	case errors.Is(err, store.ErrBindingPrecedence):
		w.count(func(s *Stats) { s.SkippedPrecedence++ })
		w.log.Debug("kubernetes pod ip held by a higher-provenance host; not bound", "ip", ip.String(), "host_id", hostID)
		return nil
	case errors.Is(err, store.ErrOverlapBinding):
		w.count(func(s *Stats) { s.SkippedOverlap++ })
		return nil
	}
	delete(w.hostCache, wl.HostID) // e.g. host deleted meanwhile: re-resolve next time
	return err
}

func (w *Watcher) closeBinding(ctx context.Context, host string, ip netip.Addr, at time.Time) error {
	closed, err := w.st.CloseSourceBinding(ctx, w.cfg.NetworkID, ip.String(), host, store.SourceK8sPod, at)
	if err != nil {
		return err
	}
	if closed {
		w.count(func(s *Stats) { s.Closed++ })
	}
	return nil
}

func (w *Watcher) release(ctx context.Context, k bindKey, at time.Time) error {
	if n := w.refs[k]; n > 1 {
		w.refs[k] = n - 1
		return nil
	}
	delete(w.refs, k)
	return w.closeBinding(ctx, k.host, k.ip, at)
}

// applyPod handles ADDED / MODIFIED (and DELETED with deleted=true): it
// diffs the Pod's previous eligible (host, ip) pairs against the new ones,
// closing withdrawn bindings and opening new ones.
func (w *Watcher) applyPod(ctx context.Context, p *Pod, deleted bool) error {
	key := podKey(p)
	old := w.pods[key]
	var next podEntry
	if !deleted {
		if ips := w.eligibleIPs(p); len(ips) > 0 {
			next = podEntry{wl: w.workloadFor(p), ips: ips}
		}
	}
	at := w.now()
	oldKeys := map[bindKey]bool{}
	for _, ip := range old.ips {
		oldKeys[bindKey{old.wl.HostID, ip}] = true
	}
	newKeys := map[bindKey]bool{}
	for _, ip := range next.ips {
		newKeys[bindKey{next.wl.HostID, ip}] = true
	}
	var errs []error
	for _, ip := range old.ips {
		if k := (bindKey{old.wl.HostID, ip}); !newKeys[k] {
			if err := w.release(ctx, k, at); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for _, ip := range next.ips {
		if k := (bindKey{next.wl.HostID, ip}); !oldKeys[k] {
			w.refs[k]++
			if err := w.bind(ctx, next.wl, ip, at); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(next.ips) == 0 {
		delete(w.pods, key)
	} else {
		w.pods[key] = next
	}
	return errors.Join(errs...)
}

// ---------------------------------------------------------------- LIST

func (w *Watcher) refreshReplicaSets(ctx context.Context) {
	var list ReplicaSetList
	err := w.getList(ctx, "/apis/apps/v1/replicasets", &list)
	if err == nil {
		w.rsOwners = ReplicaSetOwners(list.Items)
		w.rsWarned = false
		return
	}
	var se *StatusError
	if errors.As(err, &se) && (se.Code == http.StatusForbidden || se.Code == http.StatusNotFound) {
		w.rsOwners = nil // RBAC omits replicasets: hash-strip fallback
	}
	if !w.rsWarned {
		w.rsWarned = true
		w.log.Info("kubernetes replicaset lookup unavailable; using pod-template-hash fallback", "err", err)
	}
}

// pickPodsByIP drops an IP claimed by more than one eligible Pod of
// different workloads from all but one owner (Running over others, then
// the newest creationTimestamp, then name).
func pickPodsByIP(pods []*Pod, entries map[string]podEntry) {
	type cand struct {
		p   *Pod
		key string
	}
	owners := map[netip.Addr][]cand{}
	for _, p := range pods {
		k := podKey(p)
		for _, ip := range entries[k].ips {
			owners[ip] = append(owners[ip], cand{p, k})
		}
	}
	for ip, cs := range owners {
		if len(cs) < 2 {
			continue
		}
		sort.Slice(cs, func(i, j int) bool {
			ri, rj := cs[i].p.Status.Phase == "Running", cs[j].p.Status.Phase == "Running"
			if ri != rj {
				return ri
			}
			if ti, tj := cs[i].p.Metadata.CreationTimestamp, cs[j].p.Metadata.CreationTimestamp; ti != tj {
				return ti > tj
			}
			return cs[i].key < cs[j].key
		})
		for _, c := range cs[1:] {
			e := entries[c.key]
			kept := e.ips[:0:0]
			for _, a := range e.ips {
				if a != ip {
					kept = append(kept, a)
				}
			}
			if len(kept) == 0 {
				delete(entries, c.key)
			} else {
				e.ips = kept
				entries[c.key] = e
			}
		}
	}
}

// Resync performs a full LIST and reconciles every open k8s_pod binding of
// the network with it: bindings no longer backed by an eligible Pod are
// closed, missing ones opened. It returns the list resourceVersion to watch
// from.
func (w *Watcher) Resync(ctx context.Context) (string, error) {
	w.refreshReplicaSets(ctx)
	cidrs, err := w.st.ListHostCIDRBindings(ctx, w.cfg.NetworkID)
	if err != nil {
		w.count(func(s *Stats) { s.Errors++; s.LastError = err.Error() })
		return "", err
	}
	w.cidrHosts = make(map[string]bool, len(cidrs))
	for _, c := range cidrs {
		w.cidrHosts[c.HostID] = true
	}
	var list PodList
	if err := w.getList(ctx, "/api/v1/pods", &list); err != nil {
		w.count(func(s *Stats) { s.Errors++; s.LastError = err.Error() })
		return "", err
	}
	if list.Metadata.Continue != "" {
		err := errors.New("kubernetes: paginated pod list is not supported (unexpected continue token)")
		w.count(func(s *Stats) { s.Errors++; s.LastError = err.Error() })
		return "", err
	}
	pods := make([]*Pod, 0, len(list.Items))
	for i := range list.Items {
		pods = append(pods, &list.Items[i])
	}
	sort.Slice(pods, func(i, j int) bool {
		if pods[i].Metadata.Namespace != pods[j].Metadata.Namespace {
			return pods[i].Metadata.Namespace < pods[j].Metadata.Namespace
		}
		return pods[i].Metadata.Name < pods[j].Metadata.Name
	})
	// Rebuild host ID claims: keep existing claims of workloads still
	// present (stable IDs), then let new workloads claim in sorted order.
	present := map[string]bool{}
	for _, p := range pods {
		if len(w.eligibleIPs(p)) > 0 {
			present[ResolveWorkload(p, w.rsOwners, w.aggregate).claimKey()] = true
		}
	}
	for id, key := range w.claims {
		if !present[key] {
			delete(w.claims, id)
		}
	}
	entries := map[string]podEntry{}
	for _, p := range pods {
		if ips := w.eligibleIPs(p); len(ips) > 0 {
			entries[podKey(p)] = podEntry{wl: w.workloadFor(p), ips: ips}
		}
	}
	pickPodsByIP(pods, entries)
	refs := map[bindKey]int{}
	wls := map[string]Workload{}
	for _, e := range entries {
		for _, ip := range e.ips {
			refs[bindKey{e.wl.HostID, ip}]++
		}
		wls[e.wl.HostID] = e.wl
	}

	at := w.now()
	w.hostCache = map[string]string{}
	desired := map[bindKey]Workload{} // keyed by merge-resolved host
	var errs []error
	keys := make([]bindKey, 0, len(refs))
	for k := range refs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		return keys[i].ip.Less(keys[j].ip)
	})
	for _, k := range keys {
		hid, err := w.ensureHost(ctx, wls[k.host], at)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		desired[bindKey{hid, k.ip}] = wls[k.host]
	}
	active, err := w.st.ListActiveBindingsBySource(ctx, w.cfg.NetworkID, store.SourceK8sPod)
	if err != nil {
		w.count(func(s *Stats) { s.Errors++; s.LastError = err.Error() })
		return "", err
	}
	open := map[bindKey]bool{}
	for _, b := range active {
		a, perr := netip.ParseAddr(b.IP)
		if perr != nil {
			continue
		}
		k := bindKey{b.HostID, a.Unmap()}
		open[k] = true
		if _, ok := desired[k]; !ok {
			if err := w.closeBinding(ctx, b.HostID, k.ip, at); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for _, k := range keys {
		hid, ok := w.hostCache[k.host]
		if !ok || open[bindKey{hid, k.ip}] {
			continue
		}
		if err := w.bind(ctx, wls[k.host], k.ip, at); err != nil {
			errs = append(errs, err)
		}
	}
	w.pods, w.refs = entries, refs
	rv := list.Metadata.ResourceVersion
	w.count(func(s *Stats) {
		s.Resyncs++
		s.LastResync = at
		s.LastResourceVer = rv
		s.ReplicaSetLookup = w.rsOwners != nil
		if len(errs) > 0 {
			s.Errors += int64(len(errs))
			s.LastError = errs[0].Error()
		}
	})
	if err := errors.Join(errs...); err != nil {
		return rv, err
	}
	return rv, nil
}

// ---------------------------------------------------------------- WATCH

// Watch streams Pod watch events from resourceVersion rv until the stream
// ends, deadline passes (nil error) or a failure occurs. It returns the last
// resourceVersion seen; ErrGone means the caller must Resync.
func (w *Watcher) Watch(ctx context.Context, rv string, deadline time.Time) (string, error) {
	wctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	secs := int(time.Until(deadline) / time.Second)
	if secs < 1 {
		secs = 1
	}
	q := url.Values{
		"watch":               {"true"},
		"resourceVersion":     {rv},
		"allowWatchBookmarks": {"true"},
		"timeoutSeconds":      {strconv.Itoa(secs)},
	}
	req, err := w.newRequest(wctx, "/api/v1/pods", q)
	if err != nil {
		return rv, err
	}
	resp, err := w.watch.Do(req)
	if err != nil {
		if wctx.Err() != nil && ctx.Err() == nil {
			return rv, nil
		}
		return rv, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return rv, statusErr(resp)
	}
	sc := bufio.NewScanner(resp.Body)
	maxTok := int(min(w.cfg.MaxResponseBytes, int64(1<<31-1)))
	sc.Buffer(make([]byte, 0, min(64<<10, maxTok)), maxTok)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		next, err := w.handleEvent(ctx, line)
		if next != "" {
			rv = next
		}
		if err != nil {
			if errors.Is(err, ErrGone) {
				return rv, err
			}
			w.count(func(s *Stats) { s.Errors++; s.LastError = err.Error() })
			w.log.Warn("kubernetes watch event failed", "err", err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return rv, ErrResponseTooLarge
		}
		if wctx.Err() != nil && ctx.Err() == nil {
			return rv, nil // our resync deadline: a clean end
		}
		return rv, err
	}
	return rv, nil
}

// handleEvent applies one watch line, returning the new resourceVersion.
// Malformed events are errors (the stream keeps going); ERROR 410 is ErrGone.
func (w *Watcher) handleEvent(ctx context.Context, line []byte) (string, error) {
	var ev WatchEvent
	if err := json.Unmarshal(line, &ev); err != nil {
		return "", fmt.Errorf("kubernetes: malformed watch event: %w", err)
	}
	w.count(func(s *Stats) { s.WatchEvents++ })
	switch ev.Type {
	case "ADDED", "MODIFIED", "DELETED":
		var p Pod
		if err := json.Unmarshal(ev.Object, &p); err != nil {
			return "", fmt.Errorf("kubernetes: malformed %s pod: %w", ev.Type, err)
		}
		return p.Metadata.ResourceVersion, w.applyPod(ctx, &p, ev.Type == "DELETED")
	case "BOOKMARK":
		var p Pod
		if err := json.Unmarshal(ev.Object, &p); err != nil {
			return "", fmt.Errorf("kubernetes: malformed bookmark: %w", err)
		}
		return p.Metadata.ResourceVersion, nil
	case "ERROR":
		var st Status
		_ = json.Unmarshal(ev.Object, &st)
		if st.Code == http.StatusGone {
			return "", fmt.Errorf("%w: %s", ErrGone, st.Reason)
		}
		return "", &StatusError{Code: st.Code, Reason: st.Reason}
	}
	return "", fmt.Errorf("kubernetes: unknown watch event type %q", ev.Type)
}

// ---------------------------------------------------------------- loop

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Run LISTs, then WATCHes until the resync interval elapses, then LISTs again
// (a full reconciliation closing stale bindings), until ctx is cancelled.
// 410 Gone re-LISTs immediately; transient errors back off exponentially.
func (w *Watcher) Run(ctx context.Context) {
	resync := time.Duration(w.cfg.ResyncIntervalSec) * time.Second
	backoff := w.minBack
	grow := func() {
		backoff *= 2
		if backoff > w.maxBack {
			backoff = w.maxBack
		}
	}
	first := true
	for ctx.Err() == nil {
		rv, err := w.Resync(ctx)
		if err != nil && rv == "" {
			if ctx.Err() != nil {
				return
			}
			w.log.Warn("kubernetes pod list failed", "err", err, "retry_in", backoff.String())
			if !sleepCtx(ctx, backoff) {
				return
			}
			grow()
			continue
		}
		st := w.Stats()
		if err != nil {
			w.log.Warn("kubernetes resync applied with errors", "err", err)
		}
		msg := "kubernetes resync complete"
		if first {
			msg, first = "kubernetes initial sync complete", false
		}
		w.log.Info(msg, "tracked_pods", st.TrackedPods, "resource_version", rv, "replicaset_lookup", st.ReplicaSetLookup,
			"bound", st.Bound, "closed", st.Closed, "skipped_precedence", st.SkippedPrecedence)
		backoff = w.minBack
		deadline := time.Now().Add(resync)
		failures := 0
		for ctx.Err() == nil && time.Now().Before(deadline) {
			started := time.Now()
			next, err := w.Watch(ctx, rv, deadline)
			rv = next
			if errors.Is(err, ErrGone) {
				w.count(func(s *Stats) { s.Relists410++ })
				w.log.Info("kubernetes watch expired (410 Gone); relisting")
				break
			}
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				failures++
				w.count(func(s *Stats) { s.Errors++; s.LastError = err.Error() })
				w.log.Warn("kubernetes watch failed; reconnecting", "err", err, "retry_in", backoff.String(), "consecutive_failures", failures)
				if !sleepCtx(ctx, backoff) {
					return
				}
				grow()
				if failures >= 5 {
					break // relist from scratch
				}
				continue
			}
			failures, backoff = 0, w.minBack
			if time.Since(started) < w.minBack && !sleepCtx(ctx, w.minBack) {
				return // stream closed immediately: avoid a hot reconnect loop
			}
		}
	}
}
