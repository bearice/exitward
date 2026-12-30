package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// KubernetesConfig enables the read-only Kubernetes / K3s Pod workload
// identity adapter (internal/adapters/k8s). It LISTs and WATCHes Pods (and
// optionally ReplicaSets) and binds each eligible Pod IP inside pod_cidrs to a
// stable k8s-<namespace>-<workload>-<digest> host (binding source k8s_pod). It never
// writes to the Kubernetes API and never writes egress policy.
type KubernetesConfig struct {
	Enabled     bool   `yaml:"enabled"`
	NetworkID   string `yaml:"network_id"`   // Exitward network the Pod IPs belong to
	ClusterName string `yaml:"cluster_name"` // label used in seeded host context (default "default")
	// APIURL is the API server base URL (https:// required; plain http://
	// only for a loopback host, e.g. a local kubectl proxy in tests).
	APIURL string `yaml:"api_url"`
	// Bearer token of a read-only ServiceAccount (pods get/list/watch,
	// optionally replicasets list). Exactly one of token_env (preferred),
	// token_file (re-read on every request so projected tokens rotate) or
	// token. The token value is never logged.
	TokenEnv  string `yaml:"token_env"`
	TokenFile string `yaml:"token_file"`
	Token     string `yaml:"token"`
	// CAFile is a PEM CA bundle verifying the API server certificate (system
	// roots when empty). TLS verification can never be disabled.
	CAFile string `yaml:"ca_file"`
	// PodCIDRs is the hard allowlist of Pod IPs that may ever be bound.
	PodCIDRs []string `yaml:"pod_cidrs"`
	// NamespaceAggregation lists namespaces whose Pods collapse into a
	// single k8s-<namespace> host.
	NamespaceAggregation []string `yaml:"namespace_aggregation"`
	// ExcludeNamespaces lists namespaces the adapter ignores entirely (their
	// Pod IPs fall back to cidr_map attribution).
	ExcludeNamespaces []string `yaml:"exclude_namespaces"`
	ResyncIntervalSec int      `yaml:"resync_interval_sec"` // full LIST reconciliation (default 300, min 30)
	TimeoutSec        int      `yaml:"timeout_sec"`         // LIST request timeout (default 30)
	MaxResponseBytes  int64    `yaml:"max_response_bytes"`  // LIST body / single watch event cap (default 64 MiB)
}

// Kubernetes adapter bounds.
const (
	KubernetesMinResyncSec       = 30
	KubernetesMaxTimeoutSec      = 600
	KubernetesMinResponseBytes   = 4 << 10
	KubernetesMaxTokenFileBytes  = 64 << 10
	KubernetesMaxCAFileBytes     = 4 << 20
	kubernetesDefaultClusterName = "default"
)

var (
	// k8sWorkloadHostIDRe matches the deterministic host IDs the Kubernetes
	// adapter generates ("k8s-<slug>-<12 hex identity digest>"). Operators
	// may not create hosts in this form (static_hosts / create_host), so a
	// generated ID can never silently adopt an operator-made host.
	k8sWorkloadHostIDRe = regexp.MustCompile(`^(?i)k8s-[a-z0-9._-]*-[0-9a-f]{12}$`)
	k8sNamespaceRe      = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	k8sClusterRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
)

// IsK8sWorkloadHostID reports whether id has the form of a Kubernetes
// adapter workload host ID ("k8s-<slug>-<12 hex>"), reserved for the adapter.
func IsK8sWorkloadHostID(id string) bool { return k8sWorkloadHostIDRe.MatchString(id) }

// WithDefaults returns a copy with zero values replaced by adapter defaults.
func (c KubernetesConfig) WithDefaults() KubernetesConfig {
	if strings.TrimSpace(c.ClusterName) == "" {
		c.ClusterName = kubernetesDefaultClusterName
	}
	if c.ResyncIntervalSec == 0 {
		c.ResyncIntervalSec = 300
	}
	if c.TimeoutSec == 0 {
		c.TimeoutSec = 30
	}
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = 64 << 20
	}
	return c
}

// IsLoopbackHost reports whether host (no port) is 127.0.0.1, ::1 or localhost.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a == netip.MustParseAddr("127.0.0.1") || a == netip.IPv6Loopback()
	}
	return false
}

// ParseAPIURL validates a Kubernetes API base URL: absolute https:// (or
// http:// to a loopback host), no userinfo, query or fragment.
func (c KubernetesConfig) ParseAPIURL() (*url.URL, error) {
	raw := strings.TrimSpace(c.APIURL)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, errors.New("kubernetes.api_url must be an absolute https:// URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return nil, errors.New("kubernetes.api_url must not carry credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return nil, errors.New("kubernetes.api_url must use https:// (plain http:// is only allowed for a loopback host)")
		}
	default:
		return nil, errors.New("kubernetes.api_url must be an absolute https:// URL")
	}
	if host := u.Hostname(); host == "" || (strings.Contains(host, ":") && net.ParseIP(host) == nil) {
		return nil, errors.New("kubernetes.api_url has an invalid host")
	}
	return u, nil
}

// ParsePodCIDRs returns the canonical (masked) pod_cidrs allowlist.
func (c KubernetesConfig) ParsePodCIDRs() ([]netip.Prefix, error) {
	if len(c.PodCIDRs) == 0 {
		return nil, errors.New("kubernetes.pod_cidrs must list at least one CIDR when kubernetes.enabled is true")
	}
	out := make([]netip.Prefix, 0, len(c.PodCIDRs))
	seen := map[netip.Prefix]bool{}
	for _, raw := range c.PodCIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("kubernetes.pod_cidrs: invalid CIDR %q: %w", raw, err)
		}
		if p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return nil, fmt.Errorf("kubernetes.pod_cidrs: invalid CIDR %q", raw)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("kubernetes.pod_cidrs: %q is too broad (a /0 is not an allowlist)", raw)
		}
		p = p.Masked()
		if seen[p] {
			return nil, fmt.Errorf("kubernetes.pod_cidrs: duplicate CIDR %q", raw)
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// LoadCAPool reads ca_file into a cert pool (nil, nil when ca_file is empty).
func (c KubernetesConfig) LoadCAPool() (*x509.CertPool, error) {
	path := strings.TrimSpace(c.CAFile)
	if path == "" {
		return nil, nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("kubernetes.ca_file: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() > KubernetesMaxCAFileBytes {
		return nil, fmt.Errorf("kubernetes.ca_file %q must be a regular file of at most %d bytes", path, KubernetesMaxCAFileBytes)
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("kubernetes.ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("kubernetes.ca_file %q contains no valid PEM certificate", path)
	}
	return pool, nil
}

// ResolveToken returns the bearer token from token_env, token_file or token
// (exactly one is configured). The value must never be logged.
func (c KubernetesConfig) ResolveToken() (string, error) {
	switch {
	case strings.TrimSpace(c.TokenEnv) != "":
		v := strings.TrimSpace(os.Getenv(strings.TrimSpace(c.TokenEnv)))
		if v == "" {
			return "", fmt.Errorf("kubernetes.token_env %q is unset or empty", strings.TrimSpace(c.TokenEnv))
		}
		return v, nil
	case strings.TrimSpace(c.TokenFile) != "":
		path := strings.TrimSpace(c.TokenFile)
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("kubernetes.token_file: %w", err)
		}
		defer f.Close()
		buf, err := io.ReadAll(io.LimitReader(f, KubernetesMaxTokenFileBytes+1))
		if err != nil {
			return "", fmt.Errorf("kubernetes.token_file: %w", err)
		}
		if len(buf) > KubernetesMaxTokenFileBytes {
			return "", fmt.Errorf("kubernetes.token_file %q exceeds %d bytes", path, KubernetesMaxTokenFileBytes)
		}
		v := strings.TrimSpace(string(buf))
		if v == "" {
			return "", fmt.Errorf("kubernetes.token_file %q is empty", path)
		}
		return v, nil
	case strings.TrimSpace(c.Token) != "":
		return strings.TrimSpace(c.Token), nil
	}
	return "", errors.New("kubernetes requires one of token_env, token_file or token")
}

func validateNamespaceList(field string, list []string) (map[string]bool, error) {
	out := make(map[string]bool, len(list))
	for _, ns := range list {
		if !k8sNamespaceRe.MatchString(ns) {
			return nil, fmt.Errorf("kubernetes.%s: %q is not a valid namespace name", field, ns)
		}
		if out[ns] {
			return nil, fmt.Errorf("kubernetes.%s: duplicate namespace %q", field, ns)
		}
		out[ns] = true
	}
	return out, nil
}

// Validate checks an enabled kubernetes block (call after WithDefaults).
// knownNets may be empty (no networks declared).
func (c KubernetesConfig) Validate(knownNets map[string]struct{}) error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.NetworkID) == "" {
		return errors.New("kubernetes.network_id is required when kubernetes.enabled is true")
	}
	if len(knownNets) > 0 {
		if _, ok := knownNets[c.NetworkID]; !ok {
			return fmt.Errorf("kubernetes references unknown network_id %q", c.NetworkID)
		}
	}
	if !k8sClusterRe.MatchString(c.ClusterName) {
		return fmt.Errorf("kubernetes.cluster_name %q must match %s", c.ClusterName, k8sClusterRe.String())
	}
	if _, err := c.ParseAPIURL(); err != nil {
		return err
	}
	set := 0
	for _, v := range []string{c.TokenEnv, c.TokenFile, c.Token} {
		if strings.TrimSpace(v) != "" {
			set++
		}
	}
	if set != 1 {
		return errors.New("kubernetes requires exactly one of token_env (preferred), token_file or token")
	}
	if _, err := c.LoadCAPool(); err != nil {
		return err
	}
	if _, err := c.ParsePodCIDRs(); err != nil {
		return err
	}
	agg, err := validateNamespaceList("namespace_aggregation", c.NamespaceAggregation)
	if err != nil {
		return err
	}
	excl, err := validateNamespaceList("exclude_namespaces", c.ExcludeNamespaces)
	if err != nil {
		return err
	}
	for ns := range agg {
		if excl[ns] {
			return fmt.Errorf("kubernetes: namespace %q is both aggregated and excluded", ns)
		}
	}
	if c.ResyncIntervalSec < KubernetesMinResyncSec {
		return fmt.Errorf("kubernetes.resync_interval_sec must be >= %d", KubernetesMinResyncSec)
	}
	if c.TimeoutSec < 1 || c.TimeoutSec > KubernetesMaxTimeoutSec {
		return fmt.Errorf("kubernetes.timeout_sec must be within 1..%d", KubernetesMaxTimeoutSec)
	}
	if c.MaxResponseBytes < KubernetesMinResponseBytes {
		return fmt.Errorf("kubernetes.max_response_bytes must be >= %d", KubernetesMinResponseBytes)
	}
	return nil
}
