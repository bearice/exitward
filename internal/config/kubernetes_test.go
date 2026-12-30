package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func validK8s(t *testing.T) KubernetesConfig {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, testCAPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	return KubernetesConfig{
		Enabled: true, NetworkID: "net-a", APIURL: "https://192.0.2.13:6443", TokenEnv: "EXITWARD_TEST_K8S_TOKEN", CAFile: ca,
		PodCIDRs: []string{"10.42.0.0/16", "2001:db8:42::/64"}, NamespaceAggregation: []string{"ci"}, ExcludeNamespaces: []string{"kube-system"},
	}.WithDefaults()
}

func TestKubernetesDefaults(t *testing.T) {
	c := KubernetesConfig{}.WithDefaults()
	if c.Enabled || c.ClusterName != "default" || c.ResyncIntervalSec != 300 || c.TimeoutSec != 30 || c.MaxResponseBytes != 64<<20 {
		t.Fatalf("defaults: %+v", c)
	}
	if err := c.Validate(nil); err != nil {
		t.Fatalf("disabled block must validate: %v", err)
	}
}

func TestKubernetesValidate(t *testing.T) {
	nets := map[string]struct{}{"net-a": {}}
	if err := validK8s(t).Validate(nets); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for _, u := range []string{"http://127.0.0.1:8001", "http://[::1]:8001", "http://localhost:8001/prefix"} {
		c := validK8s(t)
		c.APIURL = u
		if err := c.Validate(nets); err != nil {
			t.Fatalf("loopback http %s rejected: %v", u, err)
		}
	}
	badCA := filepath.Join(t.TempDir(), "bad.crt")
	if err := os.WriteFile(badCA, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*KubernetesConfig){
		"no network":        func(c *KubernetesConfig) { c.NetworkID = "" },
		"unknown network":   func(c *KubernetesConfig) { c.NetworkID = "net-z" },
		"bad cluster":       func(c *KubernetesConfig) { c.ClusterName = "a b" },
		"no url":            func(c *KubernetesConfig) { c.APIURL = "" },
		"http lan":          func(c *KubernetesConfig) { c.APIURL = "http://192.0.2.13:6443" },
		"http lookalike":    func(c *KubernetesConfig) { c.APIURL = "http://localhost.example:80" },
		"ftp":               func(c *KubernetesConfig) { c.APIURL = "ftp://192.0.2.13" },
		"userinfo":          func(c *KubernetesConfig) { c.APIURL = "https://u:p@192.0.2.13:6443" },
		"query":             func(c *KubernetesConfig) { c.APIURL = "https://192.0.2.13:6443/?x=1" },
		"no token":          func(c *KubernetesConfig) { c.TokenEnv = "" },
		"two tokens":        func(c *KubernetesConfig) { c.Token = "abc" },
		"missing ca":        func(c *KubernetesConfig) { c.CAFile = filepath.Join(t.TempDir(), "nope.crt") },
		"invalid ca pem":    func(c *KubernetesConfig) { c.CAFile = badCA },
		"no pod cidrs":      func(c *KubernetesConfig) { c.PodCIDRs = nil },
		"bad cidr":          func(c *KubernetesConfig) { c.PodCIDRs = []string{"10.42.0.0/33"} },
		"slash zero":        func(c *KubernetesConfig) { c.PodCIDRs = []string{"0.0.0.0/0"} },
		"v6 slash zero":     func(c *KubernetesConfig) { c.PodCIDRs = []string{"::/0"} },
		"dup cidr":          func(c *KubernetesConfig) { c.PodCIDRs = []string{"10.42.0.0/16", "10.42.1.0/16"} },
		"bad namespace":     func(c *KubernetesConfig) { c.ExcludeNamespaces = []string{"Kube_System"} },
		"dup namespace":     func(c *KubernetesConfig) { c.NamespaceAggregation = []string{"ci", "ci"} },
		"agg and excl":      func(c *KubernetesConfig) { c.ExcludeNamespaces = []string{"ci"} },
		"resync too small":  func(c *KubernetesConfig) { c.ResyncIntervalSec = 29 },
		"negative resync":   func(c *KubernetesConfig) { c.ResyncIntervalSec = -1 },
		"timeout too big":   func(c *KubernetesConfig) { c.TimeoutSec = 601 },
		"negative timeout":  func(c *KubernetesConfig) { c.TimeoutSec = -1 },
		"tiny max response": func(c *KubernetesConfig) { c.MaxResponseBytes = 100 },
	}
	for name, mut := range cases {
		c := validK8s(t)
		mut(&c)
		if err := c.Validate(nets); err == nil {
			t.Errorf("%s: accepted %+v", name, c)
		}
	}
}

func TestKubernetesResolveTokenNeverLeaks(t *testing.T) {
	c := validK8s(t)
	t.Setenv("EXITWARD_TEST_K8S_TOKEN", "  s3cret-token \n")
	if tok, err := c.ResolveToken(); err != nil || tok != "s3cret-token" {
		t.Fatalf("token_env: %q %v", tok, err)
	}
	t.Setenv("EXITWARD_TEST_K8S_TOKEN", "")
	if _, err := c.ResolveToken(); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("empty env: %v", err)
	}
	bigTok := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(bigTok, []byte(strings.Repeat("a", KubernetesMaxTokenFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	c.TokenEnv, c.TokenFile = "", bigTok
	if _, err := c.ResolveToken(); err == nil {
		t.Fatal("oversized token file accepted")
	}
}

func TestServerConfigKubernetesWired(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	yaml := `database: {driver: sqlite, dsn: "x.db"}
networks: [{id: net-a, name: A, local_cidrs: ["10.42.0.0/16"]}]
kubernetes:
  enabled: true
  network_id: net-a
  api_url: "http://192.0.2.13:6443"
  token_env: X
  pod_cidrs: ["10.42.0.0/16"]
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServerConfig(path); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("plain http to a non-loopback api_url must fail at load: %v", err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(yaml, "http://192.0.2.13:6443", "https://192.0.2.13:6443", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadServerConfig(path)
	if err != nil || cfg.Kubernetes.ResyncIntervalSec != 300 || cfg.Kubernetes.ClusterName != "default" {
		t.Fatalf("load: %+v %v", cfg, err)
	}
}

func TestStaticHostsRejectK8sWorkloadIDForm(t *testing.T) {
	for id, reserved := range map[string]bool{
		"k8s-web-frontend-8f2c167aedfa": true,
		"K8S-ci-8f911731b8ec":           true,
		"k8s-pods":                      false,
		"k8s-batch-pods":                false,
		"k8s-new":                       false,
		"k8s-web-frontend-8f2c167aedf":  false, // 11 hex
		"k8s-web-frontend-8f2c167aedfg": false,
	} {
		if got := IsK8sWorkloadHostID(id); got != reserved {
			t.Errorf("IsK8sWorkloadHostID(%q) = %v", id, got)
		}
		c := &ServerConfig{Database: DatabaseConfig{Driver: "sqlite", DSN: "x"}, StaticHosts: []StaticHostConfig{{ID: id, NetworkID: "net-a", DisplayName: "x", Role: "container", Mode: "observe", AgentAutonomy: "suggest_only"}}}
		c.ApplyDefaults()
		err := c.Validate()
		if reserved && (err == nil || !strings.Contains(err.Error(), "reserved Kubernetes workload")) {
			t.Errorf("static_hosts %q accepted: %v", id, err)
		}
		if !reserved && err != nil && strings.Contains(err.Error(), "reserved Kubernetes workload") {
			t.Errorf("static_hosts %q wrongly reserved: %v", id, err)
		}
	}
}
