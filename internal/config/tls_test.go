package config

import (
	"strings"
	"testing"
)

func TestServerTLSIsOptional(t *testing.T) {
	for _, env := range []string{"EXITWARD_AGENT_TOKEN", "EXITWARD_MCP_READ_TOKEN", "EXITWARD_ADMIN_TOKEN", "EXITWARD_GW_TOKEN"} {
		t.Setenv(env, "test-token-value-0123456789")
	}
	cfg, err := LoadServerConfig("../../configs/server.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.Enabled() {
		t.Fatal("TLS must stay off unless tls.listen_addr is set")
	}
	if cfg.ListenAddr == "" {
		t.Fatal("plain listener must keep its default")
	}
}

func TestServerTLSValidate(t *testing.T) {
	ok := ServerTLSConfig{ListenAddr: "0.0.0.0:8443", CertFile: "/c.pem", KeyFile: "/k.pem"}
	if err := ok.WithDefaults().Validate(); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	if got := ok.WithDefaults().ReloadCheckSec; got != 10 {
		t.Fatalf("default reload_check_sec = %d", got)
	}
	bad := map[string]ServerTLSConfig{
		"files without listener": {CertFile: "/c.pem", KeyFile: "/k.pem"},
		"listener without key":   {ListenAddr: ":8443", CertFile: "/c.pem"},
		"listener without cert":  {ListenAddr: ":8443", KeyFile: "/k.pem"},
		"listener not host:port": {ListenAddr: "8443", CertFile: "/c.pem", KeyFile: "/k.pem"},
	}
	for name, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestAgentServerURLValidation(t *testing.T) {
	cases := []struct {
		yaml    string
		wantErr string
	}{
		{`server_url: "http://127.0.0.1:8440"`, ""},
		{`server_url: "https://exitward.example:8443"`, ""},
		{"server_url: \"https://192.0.2.10:8443\"\nserver_tls:\n  ca_file: /etc/ca.pem\n  server_name: exitward.example", ""},
		{"server_url: \"http://127.0.0.1:8440\"\nserver_tls:\n  ca_file: /etc/ca.pem", "never falls back"},
		{"server_url: \"http://127.0.0.1:8440\"\nserver_tls:\n  server_name: x.example", "never falls back"},
		{`server_url: "127.0.0.1:8440"`, "server_url"},
		{`server_url: "ftp://127.0.0.1"`, "not supported"},
		{`server_url: "https://user:pw@host:8443"`, "credentials"},
		{"server_url: \"https://host:8443\"\nserver_tls:\n  server_name: \"a/b\"", "bare DNS name"},
	}
	for _, c := range cases {
		t.Setenv("EXITWARD_AGENT_TOKEN", "x")
		_, err := loadAgentYAML(t, c.yaml+"\n")
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%q: unexpected error %v", c.yaml, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%q: err = %v, want %q", c.yaml, err, c.wantErr)
		}
	}
}
