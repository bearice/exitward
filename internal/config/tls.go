package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ServerTLSConfig enables an optional native HTTPS listener next to the
// plain listen_addr listener. It is off unless listen_addr is set here, so
// existing plain-HTTP configs keep working unchanged.
//
// The certificate and key are re-read from disk while serving: new TLS
// handshakes pick up renewed files without a restart, and a broken or
// half-written renewal keeps the last good pair in use. This is designed for
// an external ACME client (lego, certbot, NixOS security.acme) that replaces
// the files in place, by rename or by symlink swap.
type ServerTLSConfig struct {
	// ListenAddr is host:port of the HTTPS listener, for example
	// "192.168.10.10:8443". Empty disables TLS.
	ListenAddr string `yaml:"listen_addr"`
	// CertFile is a PEM certificate chain (leaf first), e.g. ACME fullchain.pem.
	CertFile string `yaml:"cert_file"`
	// KeyFile is the PEM private key matching CertFile.
	KeyFile string `yaml:"key_file"`
	// ReloadCheckSec is how often, at most, the files are checked for
	// changes (default 10). Failed reloads are retried at this interval.
	ReloadCheckSec int `yaml:"reload_check_sec"`
}

// Enabled reports whether the HTTPS listener is configured.
func (c ServerTLSConfig) Enabled() bool { return strings.TrimSpace(c.ListenAddr) != "" }

func (c ServerTLSConfig) WithDefaults() ServerTLSConfig {
	if c.ReloadCheckSec <= 0 {
		c.ReloadCheckSec = 10
	}
	return c
}

// Validate checks field consistency. Whether the files exist and form a
// valid pair is checked when the server starts (a bad pair is fatal there).
func (c ServerTLSConfig) Validate() error {
	if !c.Enabled() {
		if strings.TrimSpace(c.CertFile) != "" || strings.TrimSpace(c.KeyFile) != "" {
			return errors.New("tls.cert_file/tls.key_file are set but tls.listen_addr is empty (set tls.listen_addr to enable the HTTPS listener)")
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		return fmt.Errorf("tls.listen_addr %q must be host:port: %w", c.ListenAddr, err)
	}
	if strings.TrimSpace(c.CertFile) == "" || strings.TrimSpace(c.KeyFile) == "" {
		return errors.New("tls.listen_addr requires tls.cert_file and tls.key_file")
	}
	if c.ReloadCheckSec < 0 {
		return errors.New("tls.reload_check_sec must be >= 0")
	}
	return nil
}

// AgentTLSConfig tunes how the agent verifies an https:// server_url.
// Every field is optional: an https server_url alone verifies the server
// against the system roots. There is deliberately no option to skip
// verification.
type AgentTLSConfig struct {
	// CAFile is a PEM bundle of CA certificates that replaces the system
	// roots for the server connection (use it for a private CA). It is
	// re-read when it changes, so a rotated CA bundle needs no restart.
	CAFile string `yaml:"ca_file"`
	// ServerName overrides the name verified in the server certificate
	// (and sent as SNI). Use it when server_url names the server by IP
	// address, so the agent does not depend on DNS to reach the server.
	ServerName string `yaml:"server_name"`
}

// validateServerURL checks the agent's server_url and server_tls together.
func (c *AgentConfig) validateServerURL() error {
	raw := strings.TrimSpace(c.ServerURL)
	if raw == "" {
		return errors.New("server_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid server_url: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("server_url %q must be an absolute http:// or https:// URL", raw)
	}
	if u.User != nil {
		return errors.New("server_url must not contain credentials")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if c.ServerTLS.CAFile != "" || c.ServerTLS.ServerName != "" {
			return errors.New("server_tls is set but server_url is http://; use an https:// server_url (the agent never falls back to plain HTTP)")
		}
	default:
		return fmt.Errorf("server_url scheme %q is not supported (want http or https)", u.Scheme)
	}
	if strings.ContainsAny(c.ServerTLS.ServerName, " /:") {
		return fmt.Errorf("server_tls.server_name %q must be a bare DNS name", c.ServerTLS.ServerName)
	}
	return nil
}
