package tlsutil

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CertReloader serves a certificate/key pair that is re-read from disk when
// the files change. It is built for external ACME clients:
//
//   - files replaced by rename or symlink swap are detected by stat (the
//     path is followed, so a new inode or target counts as a change);
//   - a renewal that has written the new certificate but not yet the new
//     key (or the reverse) fails the pair check and is retried;
//   - unreadable, unparsable, mismatched or already expired replacements
//     never replace the last good pair.
//
// Failures are logged (repeats at most every 5 minutes) and retried on the
// next check. Only the initial load in NewCertReloader is fatal.
type CertReloader struct {
	certFile, keyFile string
	checkEvery        time.Duration
	logger            *slog.Logger
	now               func() time.Time

	cur atomic.Pointer[tls.Certificate]

	mu             sync.Mutex
	certSig        fileSig
	keySig         fileSig
	pendCertSig    fileSig // a changed, valid pair waits one check
	pendKeySig     fileSig // unchanged before it is installed
	pendSince      time.Time
	lastCheck      time.Time
	lastFullReload time.Time
	lastErr        string
	lastErrLogged  time.Time
	lastExpiryWarn time.Time
}

// NewCertReloader loads the pair once and fails if it is unreadable,
// invalid or mismatched. checkEvery bounds how often the files are checked.
func NewCertReloader(certFile, keyFile string, checkEvery time.Duration, logger *slog.Logger) (*CertReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if checkEvery <= 0 {
		checkEvery = 10 * time.Second
	}
	r := &CertReloader{certFile: certFile, keyFile: keyFile, checkEvery: checkEvery, logger: logger,
		now: func() time.Time { return time.Now() }}
	now := r.now()
	cert, cs, ks, err := r.load()
	if err != nil {
		return nil, err
	}
	r.install(cert, cs, ks, now)
	r.lastCheck = now
	r.lastFullReload = now
	leaf := cert.Leaf
	logger.Info("tls certificate loaded", certAttrs(leaf, now)...)
	if !now.Before(leaf.NotAfter) {
		logger.Warn("tls certificate is expired; agents will refuse it until it is renewed", certAttrs(leaf, now)...)
	}
	if now.Before(leaf.NotBefore) {
		logger.Warn("tls certificate is not valid yet; agents will refuse it until its not_before",
			append(certAttrs(leaf, now), "not_before", leaf.NotBefore.UTC().Format(time.RFC3339))...)
	}
	return r, nil
}

// GetCertificate is the tls.Config.GetCertificate hook. A handshake never
// waits on file I/O started by another handshake.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.check(false)
	return r.cur.Load(), nil
}

// Current returns the certificate currently served.
func (r *CertReloader) Current() *tls.Certificate { return r.cur.Load() }

// LastError is the most recent reload failure, or "" after a good reload.
func (r *CertReloader) LastError() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

// Run checks the files every checkEvery until ctx ends, so renewals and
// failures are noticed (and logged) even without incoming handshakes.
func (r *CertReloader) Run(ctx context.Context) {
	t := time.NewTicker(r.checkEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.check(true)
		}
	}
}

// TLSConfig returns a server tls.Config that serves the reloaded pair.
// CurvePreferences is left unset on purpose (keeps X25519MLKEM768).
func (r *CertReloader) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: r.GetCertificate,
	}
}

// check reloads the pair when it changed. wait=false (handshake path) skips
// the check when another goroutine is already checking.
func (r *CertReloader) check(wait bool) {
	if wait {
		r.mu.Lock()
	} else if !r.mu.TryLock() {
		return
	}
	defer r.mu.Unlock()
	now := r.now()
	if now.Sub(r.lastCheck) < r.checkEvery && !wait {
		return
	}
	r.lastCheck = now
	r.warnExpiry(now)

	cs, cerr := statSig(r.certFile)
	ks, kerr := statSig(r.keyFile)
	if cerr == nil && kerr == nil && r.lastErr == "" && cs.same(r.certSig) && ks.same(r.keySig) &&
		now.Sub(r.lastFullReload) < fullReloadEvery {
		return
	}
	cert, cs, ks, err := r.load()
	if err != nil {
		r.fail(err, now)
		return
	}
	r.lastFullReload = now
	old := r.cur.Load()
	if old != nil && sameChain(old, cert) {
		r.certSig, r.keySig = cs, ks
		r.clearErr()
		return
	}
	if !now.Before(cert.Leaf.NotAfter) {
		r.fail(fmt.Errorf("new certificate expired at %s", cert.Leaf.NotAfter.UTC().Format(time.RFC3339)), now)
		return
	}
	if now.Before(cert.Leaf.NotBefore) {
		// Retried every check (lastErr is set), so it is installed as soon
		// as it becomes valid, without another file change.
		r.fail(fmt.Errorf("new certificate is not valid before %s; keeping the current one until then",
			cert.Leaf.NotBefore.UTC().Format(time.RFC3339)), now)
		return
	}
	// Settle: install only a pair whose files did not change since the
	// previous check. An in-place rewrite (security.acme uses cp -p) read
	// half-way can still parse, e.g. a leaf without its intermediate when
	// the key is reused; waiting one reload_check_sec avoids serving it.
	if !cs.same(r.pendCertSig) || !ks.same(r.pendKeySig) {
		r.pendCertSig, r.pendKeySig, r.pendSince = cs, ks, now
		return
	}
	if now.Sub(r.pendSince) < r.checkEvery/2 {
		return
	}
	r.install(cert, cs, ks, now)
	r.clearErr()
	r.logger.Info("tls certificate reloaded", certAttrs(cert.Leaf, now)...)
}

func (r *CertReloader) install(cert *tls.Certificate, cs, ks fileSig, now time.Time) {
	r.cur.Store(cert)
	r.certSig, r.keySig = cs, ks
	r.lastExpiryWarn = time.Time{}
	r.warnExpiry(now)
}

func (r *CertReloader) clearErr() {
	if r.lastErr != "" {
		r.logger.Info("tls certificate files are valid again", "cert_file", r.certFile, "key_file", r.keyFile)
	}
	r.lastErr = ""
}

func (r *CertReloader) fail(err error, now time.Time) {
	msg := err.Error()
	if msg != r.lastErr || now.Sub(r.lastErrLogged) >= errLogEvery {
		attrs := []any{"err", msg, "cert_file", r.certFile, "key_file", r.keyFile, "retry_in", r.checkEvery.String()}
		if cur := r.cur.Load(); cur != nil && cur.Leaf != nil {
			attrs = append(attrs, "serving_not_after", cur.Leaf.NotAfter.UTC().Format(time.RFC3339))
		}
		r.logger.Warn("tls certificate reload failed; keeping last good certificate", attrs...)
		r.lastErrLogged = now
	}
	r.lastErr = msg
}

func (r *CertReloader) warnExpiry(now time.Time) {
	cur := r.cur.Load()
	if cur == nil || cur.Leaf == nil || !lowRemaining(cur.Leaf.NotBefore, cur.Leaf.NotAfter, now) {
		return
	}
	if !r.lastExpiryWarn.IsZero() && now.Sub(r.lastExpiryWarn) < 6*time.Hour {
		return
	}
	r.lastExpiryWarn = now
	r.logger.Warn("tls certificate expires soon; check the ACME client", certAttrs(cur.Leaf, now)...)
}

// load reads both files once. The stat signatures are taken before reading,
// so a file replaced mid-read is simply re-read on the next check.
func (r *CertReloader) load() (*tls.Certificate, fileSig, fileSig, error) {
	cs, err := statSig(r.certFile)
	if err != nil {
		return nil, cs, fileSig{}, fmt.Errorf("stat tls.cert_file: %w", err)
	}
	ks, err := statSig(r.keyFile)
	if err != nil {
		return nil, cs, ks, fmt.Errorf("stat tls.key_file: %w", err)
	}
	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return nil, cs, ks, fmt.Errorf("read tls.cert_file: %w", err)
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return nil, cs, ks, fmt.Errorf("read tls.key_file: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, cs, ks, fmt.Errorf("tls.cert_file/tls.key_file are invalid or do not match (a renewal may be in progress): %w", err)
	}
	if cert.Leaf == nil {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, cs, ks, fmt.Errorf("parse tls.cert_file leaf: %w", err)
		}
		cert.Leaf = leaf
	}
	return &cert, cs, ks, nil
}

func sameChain(a, b *tls.Certificate) bool {
	if len(a.Certificate) != len(b.Certificate) {
		return false
	}
	for i := range a.Certificate {
		if !bytes.Equal(a.Certificate[i], b.Certificate[i]) {
			return false
		}
	}
	return true
}

func certAttrs(leaf *x509.Certificate, now time.Time) []any {
	names := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return []any{
		"subject", leaf.Subject.CommonName,
		"names", strings.Join(names, ","),
		"issuer", leaf.Issuer.CommonName,
		"not_after", leaf.NotAfter.UTC().Format(time.RFC3339),
		"remaining", leaf.NotAfter.Sub(now).Round(time.Minute).String(),
	}
}
