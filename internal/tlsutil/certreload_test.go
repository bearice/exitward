package tlsutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// serveTLS runs an HTTPS server with the reloader's config on a live
// listener and returns its address.
func serveTLS(t *testing.T, r *CertReloader) string {
	t.Helper()
	return serveTLSHandler(t, r, nil)
}

func serveTLSHandler(t *testing.T, r *CertReloader, h http.Handler) string {
	t.Helper()
	if h == nil {
		h = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		})
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		TLSConfig:         r.TLSConfig(),
		Handler:           h,
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// servedSerial opens a fresh (never resumed) connection and returns the
// serial of the certificate the server presented.
func servedSerial(t *testing.T, addr string, roots *x509.CertPool) int64 {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, ServerName: "exitward.test"})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
}

func TestCertReloaderStartupRejectsBadFiles(t *testing.T) {
	ca := newTestCA(t, "ca")
	a, b := ca.leaf(t, time.Time{}, time.Time{}), ca.leaf(t, time.Time{}, time.Time{})
	dir := t.TempDir()
	cases := map[string][2][]byte{
		"mismatched pair": {a.certPEM, b.keyPEM},
		"garbage cert":    {[]byte("not a certificate"), a.keyPEM},
		"empty key":       {a.certPEM, nil},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			c := writeFile(t, dir, "c.pem", files[0])
			k := writeFile(t, dir, "k.pem", files[1])
			if _, err := NewCertReloader(c, k, time.Second, quietLogger()); err == nil {
				t.Fatal("expected startup error")
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		k := writeFile(t, dir, "k2.pem", a.keyPEM)
		if _, err := NewCertReloader(filepath.Join(dir, "absent.pem"), k, time.Second, quietLogger()); err == nil {
			t.Fatal("expected startup error")
		}
	})
}

func TestCertReloaderRotationOnLiveListener(t *testing.T) {
	ca := newTestCA(t, "ca")
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	dir := t.TempDir()
	first := ca.leaf(t, time.Time{}, time.Time{})
	certPath := writeFile(t, dir, "fullchain.pem", first.certPEM)
	keyPath := writeFile(t, dir, "key.pem", first.keyPEM)

	r, err := NewCertReloader(certPath, keyPath, 20*time.Millisecond, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	addr := serveTLS(t, r)
	if got := servedSerial(t, addr, roots); got != first.serial {
		t.Fatalf("serial = %d, want %d", got, first.serial)
	}

	// 1. Renewal by rename (lego, NixOS security.acme): new handshakes pick
	// it up without a restart.
	second := ca.leaf(t, time.Time{}, time.Time{})
	replaceFile(t, keyPath, second.keyPEM)
	replaceFile(t, certPath, second.certPEM)
	waitFor(t, "renamed certificate served", func() bool { return servedSerial(t, addr, roots) == second.serial })

	// 2. Half-done renewal: certificate replaced, key not yet. The old
	// pair keeps serving and the error is recorded; once the key lands,
	// the new pair is served.
	third := ca.leaf(t, time.Time{}, time.Time{})
	replaceFile(t, certPath, third.certPEM)
	waitFor(t, "mismatch recorded", func() bool { return strings.Contains(r.LastError(), "private key does not match") })
	if got := servedSerial(t, addr, roots); got != second.serial {
		t.Fatalf("during mismatch serial = %d, want last good %d", got, second.serial)
	}
	replaceFile(t, keyPath, third.keyPEM)
	waitFor(t, "completed renewal served", func() bool { return servedSerial(t, addr, roots) == third.serial })
	if e := r.LastError(); e != "" {
		t.Fatalf("LastError after recovery = %q", e)
	}

	// 3. Invalid, unreadable and expired replacements keep the last good pair.
	replaceFile(t, certPath, []byte("-----BEGIN CERTIFICATE-----\ntruncated"))
	waitFor(t, "garbage rejected", func() bool { return r.LastError() != "" })
	if got := servedSerial(t, addr, roots); got != third.serial {
		t.Fatalf("after garbage serial = %d, want %d", got, third.serial)
	}
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "missing file reported", func() bool { return strings.Contains(r.LastError(), "stat tls.cert_file") })
	if got := servedSerial(t, addr, roots); got != third.serial {
		t.Fatalf("after removal serial = %d, want %d", got, third.serial)
	}
	expired := ca.leaf(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	replaceFile(t, keyPath, expired.keyPEM)
	replaceFile(t, certPath, expired.certPEM)
	waitFor(t, "expired rejected", func() bool { return strings.Contains(r.LastError(), "expired") })
	if got := servedSerial(t, addr, roots); got != third.serial {
		t.Fatalf("after expired serial = %d, want %d", got, third.serial)
	}

	// 4. Recovery with a good pair.
	fourth := ca.leaf(t, time.Time{}, time.Time{})
	replaceFile(t, keyPath, fourth.keyPEM)
	replaceFile(t, certPath, fourth.certPEM)
	waitFor(t, "recovered certificate served", func() bool { return servedSerial(t, addr, roots) == fourth.serial })
}

func TestCertReloaderSymlinkSwap(t *testing.T) {
	// certbot style: live/*.pem are symlinks repointed into archive/, and a
	// "current -> vN" directory swap (Kubernetes secret volumes).
	ca := newTestCA(t, "ca")
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	dir := t.TempDir()
	mk := func(version string, l testLeaf) {
		vd := filepath.Join(dir, version)
		if err := os.MkdirAll(vd, 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, vd, "fullchain.pem", l.certPEM)
		writeFile(t, vd, "key.pem", l.keyPEM)
	}
	swap := func(version string) {
		tmp := filepath.Join(dir, "current.tmp")
		_ = os.Remove(tmp)
		if err := os.Symlink(version, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "current")); err != nil {
			t.Fatal(err)
		}
	}
	v1, v2 := ca.leaf(t, time.Time{}, time.Time{}), ca.leaf(t, time.Time{}, time.Time{})
	mk("v1", v1)
	mk("v2", v2)
	swap("v1")
	r, err := NewCertReloader(filepath.Join(dir, "current", "fullchain.pem"), filepath.Join(dir, "current", "key.pem"), 20*time.Millisecond, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	addr := serveTLS(t, r) // no Run loop: handshakes alone drive reloads
	if got := servedSerial(t, addr, roots); got != v1.serial {
		t.Fatalf("serial = %d, want %d", got, v1.serial)
	}
	swap("v2")
	waitFor(t, "symlink-swapped certificate served", func() bool { return servedSerial(t, addr, roots) == v2.serial })
}

func TestServerNegotiatesX25519MLKEM768(t *testing.T) {
	ca := newTestCA(t, "ca")
	dir := t.TempDir()
	l := ca.leaf(t, time.Time{}, time.Time{})
	r, err := NewCertReloader(writeFile(t, dir, "c.pem", l.certPEM), writeFile(t, dir, "k.pem", l.keyPEM), time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if r.TLSConfig().CurvePreferences != nil {
		t.Fatal("server must keep Go's default key exchange (CurvePreferences unset)")
	}
	addr := serveTLS(t, r)
	caFile := writeFile(t, dir, "ca.pem", ca.certPEM)
	// Use the real agent client so both ends are exitward's own configs.
	sc, err := NewServerClient("https://"+addr, configTLS(caFile, ""), 5*time.Second, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := sc.HTTP.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got %+v", resp.TLS)
	}
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("key exchange = %v, want X25519MLKEM768", resp.TLS.CurveID)
	}
}

func TestLowRemaining(t *testing.T) {
	nb := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	na := nb.Add(90 * 24 * time.Hour)
	if lowRemaining(nb, na, na.Add(-30*24*time.Hour)) {
		t.Fatal("30 of 90 days left should not be low")
	}
	if !lowRemaining(nb, na, na.Add(-14*24*time.Hour)) {
		t.Fatal("14 of 90 days left should be low")
	}
	if !lowRemaining(nb, na, na.Add(time.Hour)) {
		t.Fatal("expired should be low")
	}
}

func TestCertReloaderWaitsForNotYetValidCertificate(t *testing.T) {
	ca := newTestCA(t, "ca")
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	dir := t.TempDir()
	good := ca.leaf(t, time.Time{}, time.Time{})
	certPath := writeFile(t, dir, "fullchain.pem", good.certPEM)
	keyPath := writeFile(t, dir, "key.pem", good.keyPEM)
	r, err := NewCertReloader(certPath, keyPath, 20*time.Millisecond, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	var offset atomic.Int64 // simulated clock advance
	r.now = func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	addr := serveTLS(t, r)

	future := ca.leaf(t, time.Now().Add(48*time.Hour), time.Now().Add(90*24*time.Hour))
	replaceFile(t, keyPath, future.keyPEM)
	replaceFile(t, certPath, future.certPEM)
	waitFor(t, "not-yet-valid rejected", func() bool { return strings.Contains(r.LastError(), "not valid before") })
	time.Sleep(100 * time.Millisecond)
	if got := servedSerial(t, addr, roots); got != good.serial {
		t.Fatalf("not-yet-valid certificate was installed (serial %d)", got)
	}
	// Once the server clock reaches NotBefore it is installed with no
	// further file change.
	offset.Store(int64(49 * time.Hour))
	waitFor(t, "certificate installed once valid", func() bool { return r.Current().Leaf.SerialNumber.Int64() == future.serial })
	if e := r.LastError(); e != "" {
		t.Fatalf("LastError = %q", e)
	}
}

func TestCertReloaderSettlesInPlaceRewrite(t *testing.T) {
	// security.acme rewrites fullchain.pem in place (cp -p). A read in the
	// middle can parse as a valid leaf-only pair when the key is reused; it
	// must not be installed while the file is still changing.
	ca := newTestCA(t, "ca")
	dir := t.TempDir()
	first := ca.leaf(t, time.Time{}, time.Time{})
	certPath := writeFile(t, dir, "fullchain.pem", first.certPEM)
	keyPath := writeFile(t, dir, "key.pem", first.keyPEM)
	r, err := NewCertReloader(certPath, keyPath, time.Hour, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	r.now = func() time.Time { return clock }
	step := func() { clock = clock.Add(time.Hour); r.check(true) }

	// Same key, new leaf; first only the leaf (partial write), in place.
	renewed := reissue(t, ca, first)
	leafOnly := renewed[:len(renewed)-len(ca.certPEM)]
	if err := os.WriteFile(certPath, leafOnly, 0o600); err != nil {
		t.Fatal(err)
	}
	step()
	if r.Current().Leaf.SerialNumber.Int64() == mustParseLeaf(testLeaf{certPEM: renewed}).SerialNumber.Int64() {
		t.Fatal("partially written chain installed on first sight")
	}
	// The write completes (size changes) before the next check.
	if err := os.WriteFile(certPath, renewed, 0o600); err != nil {
		t.Fatal(err)
	}
	step() // sees a new signature: waits again
	step() // unchanged: installs the complete chain
	cur := r.Current()
	if cur.Leaf.SerialNumber.Int64() != mustParseLeaf(testLeaf{certPEM: renewed}).SerialNumber.Int64() || len(cur.Certificate) != 2 {
		t.Fatalf("want complete renewed chain, got %d certs serial %d", len(cur.Certificate), cur.Leaf.SerialNumber.Int64())
	}
}
