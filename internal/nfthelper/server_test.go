package nfthelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearice/exitward/internal/protocol"
)

func httpCode(err error) int {
	var he *httpError
	if errors.As(err, &he) {
		return he.code
	}
	return 0
}

func stageCommit(t *testing.T, s *Server, env protocol.AgentPolicyEnvelope) *protocol.NFTHelperStatus {
	t.Helper()
	st, err := s.Stage(context.Background(), env)
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	res, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: st.StageID, RulesetSHA256: st.RulesetSHA256})
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	return res
}

func TestStageCommitHappyPath(t *testing.T) {
	k := newTestKey(t)
	s, fr, cfg := newTestServer(t, k, nil)
	env := makeEnvelope(k, renderFixture(k))
	st, err := s.Stage(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if c, a := fr.counts(); c != 1 || a != 0 {
		t.Fatalf("stage must check but not apply: checks=%d applies=%d", c, a)
	}
	if _, err := os.Stat(cfg.HWMPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stage must not advance the high-water mark")
	}
	res, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: st.StageID, RulesetSHA256: st.RulesetSHA256})
	if err != nil {
		t.Fatal(err)
	}
	if c, a := fr.counts(); c != 1 || a != 1 || !bytes.Equal(fr.checks[0], fr.applies[0]) {
		t.Fatal("commit must apply exactly the checked script")
	}
	if res.Mode != ModeActive || res.AppliedRevision != 1 || res.BundleSHA256 != env.SHA256 || res.RulesetSHA256 != st.RulesetSHA256 || res.LastError != "" {
		t.Fatalf("bad status %+v", res)
	}
	fi, err := os.Stat(cfg.HWMPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("hwm sidecar must be 0600: %v %v", fi, err)
	}
	var saved protocol.AgentPolicyEnvelope
	raw, _ := os.ReadFile(cfg.HWMPath)
	if json.Unmarshal(raw, &saved) != nil || saved.SHA256 != env.SHA256 || saved.SignatureEd25519 != env.SignatureEd25519 {
		t.Fatal("hwm sidecar must hold the signed envelope")
	}
	// A commit cannot be replayed.
	if _, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: st.StageID, RulesetSHA256: st.RulesetSHA256}); httpCode(err) != http.StatusConflict {
		t.Fatalf("replayed commit must fail, got %v", err)
	}
}

func TestCommitDigestMismatchAndStageLifetime(t *testing.T) {
	k := newTestKey(t)
	s, fr, cfg := newTestServer(t, k, nil)
	env := makeEnvelope(k, renderFixture(k))
	st, err := s.Stage(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte(st.RulesetSHA256)
	bad[0] ^= 1
	for _, req := range []protocol.NFTHelperCommitRequest{
		{StageID: st.StageID, RulesetSHA256: string(bad)},
		{StageID: st.StageID, RulesetSHA256: ""},
		{StageID: "nope", RulesetSHA256: st.RulesetSHA256},
		{StageID: "", RulesetSHA256: st.RulesetSHA256},
	} {
		if _, err := s.Commit(context.Background(), req); httpCode(err) != http.StatusConflict {
			t.Fatalf("commit %+v must be rejected with 409, got %v", req, err)
		}
	}
	if _, a := fr.counts(); a != 0 {
		t.Fatal("rejected commits must never apply")
	}
	if _, err := os.Stat(cfg.HWMPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected commits must not advance the hwm")
	}
	// Stage expires after StageTTL.
	s.SetClock(func() time.Time { return testNow.Add(StageTTL + time.Second) })
	if _, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: st.StageID, RulesetSHA256: st.RulesetSHA256}); err == nil || !strings.Contains(err.Error(), "stage expired") {
		t.Fatalf("expected stage expired, got %v", err)
	}
	// A newer stage replaces the old one.
	s.SetClock(func() time.Time { return testNow })
	st1, _ := s.Stage(context.Background(), env)
	st2, _ := s.Stage(context.Background(), env)
	if _, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: st1.StageID, RulesetSHA256: st1.RulesetSHA256}); httpCode(err) != http.StatusConflict {
		t.Fatal("superseded stage must not commit")
	}
	if _, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: st2.StageID, RulesetSHA256: st2.RulesetSHA256}); err != nil {
		t.Fatal(err)
	}
}

func TestStageIndependentVerification(t *testing.T) {
	k := newTestKey(t)
	other := newTestKey(t)
	s, fr, _ := newTestServer(t, k, nil)
	good := makeEnvelope(k, renderFixture(k))

	tampered := good
	tampered.PayloadJSON = bytes.Replace(append([]byte(nil), good.PayloadJSON...), []byte("203.0.113.0/24"), []byte("0.0.0.0/0"), 1)
	resigned := good
	resigned.SignatureEd25519 = makeEnvelope(other, renderFixture(other)).SignatureEd25519
	o := renderFixture(k)
	o.issued = testNow.Add(-2 * time.Hour)
	expired := makeEnvelope(k, o)
	o = renderFixture(k)
	o.networkID = "net-other"
	wrongNet := makeEnvelope(k, o)
	foreign := makeEnvelope(other, renderFixture(other))
	// Non-canonical payload with a valid signature.
	var b protocol.AgentPolicyBundle
	_ = json.Unmarshal(good.PayloadJSON, &b)
	nonCanon := signBundle(k, b)
	nonCanon.PayloadJSON = append([]byte(" "), nonCanon.PayloadJSON...)

	for name, env := range map[string]protocol.AgentPolicyEnvelope{
		"tampered payload": tampered, "wrong signature": resigned, "expired": expired,
		"wrong network": wrongNet, "foreign key": foreign, "non-canonical": nonCanon,
	} {
		if _, err := s.Stage(context.Background(), env); err == nil {
			t.Fatalf("%s: stage must be rejected", name)
		}
	}
	if c, a := fr.counts(); c != 0 || a != 0 {
		t.Fatal("rejected envelopes must never reach nft")
	}
}

func TestStageRollbackAndEquivocation(t *testing.T) {
	k := newTestKey(t)
	s, _, _ := newTestServer(t, k, nil)
	o := renderFixture(k)
	o.rev, o.state, o.revSHA = 5, 5, "rev-5"
	stageCommit(t, s, makeEnvelope(k, o))

	cases := map[string]struct {
		mut  func(*bundleOpts)
		want error
	}{
		"older revision":   {func(o *bundleOpts) { o.rev, o.revSHA = 4, "rev-4" }, errRollback},
		"older state":      {func(o *bundleOpts) { o.state = 4 }, errRollback},
		"older issued_at":  {func(o *bundleOpts) { o.issued = testNow.Add(-time.Minute) }, errRollback},
		"revision equivoc": {func(o *bundleOpts) { o.revSHA = "rev-5-forked"; o.issued = testNow.Add(time.Second) }, errRevisionEquivocation},
		"bundle equivoc":   {func(o *bundleOpts) { o.hosts = o.hosts[:1] }, errBundleEquivocation},
		"agent identity":   {func(o *bundleOpts) { o.agentID = "gw-other" }, errIdentity},
	}
	for name, c := range cases {
		o2 := renderFixture(k)
		o2.rev, o2.state, o2.revSHA = 5, 5, "rev-5"
		c.mut(&o2)
		_, err := s.Stage(context.Background(), makeEnvelope(k, o2))
		if !errors.Is(err, c.want) || httpCode(err) != http.StatusConflict {
			t.Fatalf("%s: want %v (409), got %v", name, c.want, err)
		}
	}
	// Idempotent re-delivery and strictly newer bundles are accepted.
	stageCommit(t, s, makeEnvelope(k, o))
	o.state, o.issued = 6, testNow.Add(time.Second)
	if res := stageCommit(t, s, makeEnvelope(k, o)); res.AppliedStateVersion != 6 {
		t.Fatalf("newer state not applied: %+v", res)
	}
}

func TestCheckFailureAndApplyFailure(t *testing.T) {
	k := newTestKey(t)
	s, fr, cfg := newTestServer(t, k, nil)
	fr.checkErr = errFake
	if _, err := s.Stage(context.Background(), makeEnvelope(k, renderFixture(k))); err == nil {
		t.Fatal("nft -c failure must reject the stage")
	}
	if s.stage != nil {
		t.Fatal("failed stage must not be kept")
	}
	fr.checkErr = nil
	fr.applyErr = errFake
	env := makeEnvelope(k, renderFixture(k))
	st, err := s.Stage(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Commit(context.Background(), protocol.NFTHelperCommitRequest{StageID: st.StageID, RulesetSHA256: st.RulesetSHA256}); err == nil {
		t.Fatal("apply failure must surface")
	}
	status := s.Status()
	if status.Mode == ModeActive || status.LastError == "" {
		t.Fatalf("failed apply must not report active: %+v", status)
	}
	// HWM advanced first, so the same bundle can be retried.
	if _, err := os.Stat(cfg.HWMPath); err != nil {
		t.Fatal("hwm must be durable before apply")
	}
	fr.applyErr = nil
	stageCommit(t, s, env)
}

func TestColdStart(t *testing.T) {
	k := newTestKey(t)
	t.Run("strict bootstrap without cache", func(t *testing.T) {
		s, fr, _ := newTestServer(t, k, nil)
		if err := s.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		_, a := fr.counts()
		if a != 1 || !strings.Contains(string(fr.applies[0]), "ip saddr @strict_v4 drop") || !strings.Contains(string(fr.applies[0]), "192.0.2.128/25") {
			t.Fatal("cold start must apply the strict bootstrap guard")
		}
		if st := s.Status(); st.Mode != ModeBootstrap || st.AppliedRevision != 0 {
			t.Fatalf("bad status %+v", st)
		}
	})
	t.Run("restores valid cached bundle", func(t *testing.T) {
		s, _, cfg := newTestServer(t, k, nil)
		env := makeEnvelope(k, renderFixture(k))
		stageCommit(t, s, env)
		fr2 := &fakeRunner{}
		s2, _ := NewServer(cfg, fr2, quietLogger)
		s2.SetClock(func() time.Time { return testNow.Add(time.Minute) })
		if err := s2.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if st := s2.Status(); st.Mode != ModeActive || st.BundleSHA256 != env.SHA256 || st.AppliedRevision != 1 {
			t.Fatalf("cached bundle not restored: %+v", st)
		}
		// HWM survives restart: rollback still rejected.
		o := renderFixture(k)
		o.rev, o.revSHA, o.issued = 0, "", testNow.Add(-time.Minute)
		if _, err := s2.Stage(context.Background(), makeEnvelope(k, o)); !errors.Is(err, errRollback) {
			t.Fatalf("rollback after restart must be rejected, got %v", err)
		}
	})
	t.Run("expired cache falls back to bootstrap", func(t *testing.T) {
		s, _, cfg := newTestServer(t, k, nil)
		stageCommit(t, s, makeEnvelope(k, renderFixture(k)))
		fr2 := &fakeRunner{}
		s2, _ := NewServer(cfg, fr2, quietLogger)
		s2.SetClock(func() time.Time { return testNow.Add(2 * time.Hour) })
		_ = s2.Start(context.Background())
		if st := s2.Status(); st.Mode != ModeBootstrap || !strings.Contains(st.LastError, "expired") {
			t.Fatalf("expired cache must load bootstrap: %+v", st)
		}
	})
	t.Run("corrupt hwm blocks stages", func(t *testing.T) {
		_, _, cfg := newTestServer(t, k, nil)
		if err := os.WriteFile(cfg.HWMPath, []byte(`{"payload_json":{},"sha256":"00","signature_ed25519":"AA=="}`), 0o600); err != nil {
			t.Fatal(err)
		}
		fr := &fakeRunner{}
		s, _ := NewServer(cfg, fr, quietLogger)
		s.SetClock(func() time.Time { return testNow })
		_ = s.Start(context.Background())
		if st := s.Status(); st.Mode != ModeBootstrap || !strings.Contains(st.LastError, "manual reset") {
			t.Fatalf("corrupt hwm must fail closed: %+v", st)
		}
		if _, err := s.Stage(context.Background(), makeEnvelope(k, renderFixture(k))); err == nil {
			t.Fatal("stages must be refused until manual reset")
		}
	})
	t.Run("expiry check reverts to bootstrap", func(t *testing.T) {
		s, fr, _ := newTestServer(t, k, nil)
		stageCommit(t, s, makeEnvelope(k, renderFixture(k)))
		s.CheckExpiry(context.Background())
		if s.Status().Mode != ModeActive {
			t.Fatal("unexpired policy must stay active")
		}
		s.SetClock(func() time.Time { return testNow.Add(time.Hour) })
		s.CheckExpiry(context.Background())
		_, a := fr.counts()
		if st := s.Status(); st.Mode != ModeBootstrap || !strings.Contains(string(fr.applies[a-1]), "@strict_v4 drop") {
			t.Fatalf("expired policy must revert to bootstrap: %+v", st)
		}
	})
}

func TestDryRunNeverTouchesKernel(t *testing.T) {
	k := newTestKey(t)
	s, fr, _ := newTestServer(t, k, func(c *Config) { c.DryRun = true })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	res := stageCommit(t, s, makeEnvelope(k, renderFixture(k)))
	if c, a := fr.counts(); c != 0 || a != 0 {
		t.Fatalf("dry_run must not invoke nft: checks=%d applies=%d", c, a)
	}
	if res.Mode != ModeDryRun || res.AppliedRevision != 1 || len(res.RulesetSHA256) != 64 {
		t.Fatalf("dry_run must record the digest: %+v", res)
	}
}

func TestHTTPHandler(t *testing.T) {
	k := newTestKey(t)
	s, _, _ := newTestServer(t, k, nil)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	post := func(path string, body []byte) (*http.Response, []byte) {
		resp, err := http.Post(ts.URL+path, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}
	env := makeEnvelope(k, renderFixture(k))
	raw, _ := json.Marshal(env)
	resp, body := post(protocol.NFTHelperStagePath, raw)
	if resp.StatusCode != 200 {
		t.Fatalf("stage: %d %s", resp.StatusCode, body)
	}
	var st protocol.NFTHelperStageResponse
	_ = json.Unmarshal(body, &st)
	bad, _ := json.Marshal(protocol.NFTHelperCommitRequest{StageID: st.StageID, RulesetSHA256: strings.Repeat("0", 64)})
	if resp, body = post(protocol.NFTHelperCommitPath, bad); resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "ruleset_sha256 mismatch") {
		t.Fatalf("digest mismatch must 409: %d %s", resp.StatusCode, body)
	}
	if resp, _ = post(protocol.NFTHelperCommitPath, []byte(`{"stage_id":"x","ruleset_sha256":"y","extra":1}`)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown fields must 400, got %d", resp.StatusCode)
	}
	if resp, _ = post(protocol.NFTHelperCommitPath, []byte(`{"stage_id":"x","ruleset_sha256":"y"} {}`)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("trailing data must 400, got %d", resp.StatusCode)
	}
	huge := append([]byte(`{"payload_json":"`), bytes.Repeat([]byte("A"), protocol.NFTHelperMaxBody)...)
	if resp, _ = post(protocol.NFTHelperStagePath, huge); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body must 413, got %d", resp.StatusCode)
	}
	good, _ := json.Marshal(protocol.NFTHelperCommitRequest{StageID: st.StageID, RulesetSHA256: st.RulesetSHA256})
	if resp, body = post(protocol.NFTHelperCommitPath, good); resp.StatusCode != 200 {
		t.Fatalf("commit: %d %s", resp.StatusCode, body)
	}
	gr, err := http.Get(ts.URL + protocol.NFTHelperStatusPath)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Body.Close()
	var status protocol.NFTHelperStatus
	_ = json.NewDecoder(gr.Body).Decode(&status)
	if status.Mode != ModeActive || status.BundleSHA256 != env.SHA256 {
		t.Fatalf("status %+v", status)
	}
	if r, _ := http.Get(ts.URL + protocol.NFTHelperStagePath); r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET stage must be refused, got %d", r.StatusCode)
	}
}

func shortSocketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "nfth")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestAuthorizePeer(t *testing.T) {
	if AuthorizePeer(PeerCred{UID: 990, GID: 5}, intp(990), nil) != nil {
		t.Fatal("matching uid must pass")
	}
	if AuthorizePeer(PeerCred{UID: 0, GID: 0}, intp(990), nil) == nil {
		t.Fatal("non-matching uid (even root) must fail")
	}
	if AuthorizePeer(PeerCred{UID: 990, GID: 7}, intp(990), intp(990)) == nil {
		t.Fatal("all configured constraints must hold")
	}
	if AuthorizePeer(PeerCred{UID: 1, GID: 990}, nil, intp(990)) != nil {
		t.Fatal("matching gid must pass")
	}
	if AuthorizePeer(PeerCred{}, nil, nil) == nil {
		t.Fatal("no constraint must fail closed")
	}
}

func TestAuthListenerRejectsUnauthorizedPeers(t *testing.T) {
	k := newTestKey(t)
	s, _, _ := newTestServer(t, k, nil)
	dir := shortSocketDir(t)
	sock := filepath.Join(dir, "h.sock")
	// A regular file at socket_path is never removed.
	if err := os.WriteFile(sock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenUnix(sock, 0o660); err == nil {
		t.Fatal("non-socket at socket_path must be refused")
	}
	os.Remove(sock)
	ln, err := ListenUnix(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(sock)
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v", fi.Mode().Perm())
	}
	var allowed atomic.Bool
	mock := func(net.Conn) (PeerCred, error) { return PeerCred{UID: 1234, GID: 990}, nil }
	ln = NewAuthListener(ln, mock, func(pc PeerCred) error {
		if !allowed.Load() {
			return errors.New("denied")
		}
		return AuthorizePeer(pc, nil, intp(990))
	}, quietLogger)
	hs := &http.Server{Handler: s.Handler()}
	go hs.Serve(ln)
	defer hs.Close()
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	if _, err := client.Get("http://h/v1/status"); err == nil {
		t.Fatal("unauthorized peer must be disconnected")
	}
	allowed.Store(true)
	resp, err := client.Get("http://h/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("authorized peer: %d", resp.StatusCode)
	}
}

func TestExecRunnerInvokesNFTDirectly(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "rec.json")
	r := ExecRunner{Path: exe, Timeout: 10 * time.Second, Env: []string{"FAKE_NFT_OUT=" + out}}
	script := []byte("table inet exitward\n")
	read := func() (rec struct {
		Args  []string `json:"args"`
		Stdin string   `json:"stdin"`
	}) {
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		_ = json.Unmarshal(raw, &rec)
		return
	}
	if err := r.Check(context.Background(), script); err != nil {
		t.Fatal(err)
	}
	if rec := read(); strings.Join(rec.Args, " ") != "-c -f -" || rec.Stdin != string(script) {
		t.Fatalf("check invocation %+v", rec)
	}
	if err := r.Apply(context.Background(), script); err != nil {
		t.Fatal(err)
	}
	if rec := read(); strings.Join(rec.Args, " ") != "-f -" || rec.Stdin != string(script) {
		t.Fatalf("apply invocation %+v", rec)
	}
	r.Env = append(r.Env, "FAKE_NFT_FAIL=1")
	if err := r.Apply(context.Background(), script); err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("nft failure must surface stderr, got %v", err)
	}
	if err := (ExecRunner{Path: "nft"}).Apply(context.Background(), script); err == nil {
		t.Fatal("relative nft path must be refused")
	}
}
