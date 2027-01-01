package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyKeygenWritesPrivateKeyOnlyToFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "policy_signing_mldsa65.next.pem")
	pub := filepath.Join(dir, "mldsa65.pub.pem")
	var so, se bytes.Buffer
	if code := runPolicyKeygen([]string{"--alg", "ml-dsa-65", "--out", out, "--pub-out", pub}, &so, &se); code != 0 {
		t.Fatalf("exit %d: %s", code, se.String())
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key file: %v %v", fi, err)
	}
	s := so.String()
	if !strings.Contains(s, "algorithm: ml-dsa-65") || !strings.Contains(s, "key_id: ") || !strings.Contains(s, "BEGIN PUBLIC KEY") || strings.Contains(s, "PRIVATE KEY") {
		t.Fatalf("stdout must carry only public material: %s", s)
	}
	if b, _ := os.ReadFile(pub); !bytes.Contains(b, []byte("BEGIN PUBLIC KEY")) {
		t.Fatal("public key PEM not written")
	}
	if code := runPolicyKeygen([]string{"--alg", "ml-dsa-65", "--out", out}, &so, &se); code == 0 {
		t.Fatal("overwrote an existing key")
	}
	if code := runPolicyKeygen([]string{"--alg", "ed25519"}, &so, &se); code != 2 {
		t.Fatal("missing --out accepted")
	}
}
