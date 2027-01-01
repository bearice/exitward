package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bearice/exitward/internal/policy"
)

// runPolicyKeygen creates a new policy signing key for rotation. The private
// key is written only to --out (PKCS#8 PEM, mode 0600, never overwriting);
// only public material is printed, in the forms verifiers pin.
func runPolicyKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy-keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	alg := fs.String("alg", policy.AlgorithmMLDSA65, "key algorithm: ed25519 or ml-dsa-65")
	out := fs.String("out", "", "path for the new private key (must not exist)")
	pubOut := fs.String("pub-out", "", "optional path for the public key PEM (verifier public_key_file / mldsa65_public_key_files)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" {
		fmt.Fprintln(stderr, "policy-keygen: --out is required")
		return 2
	}
	k, err := policy.GenerateKeyFile(*out, *alg)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			err = fmt.Errorf("%s already exists; refusing to overwrite a signing key", *out)
		}
		fmt.Fprintln(stderr, "policy-keygen:", err)
		return 1
	}
	if *pubOut != "" {
		if err := os.WriteFile(*pubOut, k.PublicKeyPEM, 0o644); err != nil {
			fmt.Fprintln(stderr, "policy-keygen: write public key:", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "algorithm: %s\nkey_id: %s\nprivate_key: %s (0600)\npublic_key_b64: %s\n%s", k.Algorithm, k.KeyID, *out, k.PublicKeyB64, k.PublicKeyPEM)
	return 0
}
