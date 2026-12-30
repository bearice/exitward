package nfthelper

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Runner abstracts the nft binary so rendering and staging logic is testable
// without root or nftables on the test host.
type Runner interface {
	// Check validates a script against the running kernel (`nft -c -f -`).
	Check(ctx context.Context, script []byte) error
	// Apply atomically loads a script (`nft -f -`).
	Apply(ctx context.Context, script []byte) error
}

// ExecRunner invokes nft directly (never through a shell) with the script on
// stdin and an empty environment.
type ExecRunner struct {
	Path    string
	Timeout time.Duration
	// Env is the child environment; nil means empty. Tests use it to drive a
	// fake nft re-exec of the test binary.
	Env []string
}

const maxNFTOutput = 4096

type cappedBuffer struct{ bytes.Buffer }

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := maxNFTOutput - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}

func (r ExecRunner) run(ctx context.Context, script []byte, args ...string) error {
	if err := ValidateExecutable(r.Path); err != nil {
		return err
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultNFTTimeoutSec * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Path, args...)
	cmd.Stdin = bytes.NewReader(script)
	var out cappedBuffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.Env = r.Env
	if cmd.Env == nil {
		cmd.Env = []string{}
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func (r ExecRunner) Check(ctx context.Context, script []byte) error {
	return r.run(ctx, script, "-c", "-f", "-")
}

func (r ExecRunner) Apply(ctx context.Context, script []byte) error {
	return r.run(ctx, script, "-f", "-")
}
