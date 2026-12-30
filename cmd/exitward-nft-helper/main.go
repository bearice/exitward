// Command exitward-nft-helper is the privileged netfilter enforcement helper.
// It owns only `table inet exitward`, independently verifies signed agent
// policy envelopes and applies them via a two-phase stage/commit protocol over
// a peer-credential-authenticated Unix socket.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bearice/exitward/internal/nfthelper"
	"github.com/bearice/exitward/internal/version"
)

func main() {
	cfgPath := flag.String("config", "/etc/exitward/nft-helper.yaml", "path to nft-helper YAML config")
	checkOnly := flag.Bool("check-config", false, "validate the config and print the bootstrap ruleset, then exit")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := nfthelper.LoadConfig(*cfgPath)
	if err != nil {
		logger.Error("load nft-helper config failed", "err", err)
		os.Exit(1)
	}
	if *checkOnly {
		rc, _ := cfg.RenderConfig()
		os.Stdout.Write(nfthelper.RenderBootstrap(rc).Script)
		return
	}
	mode, _ := cfg.ParseSocketMode()
	runner := nfthelper.ExecRunner{Path: cfg.NFTPath, Timeout: time.Duration(cfg.NFTTimeoutSec) * time.Second}
	srv, err := nfthelper.NewServer(cfg, runner, logger)
	if err != nil {
		logger.Error("init nft-helper failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Cold start: the strict guard (or a still-valid cached bundle) is loaded
	// before the control socket opens.
	if err := srv.Start(ctx); err != nil {
		logger.Error("cold-start ruleset load failed", "err", err)
		if len(cfg.StrictBootstrapCIDRs) > 0 {
			os.Exit(1) // strict segments must never run without the guard
		}
	}

	ln, err := nfthelper.ListenUnix(cfg.SocketPath, mode)
	if err != nil {
		logger.Error("listen failed", "socket", cfg.SocketPath, "err", err)
		os.Exit(1)
	}
	ln = nfthelper.NewAuthListener(ln, nfthelper.GetPeerCred, func(pc nfthelper.PeerCred) error {
		return nfthelper.AuthorizePeer(pc, cfg.AllowedUID, cfg.AllowedGID)
	}, logger)

	hs := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				srv.CheckExpiry(ctx)
			}
		}
	}()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	logger.Info("exitward-nft-helper listening", "version", version.Version, "socket", cfg.SocketPath, "dry_run", cfg.DryRun)
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("serve failed", "err", err)
		os.Exit(1)
	}
}
