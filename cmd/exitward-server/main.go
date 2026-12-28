package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/notify"
	"github.com/bearice/exitward/internal/store/factory"
)

func main() {
	cfgPath := flag.String("config", "configs/server.example.yaml", "path to server YAML config")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.LoadServerConfig(*cfgPath)
	if err != nil {
		logger.Error("load config failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := factory.Open(ctx, cfg.Database)
	if err != nil {
		logger.Error("open database failed", "driver", cfg.Database.Driver, "err", err)
		os.Exit(1)
	}
	defer st.Close()

	if err := st.Migrate(ctx); err != nil {
		logger.Error("database migration failed", "err", err)
		os.Exit(1)
	}

	authorizer, err := authz.NewFromConfig(cfg)
	if err != nil {
		logger.Error("init authz failed", "err", err)
		os.Exit(1)
	}

	cor := correlator.New(st, cfg)
	if err := cor.SeedStaticInventory(ctx); err != nil {
		logger.Error("seed static host inventory failed", "err", err)
		os.Exit(1)
	}

	dispatcher := notify.NewDispatcher(st, cfg.Notifications)
	mcpSrv := mcp.NewServer(st, authorizer, cfg.TrustedOrigins)
	apiSrv := api.NewServer(cfg, st, authorizer, cor, mcpSrv)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var wg sync.WaitGroup
	// Isolate pending-DNS reconciliation from external alert I/O.
	wg.Add(2)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if err := cor.ReconcilePending(ctx, now.UTC()); err != nil {
					logger.Warn("reconcile pending flows failed", "err", err)
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if sent, err := dispatcher.RunOnce(ctx); err != nil {
					logger.Warn("alert dispatcher error", "err", err)
				} else if sent > 0 {
					logger.Info("dispatched alerts", "count", sent)
				}
			}
		}
	}()

	shutdownDone := make(chan struct{})
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		close(shutdownDone)
	}()

	logger.Info("exitward-server starting", "addr", cfg.ListenAddr, "db_driver", st.Driver())
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("http server failed", "err", err)
		stop()
		wg.Wait()
		os.Exit(1)
	}
	<-shutdownDone
	wg.Wait()
	logger.Info("exitward-server stopped")
}
