package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	crowdseclapi "github.com/bearice/exitward/internal/adapters/crowdsec_lapi"
	"github.com/bearice/exitward/internal/adapters/k8s"
	"github.com/bearice/exitward/internal/api"
	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/correlator"
	"github.com/bearice/exitward/internal/enrich"
	"github.com/bearice/exitward/internal/export/crowdsec"
	"github.com/bearice/exitward/internal/gatewayhealth"
	"github.com/bearice/exitward/internal/mcp"
	"github.com/bearice/exitward/internal/notify"
	"github.com/bearice/exitward/internal/policy"
	"github.com/bearice/exitward/internal/store"
	"github.com/bearice/exitward/internal/store/factory"
	"github.com/bearice/exitward/internal/tlsutil"
	"github.com/bearice/exitward/internal/triage"
)

func main() {
	cfgPath := flag.String("config", "configs/server.example.yaml", "path to server YAML config")
	checkOnly := flag.Bool("check-config", false, "load and validate the config (unknown keys under notifications or triage are errors), print the effective alert delivery mode, then exit")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.LoadServerConfig(*cfgPath)
	if err != nil {
		logger.Error("load config failed", "err", err)
		os.Exit(1)
	}
	for _, u := range cfg.UnknownKeys {
		logger.Warn("unknown config key ignored", "key", u.Path, "line", u.Line)
	}
	if *checkOnly {
		fmt.Printf("config ok: %s\n", *cfgPath)
		fmt.Printf("alert delivery: %s\n", cfg.Notifications.DeliveryMode())
		if len(cfg.UnknownKeys) > 0 {
			fmt.Printf("warning: %d unknown key(s) outside notifications/triage were ignored (see above)\n", len(cfg.UnknownKeys))
		}
		return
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

	// Phase 2: Ed25519 + ML-DSA-65 signer + transactional policy service.
	// The key registry (migration 0016) refuses to replace a key that
	// gateways may already pin; see docs/POLICY_SIGNING.md.
	signer, err := policy.LoadSigner(ctx, cfg.Policy, defaultDataDir(cfg), st, logger, time.Now().UTC())
	if err != nil {
		logger.Error("load policy signing key failed", "err", err)
		os.Exit(1)
	}
	policySvc := policy.NewService(st, signer, cfg.Policy)
	policySvc.SetTriageDefaults(cfg.Triage)
	logger.Info("policy signer ready", "key_id", signer.KeyID(), "public_key_b64", signer.PublicKeyBase64(), "note", policy.DesiredOnlyNote)
	logger.Info("policy ML-DSA-65 signer ready", "algorithm", policy.AlgorithmMLDSA65, "mldsa65_key_id", signer.MLDSA65KeyID(), "mldsa65_public_key_b64", signer.MLDSA65PublicKeyBase64())

	var wg sync.WaitGroup

	// Optional SSRF-hardened enrichment (disabled by default).
	var enricher *enrich.Enricher
	if cfg.Enrichment.Enabled {
		enricher = enrich.New(cfg.Enrichment, st, func(ctx context.Context, target string, rec *store.EnrichmentRecord) {
			if err := cor.ApplyEnrichment(ctx, target, rec); err != nil {
				logger.Warn("apply enrichment failed", "target", target, "err", err)
			}
		})
		enricher.Start(ctx, &wg)
		cor.SetEnricher(enricher)
		logger.Info("enrichment enabled", "workers", cfg.Enrichment.Workers)
		if ti := enricher.TI(); ti != nil {
			logger.Info("threat-intel feeds loaded", "feeds", len(cfg.Enrichment.TIFeeds), "indicators", ti.Size(), "errors", ti.Errors())
		}
	}

	// Optional loop-proofed CrowdSec JSONL export (disabled by default).
	csExport, err := crowdsec.Open(cfg.Export.CrowdSec)
	if err != nil {
		logger.Error("open crowdsec export failed", "err", err)
		os.Exit(1)
	}
	if csExport != nil {
		defer csExport.Close()
		cor.SetExporter(csExport)
		logger.Info("crowdsec jsonl export enabled", "path", cfg.Export.CrowdSec.Path)
	}

	// Optional read-only CrowdSec LAPI decision sync (disabled by default).
	// Isolated goroutine: LAPI outages never block ingest; decisions only
	// raise ti_hit reviews and never write egress policy.
	if cfg.CrowdSecLAPI.Enabled {
		poller, err := crowdseclapi.New(cfg.CrowdSecLAPI, st)
		if err != nil {
			logger.Error("init crowdsec lapi poller failed", "err", err)
			os.Exit(1)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			poller.Run(ctx, func(err error) {
				st := poller.Stats()
				logger.Warn("crowdsec lapi poll failed", "err", err, "consecutive_errors", st.ConsecutiveErrors)
			})
		}()
		logger.Info("crowdsec lapi decision sync enabled", "network_id", cfg.CrowdSecLAPI.NetworkID,
			"source_instance", cfg.CrowdSecLAPI.SourceInstance, "poll_interval_sec", cfg.CrowdSecLAPI.PollIntervalSec)
	}

	// Optional read-only Kubernetes / K3s Pod workload identity adapter
	// (disabled by default): binds Pod IPs inside pod_cidrs to stable
	// k8s-<namespace>-<workload>-<digest> hosts. API outages never block ingest; the
	// bearer token is never logged.
	if cfg.Kubernetes.Enabled {
		watcher, err := k8s.New(cfg.Kubernetes, st, logger)
		if err != nil {
			logger.Error("init kubernetes pod adapter failed", "err", err)
			os.Exit(1)
		}
		for _, sh := range cfg.StaticHosts {
			if sh.NetworkID == cfg.Kubernetes.NetworkID {
				watcher.ReserveHostIDs(sh.ID)
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			watcher.Run(ctx)
		}()
		logger.Info("kubernetes pod workload adapter enabled", "network_id", cfg.Kubernetes.NetworkID,
			"cluster", cfg.Kubernetes.ClusterName, "pod_cidrs", strings.Join(cfg.Kubernetes.PodCIDRs, ","),
			"resync_interval_sec", cfg.Kubernetes.ResyncIntervalSec)
	}

	dispatcher := notify.NewDispatcher(st, cfg.Notifications).WithLogger(logger)
	logger.Info("alert delivery", "mode", cfg.Notifications.DeliveryMode())
	if !cfg.Notifications.AnyChannelEnabled() {
		logger.Warn("no notification channel is enabled (notifications.smtp.enabled is false or has no host/recipient, and no webhook is enabled): alerts are recorded as undelivered and will not be sent later")
	} else if len(cfg.Notifications.Categories) > 0 {
		logger.Info("notifications limited to categories", "categories", cfg.Notifications.Categories)
	}
	if d := cfg.Notifications.Digest; d.Enabled {
		h, m, _ := d.ClockTime()
		logger.Info("daily alert digest enabled: review alerts below immediate_min_severity are held for one summary mail a day",
			"immediate_min_severity", d.ImmediateSeverity(), "hour", h, "minute", m, "timezone", d.Location().String())
	}
	mcpSrv := mcp.NewServer(st, authorizer, cfg.TrustedOrigins).WithPolicy(policySvc)
	apiSrv := api.NewServer(cfg, st, authorizer, cor, mcpSrv).WithPolicy(policySvc)
	if enricher != nil {
		mcpSrv.WithEnricher(enricher)
		apiSrv.WithEnricher(enricher)
	}

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// Gateway liveness: server-side, clock-driven "agent lost" alerts and
	// recovery notices through the alert outbox (independent of what the
	// agent reports). The startup grace begins now.
	liveness := gatewayhealth.NewLivenessMonitor(st, authorizer, cfg.Notifications.MinSeverity, logger)
	wg.Add(1)
	go func() {
		defer wg.Done()
		liveness.Run(ctx)
	}()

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
				if sent, err := dispatcher.RunDigest(ctx, time.Now()); err != nil {
					logger.Warn("alert digest error", "err", err)
				} else if sent {
					logger.Info("sent alert digest")
				}
			}
		}
	}()

	// Expiry reaper: transitions elapsed temporary rules and publishes a new
	// signed revision only when at least one active rule actually expired.
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(time.Duration(cfg.Policy.ReaperIntervalSec) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if n, err := policySvc.ReapExpired(ctx); err != nil {
					logger.Warn("policy expiry reaper failed", "err", err)
				} else if n > 0 {
					logger.Info("published revisions after rule expiry", "count", n)
				}
				if n, err := policySvc.ReapExpiredSuppressions(ctx); err != nil {
					logger.Warn("signal suppression expiry reaper failed", "err", err)
				} else if n > 0 {
					logger.Info("expired signal suppressions (audit only; egress policy unchanged)", "count", n)
				}
				if n, err := policySvc.ReapExpiredFlowExemptions(ctx); err != nil {
					logger.Warn("flow exemption expiry reaper failed", "err", err)
				} else if n > 0 {
					logger.Info("expired flow exemptions (audit only; egress policy unchanged)", "count", n)
				}
				if n, err := policySvc.RelayOutbox(ctx); err != nil {
					logger.Warn("policy outbox relay failed", "err", err)
				} else if n > 0 {
					logger.Info("relayed signed policy revisions (desired only until Phase 3)", "count", n)
				}
			}
		}
	}()

	// Retention pruner: enforces database.retention.* limits and cleans
	// old committed ingest batches (with durable replay watermarks), old alerts,
	// and expired nonces without touching policy idempotency_ledger.
	wg.Add(1)
	go func() {
		defer wg.Done()
		dedupWindow := time.Duration(cfg.Notifications.DedupWindowSec) * time.Second
		runPrune := func() bool {
			pruneCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			stats, err := st.PruneRetention(pruneCtx, cfg.Database.Retention, dedupWindow, time.Now().UTC())
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					logger.Warn("database retention prune failed", "err", err)
				}
				return false
			}
			if stats.TotalDeleted() > 0 {
				logger.Info("database retention prune completed",
					"dns", stats.DNSDeleted,
					"flows", stats.FlowsDeleted,
					"signals", stats.ExternalSignalsDeleted,
					"reviews", stats.ResolvedReviewsDeleted,
					"batches", stats.IngestBatchesDeleted,
					"alerts", stats.AlertsDeleted,
					"nonces", stats.NoncesDeleted,
					"orphan_hosts", stats.OrphanHostsDeleted,
					"external_decisions", stats.ExternalDecisionsDeleted,
				)
			}
			// Signal caller to schedule a bounded catch-up pass if any table hit its per-run cap.
			return stats.DNSDeleted >= 100000 || stats.FlowsDeleted >= 100000 || stats.IngestBatchesDeleted >= 40000
		}

		nextDelay := 1 * time.Minute
		for {
			timer := time.NewTimer(nextDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				if runPrune() {
					nextDelay = 30 * time.Second
				} else {
					nextDelay = 1 * time.Hour
				}
			}
		}
	}()

	// Recommendation-only LLM triage worker (auto_approve/auto_deny unreachable).
	if cfg.LLM.Enabled {
		client := triage.NewClient(cfg.LLM)
		worker := triage.NewWorker(st, client, cfg.LLM.DailyBudgetRequests, cfg.LLM.WorkerBatchSize)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(time.Duration(cfg.LLM.WorkerIntervalSec) * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					n, err := worker.RunOnce(ctx)
					if err != nil && !errors.Is(err, triage.ErrBudgetExceeded) {
						logger.Warn("llm triage worker error", "err", err)
					}
					if n > 0 {
						logger.Info("llm triage assessments recorded", "count", n)
					}
				}
			}
		}()
		logger.Info("llm triage worker enabled", "model", cfg.LLM.Model, "daily_budget", cfg.LLM.DailyBudgetRequests)
	}

	// Optional native HTTPS listener next to the plain one (same handler).
	// A bad configured certificate/key is fatal here, never a silent
	// fallback to plain HTTP; later renewals are picked up without restart.
	var httpsSrv *http.Server
	var httpsLn net.Listener
	if cfg.TLS.Enabled() {
		reloader, err := tlsutil.NewCertReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile,
			time.Duration(cfg.TLS.ReloadCheckSec)*time.Second, logger)
		if err != nil {
			logger.Error("load tls certificate failed", "err", err)
			os.Exit(1)
		}
		httpsLn, err = net.Listen("tcp", cfg.TLS.ListenAddr)
		if err != nil {
			logger.Error("tls listen failed", "addr", cfg.TLS.ListenAddr, "err", err)
			os.Exit(1)
		}
		httpsSrv = &http.Server{
			Handler:           httpSrv.Handler,
			ReadHeaderTimeout: httpSrv.ReadHeaderTimeout,
			TLSConfig:         reloader.TLSConfig(),
			// Handshake failures from scanners and probes are routine on a
			// TLS port: keep them at debug level instead of Go's default
			// logger; other server errors stay warnings.
			ErrorLog: log.New(tlsErrorLogWriter{logger: logger}, "", 0),
		}
		wg.Add(1)
		go func() { defer wg.Done(); reloader.Run(ctx) }()
	}

	shutdownDone := make(chan struct{})
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// Drain both listeners in parallel so one slow side does not use up
		// the other's shutdown budget.
		var sd sync.WaitGroup
		if httpsSrv != nil {
			sd.Add(1)
			go func() { defer sd.Done(); _ = httpsSrv.Shutdown(shutdownCtx) }()
		}
		_ = httpSrv.Shutdown(shutdownCtx)
		sd.Wait()
		close(shutdownDone)
	}()

	serveErr := make(chan error, 2)
	if httpsSrv != nil {
		logger.Info("exitward-server https listener starting", "addr", cfg.TLS.ListenAddr)
		go func() { serveErr <- httpsSrv.ServeTLS(httpsLn, "", "") }()
	}
	logger.Info("exitward-server starting", "addr", cfg.ListenAddr, "db_driver", st.Driver())
	go func() { serveErr <- httpSrv.ListenAndServe() }()
	listeners := 1
	if httpsSrv != nil {
		listeners = 2
	}
	for i := 0; i < listeners; i++ {
		if err := <-serveErr; err != nil && err != http.ErrServerClosed {
			logger.Error("http server failed", "err", err)
			stop()
			wg.Wait()
			os.Exit(1)
		}
	}
	<-shutdownDone
	wg.Wait()
	logger.Info("exitward-server stopped")
}

// tlsErrorLogWriter routes the HTTPS listener's http.Server error log to
// slog: TLS handshake errors at debug, anything else as a warning.
type tlsErrorLogWriter struct{ logger *slog.Logger }

func (w tlsErrorLogWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if strings.Contains(msg, "TLS handshake error") {
		w.logger.Debug("https listener", "err", msg)
	} else {
		w.logger.Warn("https listener", "err", msg)
	}
	return len(p), nil
}

// defaultDataDir places an auto-generated signing key next to the SQLite DB,
// or in the working directory for PostgreSQL deployments.
func defaultDataDir(cfg *config.ServerConfig) string {
	if cfg.Policy.DataDir != "" {
		return cfg.Policy.DataDir
	}
	if cfg.Database.Driver == "sqlite" {
		dsn := strings.TrimPrefix(cfg.Database.DSN, "file:")
		if i := strings.IndexByte(dsn, '?'); i >= 0 {
			dsn = dsn[:i]
		}
		if dsn != "" && dsn != ":memory:" {
			return filepath.Dir(dsn)
		}
	}
	return "."
}
