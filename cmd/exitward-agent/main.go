package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/bearice/exitward/internal/adapters/adapterhealth"
	"github.com/bearice/exitward/internal/adapters/conntrack"
	"github.com/bearice/exitward/internal/adapters/dnstap"
	"github.com/bearice/exitward/internal/adapters/leases"
	"github.com/bearice/exitward/internal/adapters/neigh"
	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/agent"
	"github.com/bearice/exitward/internal/config"
	dnsrpz "github.com/bearice/exitward/internal/export/dns_rpz"
	suricatadataset "github.com/bearice/exitward/internal/export/suricata_dataset"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/proxy"
	"github.com/bearice/exitward/internal/spool"
	"github.com/bearice/exitward/internal/tlsutil"
	"github.com/bearice/exitward/internal/version"
)

const agentVersion = version.Version

var errPermanentReject = errors.New("permanent server rejection")

func main() {
	cfgPath := flag.String("config", "configs/agent.example.yaml", "path to agent YAML config")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.LoadAgentConfig(*cfgPath)
	if err != nil {
		logger.Error("load agent config failed", "err", err)
		os.Exit(1)
	}
	token := config.ResolveSecret(cfg.Token, cfg.TokenEnv)
	if token == "" {
		logger.Error("agent token is empty (set token or token_env)")
		os.Exit(1)
	}

	sp, err := spool.Open(cfg.Spool.Dir, cfg.Spool.MaxBytes)
	if err != nil {
		logger.Error("open spool failed", "err", err)
		os.Exit(1)
	}

	malformedPolicy, lossPolicy := healthPolicies(cfg.Health)

	var follower *suricata.Follower
	if cfg.Suricata.Enabled {
		follower, err = suricata.NewFollower(
			cfg.Suricata.EvePath,
			cfg.SensorInstanceID,
			uuid.NewString(),
			cfg.CapturePoint,
			cfg.LocalCIDRs,
			cfg.Suricata.MaxLineBytes,
			sp.Cursor(),
		)
		if err != nil {
			logger.Error("init suricata follower failed", "err", err)
			os.Exit(1)
		}
		follower.SetStartAtEnd(cfg.Suricata.StartAtEnd)
		follower.SetCaptureWindow(time.Duration(cfg.Suricata.CaptureDropWindowSec) * time.Second)
		suricataHealth = suricata.HealthOptions{
			DropThreshold:  cfg.Suricata.CaptureDropThresholdPct / 100,
			DropMinPackets: int64(cfg.Suricata.CaptureDropMinPackets),
			SilenceAfter:   time.Duration(cfg.Suricata.SilenceAfterSec) * time.Second,
			ParseErrors:    malformedPolicy,
		}
		if cfg.Suricata.EthernetMACBinding {
			ethCIDRs := cfg.Suricata.EffectiveEthernetCIDRs(cfg.LocalCIDRs)
			if err := follower.EnableEthernetBinding(suricata.EthernetBinding{
				CIDRs:      ethCIDRs,
				IgnoreMACs: cfg.Suricata.EthernetIgnoreMACs,
			}); err != nil {
				logger.Error("init suricata ethernet MAC binding failed", "err", err)
				os.Exit(1)
			}
			logger.Info("suricata ethernet MAC binding enabled", "cidrs", len(ethCIDRs), "ignore_macs", len(cfg.Suricata.EthernetIgnoreMACs))
		}
		defer follower.Close()
	}

	alertCtl, err := agent.NewAlertController(cfg.AlertControl)
	if err != nil {
		logger.Error("init alert controller failed", "err", err)
		os.Exit(1)
	}
	if alertCtl.Enabled() {
		logger.Info("alert control enabled",
			"rules", len(cfg.AlertControl.Filters),
			"coalesce_window_sec", cfg.AlertControl.CoalesceWindowSec,
			"max_coalesce_keys", cfg.AlertControl.MaxCoalesceKeys)
	}

	var neighWatcher *neigh.Watcher
	if cfg.Neighbors.Enabled {
		neighWatcher, err = neigh.NewWatcher(
			cfg.Neighbors.Interfaces,
			cfg.LocalCIDRs,
			time.Duration(cfg.Neighbors.ResyncIntervalSec)*time.Second,
			cfg.SensorInstanceID,
			cfg.CapturePoint,
		)
		if err != nil {
			logger.Error("init neighbor watcher failed", "err", err)
			os.Exit(1)
		}
	}

	var leaseWatcher *leases.Watcher
	if cfg.Leases.Enabled {
		leaseWatcher, err = leases.NewWatcher(
			cfg.Leases.Path,
			cfg.Leases.Format,
			cfg.LocalCIDRs,
			time.Duration(cfg.Leases.PollIntervalSec)*time.Second,
			cfg.SensorInstanceID,
			cfg.CapturePoint,
		)
		if err != nil {
			logger.Error("init dhcp lease watcher failed", "err", err)
			os.Exit(1)
		}
	}

	var dnstapRecv *dnstap.Receiver
	if cfg.DNSTap.Enabled {
		mode, _ := strconv.ParseUint(strings.TrimSpace(cfg.DNSTap.SocketMode), 8, 32) // validated at load
		dnstapRecv, err = dnstap.New(dnstap.Options{
			ListenAddr:       cfg.DNSTap.ListenAddr,
			SocketMode:       os.FileMode(mode),
			LocalCIDRs:       cfg.LocalCIDRs,
			MaxQueuedEvents:  cfg.DNSTap.MaxQueuedEvents,
			SensorInstanceID: cfg.SensorInstanceID,
			CapturePoint:     cfg.CapturePoint,
			AllowRemoteTCP:   cfg.DNSTap.AllowRemoteTCP,
			SilenceAfter:     time.Duration(cfg.DNSTap.SilenceAfterSec) * time.Second,
			MalformedPolicy:  malformedPolicy,
			LossPolicy:       lossPolicy,
		})
		if err != nil {
			logger.Error("init dnstap receiver failed", "err", err)
			os.Exit(1)
		}
		if err := dnstapRecv.Listen(); err != nil {
			logger.Error("dnstap listen failed", "err", err)
			os.Exit(1)
		}
	}

	// Phase 3D: active egress tuples for policy-change eviction, fed by the
	// conntrack watcher (enforcement.evict_on_policy_change + conntrack).
	var flowTable *agent.FlowTable
	if cfg.Enforcement.EvictOnPolicyChange && cfg.Conntrack.Enabled {
		flowTable = agent.NewFlowTable(cfg.Enforcement.EvictMaxTrackedFlows)
	}
	var conntrackWatcher *conntrack.Watcher
	if cfg.Conntrack.Enabled {
		var observer func(conntrack.Flow)
		if flowTable != nil {
			observer = flowTable.Observe
		}
		conntrackWatcher, err = conntrack.NewWatcher(conntrack.Config{
			Observer:           observer,
			LossPolicy:         lossPolicy,
			LocalCIDRs:         cfg.LocalCIDRs,
			EmitNew:            cfg.Conntrack.EmitNew,
			ReceiveBufferBytes: cfg.Conntrack.ReceiveBufferBytes,
			MaxQueuedEvents:    cfg.Conntrack.MaxQueuedEvents,
			SensorInstanceID:   cfg.SensorInstanceID,
			SensorRunID:        "conntrack-" + uuid.NewString(),
			CapturePoint:       cfg.CapturePoint,
		})
		if err != nil {
			logger.Error("init conntrack watcher failed", "err", err)
			os.Exit(1)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// One client for every agent-to-server call (ingest, policy sync,
	// alert-control sync): https verification, no redirects, origin-pinned.
	serverClient, err := tlsutil.NewServerClient(cfg.ServerURL, cfg.ServerTLS, 15*time.Second, logger)
	if err != nil {
		logger.Error("init server client failed", "err", err)
		os.Exit(1)
	}
	httpClient := serverClient.HTTP
	endpoint := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/ingest"

	var wg sync.WaitGroup
	var policySyncer *agent.PolicySyncer
	if cfg.PolicySync.Enabled {
		policySyncer, err = agent.NewPolicySyncer(httpClient, cfg.ServerURL, token, cfg.PolicySync)
		if err != nil {
			logger.Error("init policy sync failed", "err", err)
			os.Exit(1)
		}
		if err := policySyncer.LoadCache(); err != nil {
			logger.Warn("load policy cache failed", "err", err)
		}
		wg.Add(1)
		go func() { defer wg.Done(); policySyncer.Run(ctx, logger) }()
	}
	var nftClient *agent.NFTClient
	if cfg.Enforcement.Enabled && policySyncer != nil {
		nftClient = agent.NewNFTClient(cfg.Enforcement)
	}
	// Phase 3C: in-agent TPROXY TLS-SNI proxy. A listener failure keeps the
	// proxy down; the generation coordinator then withholds nft commits so
	// the helper stays on its previous ruleset or strict bootstrap guard.
	var proxyTelemetry *agent.TLSProxyTelemetry
	var genCoordinator *agent.GenerationCoordinator
	var tlsProxy *agent.TLSProxy
	if cfg.Proxy.Enabled && policySyncer != nil {
		proxyTelemetry = agent.NewTLSProxyTelemetry(cfg.SensorInstanceID, "tls-proxy-"+uuid.NewString(), cfg.Proxy.MaxQueuedEvents)
		tlsProxy, err = agent.NewTLSProxy(cfg.Proxy, cfg.PolicySync, cfg.LocalCIDRs, proxyTelemetry)
		if err != nil {
			logger.Error("init tls proxy failed", "err", err)
			os.Exit(1)
		}
		if err := tlsProxy.Start(ctx, &wg, proxy.ListenTransparent, logger); err != nil {
			logger.Error("start tls proxy failed; enforcement generations stay fail-closed", "err", err)
		} else {
			logger.Info("tls proxy started", "listen", cfg.Proxy.ListenAddrs(), "dns_validation_mode", cfg.Proxy.DNSValidationMode, "ech_policy", cfg.Proxy.ECHPolicy,
				"http_listen", cfg.Proxy.HTTPListenAddrs())
		}
		genCoordinator = agent.NewGenerationCoordinator(nftClient, tlsProxy)
	}
	// Phase 3D: evict established flows a newly applied generation (or an
	// expired grant) no longer allows. Runs only after the helper applied
	// the generation, bounded and off the reconcile path.
	var evictor *agent.FlowEvictor
	if cfg.Enforcement.EvictOnPolicyChange && nftClient != nil {
		pub, err := cfg.PolicySync.ParsePublicKey()
		if err != nil {
			logger.Error("init flow evictor failed", "err", err)
			os.Exit(1)
		}
		eo := agent.EvictorOptions{PublicKey: pub, MaxClockSkew: time.Duration(cfg.PolicySync.MaxClockSkewSec) * time.Second,
			MaxPerRun: cfg.Enforcement.EvictMaxPerRun, Logger: logger}
		if flowTable != nil {
			eo.Deleter, eo.Table = conntrack.NewDeleter(), flowTable
		}
		if tlsProxy != nil {
			eo.Conns = []agent.ConnEvicter{tlsProxy}
			eo.ProxiedPorts = agent.ProxiedPortsFor(true, cfg.Proxy.HTTPEnabled)
		}
		if evictor, err = agent.NewFlowEvictor(eo); err != nil {
			logger.Error("init flow evictor failed", "err", err)
			os.Exit(1)
		}
		if genCoordinator != nil {
			genCoordinator.SetEvictor(evictor)
		} else {
			nftClient.SetEvictor(evictor)
		}
		logger.Info("policy-change flow eviction enabled", "conntrack", flowTable != nil, "proxy", tlsProxy != nil, "max_per_run", cfg.Enforcement.EvictMaxPerRun)
	}
	// Phase 3D optional exporters of unconditional global denies.
	var datasetExporter *suricatadataset.Exporter
	var rpzExporter *dnsrpz.Exporter
	if policySyncer != nil && (cfg.Export.SuricataDataset.Enabled || cfg.Export.DNSRPZ.Enabled) {
		pub, err := cfg.PolicySync.ParsePublicKey()
		if err != nil {
			logger.Error("init exporters failed", "err", err)
			os.Exit(1)
		}
		skew := time.Duration(cfg.PolicySync.MaxClockSkewSec) * time.Second
		if c := cfg.Export.SuricataDataset; c.Enabled {
			o := suricatadataset.Options{Dir: c.Dir, PublicKey: pub, MaxClockSkew: skew, Logger: logger}
			if c.ReloadSocket != "" {
				o.Reloader = suricatadataset.SocketReloader{Path: c.ReloadSocket, Timeout: time.Duration(c.ReloadTimeoutSec) * time.Second}
			}
			if datasetExporter, err = suricatadataset.New(o); err != nil {
				logger.Error("init suricata dataset exporter failed", "err", err)
				os.Exit(1)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				datasetExporter.Run(ctx, policySyncer, time.Duration(c.IntervalSec)*time.Second)
			}()
		}
		if c := cfg.Export.DNSRPZ; c.Enabled {
			if rpzExporter, err = dnsrpz.New(dnsrpz.Options{Path: c.Path, StatePath: c.StatePath, Zone: c.Zone, TTL: c.TTL,
				PublicKey: pub, MaxClockSkew: skew, Logger: logger}); err != nil {
				logger.Error("init dns rpz exporter failed", "err", err)
				os.Exit(1)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				rpzExporter.Run(ctx, policySyncer, time.Duration(c.IntervalSec)*time.Second)
			}()
		}
	}
	// Phase 4: relay DNS answers of enforce_whitelist hosts to the helper's
	// dynamic FQDN allow sets (bounded, non-blocking tap of collected events).
	var dnsAllowSyncer *agent.DNSAllowSyncer
	if cfg.Enforcement.DNSAllowSync && nftClient != nil {
		dnsAllowSyncer = agent.NewDNSAllowSyncer(nftClient, policySyncer, 0, 0, 0, time.Duration(cfg.Enforcement.TimeoutSec)*time.Second)
		wg.Add(1)
		go func() { defer wg.Done(); dnsAllowSyncer.Run(ctx, logger) }()
		logger.Info("dns_allow relay enabled", "queue", agent.DefaultDNSAllowQueue, "batch", agent.DefaultDNSAllowBatch,
			"flush_ms", agent.DefaultDNSAllowFlushEvery.Milliseconds())
	}
	if policySyncer != nil && (genCoordinator != nil || nftClient != nil) {
		interval := time.Duration(cfg.PolicySync.SyncIntervalSec) * time.Second
		wg.Add(1)
		if genCoordinator != nil {
			go func() { defer wg.Done(); genCoordinator.Run(ctx, policySyncer, interval, logger) }()
		} else {
			go func() { defer wg.Done(); nftClient.Run(ctx, policySyncer, interval, logger) }()
		}
	}
	if cfg.AlertControl.SyncFromServer {
		syncer := agent.NewAlertSyncer(httpClient, cfg.ServerURL, token, alertCtl)
		wg.Add(1)
		go func() {
			defer wg.Done()
			syncer.Run(ctx, time.Duration(cfg.AlertControl.SyncIntervalSec)*time.Second, logger)
		}()
		logger.Info("alert-control server sync enabled", "interval_sec", cfg.AlertControl.SyncIntervalSec)
	}
	if neighWatcher != nil {
		if err := neighWatcher.Start(ctx, &wg); err != nil {
			logger.Warn("start netlink neighbor watcher failed (continuing without neighbor sync)", "err", err)
		} else {
			logger.Info("netlink neighbor watcher started", "initial_bindings", neighWatcher.EventsRead())
		}
	}
	if dnstapRecv != nil {
		if err := dnstapRecv.Start(ctx, &wg); err != nil {
			logger.Error("start dnstap receiver failed", "err", err)
			os.Exit(1)
		}
		logger.Info("dnstap receiver started", "listen_addr", cfg.DNSTap.ListenAddr, "max_queued_events", cfg.DNSTap.MaxQueuedEvents)
	}
	if conntrackWatcher != nil {
		if err := conntrackWatcher.Start(ctx, &wg); err != nil {
			logger.Warn("start conntrack netlink watcher failed (continuing without conntrack flows)", "err", err)
		} else {
			logger.Info("conntrack netlink watcher started", "emit_new", cfg.Conntrack.EmitNew,
				"receive_buffer_bytes", cfg.Conntrack.ReceiveBufferBytes, "max_queued_events", cfg.Conntrack.MaxQueuedEvents)
		}
	}
	if leaseWatcher != nil {
		leaseWatcher.Start(ctx, &wg)
		logger.Info("dhcp lease watcher started", "path", cfg.Leases.Path, "format", cfg.Leases.Format,
			"initial_leases", leaseWatcher.EventsRead(), "last_error", leaseWatcher.LastError())
	}

	// Collector loop: never blocked by network delivery.
	// Polls EVE continuously at poll_interval_ms on a persistent FD (so rotated tails
	// are drained to EOF without loss) while staging events in memory and flushing
	// coalesced batches to spool every flush_interval_ms (or immediately on count/byte
	// saturation, rotation, or heartbeat). Failed spool appends retain staged events
	// without advancing the committed cursor.
	wg.Add(1)
	go func() {
		defer wg.Done()
		pollInterval := time.Duration(cfg.Suricata.PollIntervalMs) * time.Millisecond
		if pollInterval <= 0 {
			pollInterval = 250 * time.Millisecond
		}
		flushInterval := time.Duration(cfg.Spool.FlushIntervalMs) * time.Millisecond
		if flushInterval < pollInterval {
			flushInterval = pollInterval
		}
		pollTicker := time.NewTicker(pollInterval)
		defer pollTicker.Stop()
		hbInterval := time.Duration(cfg.Spool.HeartbeatIntervalSec) * time.Second
		lastHeartbeat := time.Time{}
		lastFlush := time.Now()
		lastReadErr := ""

		// drainEventMaxBytes upper-bounds one serialized host_binding or
		// conntrack flow_summary event and only sizes Drain requests; staged
		// bytes are always charged from the actual serialized size.
		const drainEventMaxBytes int64 = 768
		// dnsEventMaxBytes sizes dnstap Drain requests the same way; DNS
		// events with many answers are larger, actual bytes are charged.
		const dnsEventMaxBytes int64 = 4096
		// proxyEventMaxBytes sizes tls_proxy Drain requests (the verdict
		// signal with its linkage metadata is the largest of the three).
		const proxyEventMaxBytes int64 = 2048
		// Keep staged batch bytes comfortably within spool.max_bytes so normal
		// collection never exceeds a tight spool budget.
		collectMaxBytes := cfg.Spool.MaxBatchBytes
		if halfSpool := cfg.Spool.MaxBytes / 2; halfSpool > 0 && halfSpool < collectMaxBytes {
			collectMaxBytes = halfSpool
		}
		var staged []protocol.TelemetryEvent
		var stagedBytes int64
		var stagedCur *suricata.Cursor
		flushPending := false
		rotated := false

		// Fair collector: neighbors, leases, conntrack, dnstap and EVE get
		// rotating per-source reservations of the shared count + byte budget
		// (see fairCollector), so no backlogged source can starve another.
		fc := &fairCollector{}
		if neighWatcher != nil {
			fc.sources = append(fc.sources, &fairSource{name: "neighbors", queue: neighWatcher, estBytes: drainEventMaxBytes})
		}
		if leaseWatcher != nil {
			fc.sources = append(fc.sources, &fairSource{name: "leases", queue: leaseWatcher, estBytes: drainEventMaxBytes})
		}
		if conntrackWatcher != nil {
			fc.sources = append(fc.sources, &fairSource{name: "conntrack", queue: conntrackWatcher, estBytes: drainEventMaxBytes})
		}
		if dnstapRecv != nil {
			fc.sources = append(fc.sources, &fairSource{name: "dnstap", queue: dnstapRecv, estBytes: dnsEventMaxBytes})
		}
		if proxyTelemetry != nil {
			fc.sources = append(fc.sources, &fairSource{name: "tls_proxy", queue: proxyTelemetry, estBytes: proxyEventMaxBytes})
		}
		if follower != nil {
			fc.sources = append(fc.sources, &fairSource{name: "suricata_eve", read: func(maxEvents int, maxBytes int64, allowOversizeFirst bool) ([]protocol.TelemetryEvent, bool, bool) {
				readStart := follower.Cursor()
				if stagedCur != nil {
					readStart = *stagedCur
				}
				res, err := follower.ReadBatchLimited(readStart, suricata.ReadLimits{MaxEvents: maxEvents, MaxBytes: maxBytes,
					EventSize: eventSize, AllowOversizeFirst: allowOversizeFirst})
				if err != nil {
					lastReadErr = err.Error()
					logger.Warn("read suricata eve batch failed", "err", err)
					return nil, false, false
				}
				lastReadErr = ""
				// L2 alert control: drop/coalesce noisy external_signal
				// events before staging. Staged events survive failed
				// spool appends in memory, so decisions commit at once.
				kept, _ := filterAlerts(alertCtl, res.Events, res.ApproxBytes)
				if res.Cursor != readStart {
					c := res.Cursor
					stagedCur = &c
				}
				rotated = rotated || res.Rotated
				return kept, res.HasMore, res.Refused
			}})
		}
		lastUnencodable := int64(0)

		flushStaged := func(now time.Time, needHB bool) {
			if len(staged) == 0 && !needHB && stagedCur == nil {
				return
			}
			health := buildHealth(sp, follower, lastReadErr, neighWatcher, leaseWatcher, dnstapRecv, conntrackWatcher, alertCtl)
			if policySyncer != nil {
				status := policySyncer.Status()
				health.AdapterStatuses = append(health.AdapterStatuses, status)
				health.PolicyStatus = status.Status
				if bundle, sha := policySyncer.Snapshot(); bundle != nil {
					health.PolicyRevision = bundle.PolicyRevision
					health.PolicyStateVersion = bundle.StateVersion
					health.PolicyBundleSHA256 = sha
					if until, err := time.Parse(time.RFC3339Nano, bundle.ValidUntil); err == nil {
						health.PolicyValidUntil = &until
					}
				}
			}
			if a, ok := serverClient.Adapter(now); ok {
				health.AdapterStatuses = append(health.AdapterStatuses, a)
			}
			if nftClient != nil {
				health.AdapterStatuses = append(health.AdapterStatuses, nftClient.Adapter())
				health.InstalledRevision, health.AckedRevision = nftClient.Revisions()
			}
			if genCoordinator != nil {
				health.AdapterStatuses = append(health.AdapterStatuses, genCoordinator.ProxyAdapter())
			}
			if evictor != nil {
				health.AdapterStatuses = append(health.AdapterStatuses, evictor.Adapter())
			}
			if dnsAllowSyncer != nil {
				health.AdapterStatuses = append(health.AdapterStatuses, dnsAllowSyncer.Adapter())
			}
			if datasetExporter != nil {
				health.AdapterStatuses = append(health.AdapterStatuses, datasetExporter.Adapter())
			}
			if rpzExporter != nil {
				health.AdapterStatuses = append(health.AdapterStatuses, rpzExporter.Adapter())
			}
			if n := fc.unencodableTotal(); n > 0 {
				health.AdapterStatuses = append(health.AdapterStatuses, protocol.Adapter{Name: "agent_collector", Status: "degraded",
					LastError: fmt.Sprintf("unencodable_events=%d", n)})
			}
			remaining, committed, err := flushEventsToSpool(sp, staged, health, stagedCur, logger)
			if err != nil {
				logger.Error("append spool failed; retaining staged batch for retry", "events", len(remaining), "err", err)
				staged = remaining
				flushPending = true
				return
			}
			if committed && follower != nil && stagedCur != nil {
				follower.CommitCursor(*stagedCur)
			}
			if len(remaining) > 0 {
				staged = remaining
				stagedBytes = serializedEventBytes(staged)
				flushPending = true
				return
			}
			staged = nil
			stagedBytes = 0
			stagedCur = nil
			flushPending = false
			lastFlush = now
			if needHB {
				lastHeartbeat = now
				logAlertStats(logger, alertCtl)
			}
		}

		for {
			select {
			case <-ctx.Done():
				flushStaged(time.Now(), false)
				return
			case <-pollTicker.C:
				now := time.Now()
				needHB := now.Sub(lastHeartbeat) >= hbInterval
				hasMore := false
				rotated = false

				if !flushPending {
					evs, evBytes, more := fc.fill(cfg.Spool.MaxBatchEvents-len(staged), collectMaxBytes-stagedBytes, len(staged))
					if len(evs) > 0 {
						staged = append(staged, evs...)
						stagedBytes += evBytes
						if dnsAllowSyncer != nil {
							dnsAllowSyncer.Offer(evs)
						}
					}
					hasMore = more
					if n := fc.unencodableTotal(); n > lastUnencodable {
						logger.Error("dropped unserializable telemetry events (isolated; other sources unaffected)", "dropped_delta", n-lastUnencodable, "dropped_total", n)
						lastUnencodable = n
					}
				}

				if collectorShouldFlush(flushDecision{
					flushPending:   flushPending,
					needHB:         needHB,
					hasMore:        hasMore,
					rotated:        rotated,
					stagedEvents:   len(staged),
					stagedBytes:    stagedBytes,
					cursorAdvanced: stagedCur != nil,
					sinceLastFlush: now.Sub(lastFlush),
					maxEvents:      cfg.Spool.MaxBatchEvents,
					maxBytes:       collectMaxBytes,
					flushInterval:  flushInterval,
				}) {
					flushStaged(now, needHB)
				}
			}
		}
	}()

	// Delivery loop: drains FIFO spool independently; only ACKs on verified complete server response.
	wg.Add(1)
	go func() {
		defer wg.Done()
		flushInterval := time.Duration(cfg.Spool.FlushIntervalMs) * time.Millisecond
		if flushInterval <= 0 {
			flushInterval = time.Second
		}
		ticker := time.NewTicker(flushInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for i := 0; i < 16; i++ {
					batch, batchPath, err := sp.PeekOldest()
					if err != nil {
						logger.Error("quarantining corrupt spool batch", "path", batchPath, "err", err)
						if batchPath != "" {
							_ = sp.Quarantine(batchPath)
						}
						continue
					}
					if batch == nil {
						break
					}
					err = sendBatch(ctx, httpClient, endpoint, token, batch)
					if err == nil {
						if ackErr := sp.Ack(batchPath); ackErr != nil {
							logger.Warn("ack spool file failed", "path", batchPath, "err", ackErr)
						}
						continue
					}
					if errors.Is(err, errPermanentReject) {
						logger.Error("quarantining permanently rejected batch", "seq", batch.BatchSeq, "err", err)
						_ = sp.Quarantine(batchPath)
						continue
					}
					logger.Warn("transient batch delivery error; will retry", "seq", batch.BatchSeq, "err", err)
					break
				}
			}
		}
	}()

	logger.Info("exitward-agent started", "server", endpoint, "spool_dir", cfg.Spool.Dir)
	<-ctx.Done()
	wg.Wait()
	logger.Info("exitward-agent stopped")
}

// flushDecision is the collector state consulted on each poll tick.
type flushDecision struct {
	flushPending   bool
	needHB         bool
	hasMore        bool
	rotated        bool
	stagedEvents   int
	stagedBytes    int64
	cursorAdvanced bool
	sinceLastFlush time.Duration
	maxEvents      int
	maxBytes       int64
	flushInterval  time.Duration
}

// collectorShouldFlush decides whether staged events must be spooled now.
//
// A tick that staged no events but advanced the EVE cursor (for example when
// L2 alert control suppressed every alert read) does not flush on its own:
// writing an empty spool batch only to checkpoint the cursor would post empty
// batches every poll during a suppressed alert storm. The cursor is persisted
// with the next real events, the next heartbeat, or a file rotation. After a
// crash at most one heartbeat interval of already-suppressed lines is re-read.
func collectorShouldFlush(d flushDecision) bool {
	if d.flushPending || d.needHB || d.rotated {
		return true
	}
	if d.stagedEvents == 0 {
		return false
	}
	return d.hasMore ||
		d.stagedEvents >= d.maxEvents ||
		d.stagedBytes >= d.maxBytes ||
		d.sinceLastFlush >= d.flushInterval
}

// filterAlerts runs freshly read events through L2 alert control and scales
// the approximate byte estimate to the kept fraction. The output never has
// more events than the input, so batch event caps are preserved.
func filterAlerts(ac *agent.AlertController, events []protocol.TelemetryEvent, approxBytes int64) ([]protocol.TelemetryEvent, int64) {
	if !ac.Enabled() || len(events) == 0 {
		return events, approxBytes
	}
	kept := ac.Filter(events)
	if len(kept) == len(events) {
		return kept, approxBytes
	}
	return kept, approxBytes * int64(len(kept)) / int64(len(events))
}

// logAlertStats emits a structured info log at heartbeat time whenever alerts
// were dropped or coalesced since the previous heartbeat, with cumulative
// totals and per-rule hits, so suppression is never silent.
func logAlertStats(logger *slog.Logger, ac *agent.AlertController) {
	if logger == nil || !ac.Enabled() {
		return
	}
	dDropped, dCoalesced := ac.DrainDeltas()
	if dDropped == 0 && dCoalesced == 0 {
		return
	}
	st := ac.Snapshot()
	attrs := []any{
		"dropped_delta", dDropped,
		"coalesced_delta", dCoalesced,
		"dropped_total", st.DroppedAlerts,
		"coalesced_total", st.CoalescedAlerts,
		"evicted_keys_total", st.EvictedKeys,
		"active_keys", st.ActiveKeys,
	}
	for _, r := range st.Rules {
		if r.Hits > 0 {
			attrs = append(attrs, "rule."+r.Label, fmt.Sprintf("%s:%d (%s)", r.Action, r.Hits, r.Reason))
		}
	}
	logger.Info("alert control suppressed alerts", attrs...)
}

// flushEventsToSpool persists staged events to sp. If the full slice exceeds
// spool.max_bytes (ErrBatchTooLarge), it repeatedly halves the prefix until it
// fits and returns the remaining tail without dropping events. Any transient
// (non-ErrBatchTooLarge) error preserves all unpersisted events intact. Only a
// single event that individually exceeds spool.max_bytes is skipped so the
// collector can never wedge permanently.
func flushEventsToSpool(
	sp *spool.Spool,
	staged []protocol.TelemetryEvent,
	health *protocol.AgentHealth,
	stagedCur *suricata.Cursor,
	logger *slog.Logger,
) (remaining []protocol.TelemetryEvent, cursorCommitted bool, err error) {
	_, err = sp.Append(staged, health, stagedCur)
	if errors.Is(err, spool.ErrUnencodable) {
		// Permanent: isolate the offending record(s) and retry once; a
		// transient error is never treated this way.
		staged, health = isolateUnencodable(staged, health, logger)
		_, err = sp.Append(staged, health, stagedCur)
	}
	if err == nil {
		return nil, stagedCur != nil, nil
	} else if !errors.Is(err, spool.ErrBatchTooLarge) {
		return staged, false, err
	}

	if len(staged) == 0 {
		// Even an empty heartbeat + health exceeds spool.max_bytes; retry without health.
		if _, err := sp.Append(nil, nil, stagedCur); err != nil {
			return nil, false, err
		}
		return nil, stagedCur != nil, nil
	}

	// Shrink prefix repeatedly until it fits inside spool.max_bytes.
	prefixLen := len(staged) / 2
	if prefixLen < 1 {
		prefixLen = 1
	}
	for {
		var cur *suricata.Cursor
		if prefixLen == len(staged) {
			cur = stagedCur
		}
		_, subErr := sp.Append(staged[:prefixLen], health, cur)
		if subErr == nil {
			rest := append([]protocol.TelemetryEvent(nil), staged[prefixLen:]...)
			return rest, cur != nil, nil
		}
		if !errors.Is(subErr, spool.ErrBatchTooLarge) {
			// Transient error: never drop events!
			return staged, false, subErr
		}
		if prefixLen > 1 {
			prefixLen = prefixLen / 2
			continue
		}
		// Even staged[0:1] + health failed ErrBatchTooLarge; try without health first.
		if health != nil {
			_, noHealthErr := sp.Append(staged[:1], nil, cur)
			if noHealthErr == nil {
				rest := append([]protocol.TelemetryEvent(nil), staged[1:]...)
				return rest, cur != nil, nil
			}
			if !errors.Is(noHealthErr, spool.ErrBatchTooLarge) {
				return staged, false, noHealthErr
			}
		}
		// Confirmed: staged[0] individually exceeds spool.max_bytes. Skip only staged[0].
		if logger != nil {
			logger.Error("dropping single un-spoolable oversize event", "event_id", staged[0].EventID, "remaining", len(staged)-1, "err", subErr)
		}
		rest := append([]protocol.TelemetryEvent(nil), staged[1:]...)
		if len(rest) == 0 && stagedCur != nil {
			if _, curErr := sp.Append(nil, health, stagedCur); curErr != nil {
				if errors.Is(curErr, spool.ErrBatchTooLarge) {
					if _, curErr2 := sp.Append(nil, nil, stagedCur); curErr2 != nil {
						return nil, false, curErr2
					}
					return nil, true, nil
				}
				return nil, false, curErr
			}
			return nil, true, nil
		}
		return rest, false, nil
	}
}

// isolateUnencodable separates permanent serialization failures from
// transient spool errors: if the batch cannot be encoded, an unencodable
// health record is dropped (health is advisory) and only the individual
// events that fail to encode are removed. Everything else, including the
// cursor, is preserved so the caller's retry semantics stay intact.
func isolateUnencodable(staged []protocol.TelemetryEvent, health *protocol.AgentHealth, logger *slog.Logger) ([]protocol.TelemetryEvent, *protocol.AgentHealth) {
	if health != nil {
		if _, err := json.Marshal(health); err != nil {
			if logger != nil {
				logger.Error("dropping unserializable agent health record", "err", err)
			}
			health = nil
		}
	}
	if _, err := protocol.ComputeEventsHash(staged); err == nil {
		return staged, health
	}
	kept := make([]protocol.TelemetryEvent, 0, len(staged))
	for i := range staged {
		if _, ok := eventSize(&staged[i]); !ok {
			if logger != nil {
				logger.Error("dropping single unserializable event", "event_id", staged[i].EventID, "kind", staged[i].Kind)
			}
			continue
		}
		kept = append(kept, staged[i])
	}
	return kept, health
}

// healthPolicies converts the agent health config into error policies
// (zero fields fall back to the adapterhealth defaults).
func healthPolicies(h config.AgentHealthConfig) (malformed, loss adapterhealth.ErrorPolicy) {
	w := time.Duration(h.ErrorWindowSec) * time.Second
	malformed = adapterhealth.ErrorPolicy{Window: w, MinCount: int64(h.MalformedMinCount), Ratio: h.MalformedRatioPct / 100}.WithDefaults(adapterhealth.DefaultMalformedPolicy)
	loss = adapterhealth.ErrorPolicy{Window: w, MinCount: int64(h.LossMinCount), Ratio: h.LossRatioPct / 100}.WithDefaults(adapterhealth.DefaultLossPolicy)
	return malformed, loss
}

// nowFunc is the health clock (tests override it).
var nowFunc = time.Now

// suricataHealth carries the configured suricata_eve health thresholds.
var suricataHealth suricata.HealthOptions

func buildHealth(sp *spool.Spool, f *suricata.Follower, lastErr string, nw *neigh.Watcher, lw *leases.Watcher, dt *dnstap.Receiver, cw *conntrack.Watcher, ac *agent.AlertController) *protocol.AgentHealth {
	h := &protocol.AgentHealth{
		AgentVersion:   agentVersion,
		SpoolBytes:     sp.TotalBytes(),
		SpoolEvictions: sp.Evictions(),
		Quarantined:    sp.Quarantined(),
		ReportedAt:     nowFunc().UTC(),
	}
	if ac.Enabled() {
		// Cumulative L2 alert control totals. AgentHealth is outside the
		// payload hash, so older servers simply ignore unknown fields.
		st := ac.Snapshot()
		h.DroppedAlerts = st.DroppedAlerts
		h.CoalescedAlerts = st.CoalescedAlerts
		h.EvictedAlertKeys = st.EvictedKeys
	}
	if f != nil {
		// Windowed rules (see suricata.Follower.Health): the cumulative
		// kernel drop counter alone never degrades the adapter.
		ad, capture := f.Health(h.ReportedAt, lastErr, suricataHealth)
		h.ParseErrors = f.ParseErrors()
		h.CaptureDrops = f.CaptureDrops()
		h.Capture = &capture
		h.AdapterStatuses = append(h.AdapterStatuses, ad)
	}
	if nw != nil {
		nErr := nw.LastError()
		status := "ok"
		if nErr != "" {
			status = "error"
		}
		h.AdapterStatuses = append(h.AdapterStatuses, protocol.Adapter{
			Name:       "neighbors_netlink",
			Status:     status,
			LastError:  nErr,
			EventsRead: nw.EventsRead(),
		})
	}
	if lw != nil {
		lErr := lw.LastError()
		status := "ok"
		if lErr != "" {
			status = "error"
		}
		h.AdapterStatuses = append(h.AdapterStatuses, protocol.Adapter{
			Name:       "dhcp_leases",
			Status:     status,
			LastError:  lErr,
			EventsRead: lw.EventsRead(),
		})
	}
	if dt != nil {
		h.AdapterStatuses = append(h.AdapterStatuses, dt.Status())
	}
	if cw != nil {
		// status: "error" on socket failure, "degraded" once any ENOBUFS
		// overrun or queue overflow dropped events, else "ok".
		h.AdapterStatuses = append(h.AdapterStatuses, cw.Status())
	}
	return h
}

func sendBatch(ctx context.Context, client *http.Client, endpoint, token string, batch *protocol.IngestBatch) error {
	raw, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))

	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusRequestEntityTooLarge {
		return fmt.Errorf("%w (HTTP %d: %s)", errPermanentReject, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var ack protocol.IngestResponse
	if err := json.Unmarshal(body, &ack); err != nil {
		return fmt.Errorf("invalid ack json: %w", err)
	}
	if !ack.Accepted || ack.BatchSeq != batch.BatchSeq || ack.Dropped != 0 {
		return fmt.Errorf("incomplete ack: accepted=%v seq=%d(want %d) dropped=%d", ack.Accepted, ack.BatchSeq, batch.BatchSeq, ack.Dropped)
	}
	return nil
}

// serializedEventBytes is the JSON wire size of evs, used for the staged
// batch byte budget.
func serializedEventBytes(evs []protocol.TelemetryEvent) int64 {
	var n int64
	for i := range evs {
		b, err := json.Marshal(&evs[i])
		if err != nil {
			continue
		}
		n += int64(len(b)) + 1
	}
	return n
}
