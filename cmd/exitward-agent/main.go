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
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/bearice/exitward/internal/adapters/neigh"
	"github.com/bearice/exitward/internal/adapters/suricata"
	"github.com/bearice/exitward/internal/config"
	"github.com/bearice/exitward/internal/protocol"
	"github.com/bearice/exitward/internal/spool"
)

const agentVersion = "0.1.1"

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
	}

	var neighWatcher *neigh.Watcher
	if cfg.Neighbors.Enabled {
		neighWatcher, err = neigh.NewWatcher(
			cfg.Neighbors.IPBinary,
			cfg.Neighbors.Interfaces,
			cfg.LocalCIDRs,
			cfg.SensorInstanceID,
			cfg.CapturePoint,
		)
		if err != nil {
			logger.Error("init neighbor watcher failed", "err", err)
			os.Exit(1)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	httpClient := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	endpoint := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/ingest"

	var wg sync.WaitGroup
	// Collector loop: never blocked by network delivery.
	wg.Add(1)
	go func() {
		defer wg.Done()
		pollTicker := time.NewTicker(time.Duration(cfg.Suricata.PollIntervalMs) * time.Millisecond)
		defer pollTicker.Stop()
		hbInterval := time.Duration(cfg.Spool.HeartbeatIntervalSec) * time.Second
		neighInterval := time.Duration(cfg.Neighbors.PollIntervalSec) * time.Second
		lastHeartbeat := time.Time{}
		lastNeighPoll := time.Time{}
		lastReadErr := ""
		lastNeighErr := ""

		for {
			select {
			case <-ctx.Done():
				return
			case <-pollTicker.C:
				var events []protocol.TelemetryEvent
				var nextCur *suricata.Cursor
				if neighWatcher != nil && time.Since(lastNeighPoll) >= neighInterval {
					pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
					nevs, nerr := neighWatcher.Poll(pollCtx)
					cancel()
					lastNeighPoll = time.Now()
					if nerr != nil {
						lastNeighErr = nerr.Error()
						logger.Warn("poll neighbor table failed", "err", nerr)
					} else {
						lastNeighErr = ""
						events = append(events, nevs...)
					}
				}
				if follower != nil {
					remaining := cfg.Spool.MaxBatchEvents - len(events)
					if remaining > 0 {
						evs, cur, err := follower.ReadBatch(remaining, cfg.Spool.MaxBatchBytes)
						if err != nil {
							lastReadErr = err.Error()
							logger.Warn("read suricata eve batch failed", "err", err)
						} else {
							lastReadErr = ""
							events = append(events, evs...)
							if cur != follower.Cursor() {
								c := cur
								nextCur = &c
							}
						}
					}
				}
				needHB := time.Since(lastHeartbeat) >= hbInterval
				if len(events) > 0 || needHB || nextCur != nil {
					health := buildHealth(sp, follower, lastReadErr, neighWatcher, lastNeighErr)
					if _, err := sp.Append(events, health, nextCur); err != nil {
						logger.Error("append spool failed", "err", err)
					} else {
						if follower != nil && nextCur != nil {
							follower.CommitCursor(*nextCur)
						}
						if needHB {
							lastHeartbeat = time.Now()
						}
					}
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

func buildHealth(sp *spool.Spool, f *suricata.Follower, lastErr string, nw *neigh.Watcher, neighErr string) *protocol.AgentHealth {
	h := &protocol.AgentHealth{
		AgentVersion:   agentVersion,
		SpoolBytes:     sp.TotalBytes(),
		SpoolEvictions: sp.Evictions(),
		Quarantined:    sp.Quarantined(),
		ReportedAt:     time.Now().UTC(),
	}
	if f != nil {
		status := "ok"
		if lastErr != "" {
			status = "error"
		} else if f.CaptureDrops() > 0 || f.ParseErrors() > 0 {
			status = "degraded"
		}
		h.ParseErrors = f.ParseErrors()
		h.CaptureDrops = f.CaptureDrops()
		h.AdapterStatuses = append(h.AdapterStatuses, protocol.Adapter{
			Name:       "suricata_eve",
			Status:     status,
			LastError:  lastErr,
			EventsRead: f.EventsRead(),
		})
	}
	if nw != nil {
		status := "ok"
		if neighErr != "" {
			status = "error"
		}
		h.AdapterStatuses = append(h.AdapterStatuses, protocol.Adapter{
			Name:       "neighbors",
			Status:     status,
			LastError:  neighErr,
			EventsRead: nw.EventsRead(),
		})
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
