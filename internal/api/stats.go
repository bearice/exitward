package api

import (
	"net/http"
	"runtime"
	"time"

	"github.com/bearice/exitward/internal/authz"
	"github.com/bearice/exitward/internal/store"
)

// processStartedAt approximates the server process start (package init).
var processStartedAt = time.Now().UTC()

// egressStatsHours is the number of hourly buckets in egress_24h.
const egressStatsHours = 24

type serverStats struct {
	UptimeSec      int64     `json:"uptime_sec"`
	StartedAt      time.Time `json:"started_at"`
	GoVersion      string    `json:"go_version"`
	Goroutines     int       `json:"goroutines"`
	HeapAllocBytes uint64    `json:"heap_alloc_bytes"`
	HeapInuseBytes uint64    `json:"heap_inuse_bytes"`
	SysBytes       uint64    `json:"sys_bytes"`
	NumGC          uint32    `json:"num_gc"`
}

type systemStatsResponse struct {
	Server    serverStats              `json:"server"`
	Database  store.DatabaseStats      `json:"database"`
	Egress24h []store.EgressHourBucket `json:"egress_24h"`
}

func collectServerStats(now time.Time) serverStats {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return serverStats{
		UptimeSec:      int64(now.Sub(processStartedAt) / time.Second),
		StartedAt:      processStartedAt,
		GoVersion:      runtime.Version(),
		Goroutines:     runtime.NumGoroutine(),
		HeapAllocBytes: ms.HeapAlloc,
		HeapInuseBytes: ms.HeapInuse,
		SysBytes:       ms.Sys,
		NumGC:          ms.NumGC,
	}
}

// handleSystemStats serves GET /api/v1/system/stats: process runtime
// figures, database size + network-scoped row counts, and 24 zero-filled
// UTC hourly egress buckets aggregated in SQL over flow_summaries.
func (s *Server) handleSystemStats(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authenticateRead(w, r)
	if !ok {
		return
	}
	nets := p.AllowedNetworks()
	if qNet := r.URL.Query().Get("network_id"); qNet != "" {
		if err := authz.RequireNetwork(p, authz.CapRead, qNet); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		nets = []string{qNet}
	}
	now := time.Now().UTC()
	db, err := s.store.DatabaseStats(r.Context(), nets)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	since := now.Truncate(time.Hour).Add(-(egressStatsHours - 1) * time.Hour)
	sparse, err := s.store.EgressHourly(r.Context(), nets, since)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, systemStatsResponse{
		Server:    collectServerStats(now),
		Database:  db,
		Egress24h: store.FillHourlyBuckets(sparse, now, egressStatsHours),
	})
}
