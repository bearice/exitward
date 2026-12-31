package dnstap

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestStatusSilenceDetection covers the lynx case: an enabled receiver whose
// producer never connected must not report plain "ok".
func TestStatusSilenceDetection(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	if err := r.Start(ctx, &wg); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); wg.Wait() }()
	started := time.Unix(0, r.startedAt.Load())

	st := r.StatusAt(started.Add(time.Minute))
	if st.Status != "ok" || st.Clients == nil || *st.Clients != 0 || st.LastEventAt != nil {
		t.Fatalf("inside grace: %+v", st)
	}
	st = r.StatusAt(started.Add(7 * time.Hour))
	if st.Status != "degraded" || !strings.Contains(st.Reason, "no data received since start 7h0m0s ago") ||
		!strings.Contains(st.Reason, "no producer connected") || st.EventsRead != 0 {
		t.Fatalf("never received: %+v", st)
	}

	// A producer connects and sends one frame.
	s := dial(t, "tcp", r.Addr().String())
	defer s.c.Close()
	s.write(t, EncodeControl(ControlStart, ContentType))
	s.write(t, EncodeDataFrame(responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg())))
	waitFor(t, func() bool { return r.EventsRead() == 1 }, "1 event")
	last := r.LastFrameAt()
	st = r.StatusAt(last.Add(time.Minute))
	if st.Status != "ok" || st.Reason != "" || st.LastEventAt == nil || !st.LastEventAt.Equal(last) || *st.Clients != 1 {
		t.Fatalf("after data: %+v", st)
	}
	// Quiet past the threshold: degraded with the last event time, but
	// the producer is still connected.
	st = r.StatusAt(last.Add(30 * time.Minute))
	if st.Status != "degraded" || !strings.Contains(st.Reason, "no data for 30m0s (last event ") || strings.Contains(st.Reason, "no producer") {
		t.Fatalf("quiet: %+v", st)
	}
}

func TestStatusSilenceConfigurable(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0", func(o *Options) { o.SilenceAfter = -1 })
	if err := r.Listen(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if st := r.StatusAt(time.Now().Add(48 * time.Hour)); st.Status != "ok" {
		t.Fatalf("silence disabled: %+v", st)
	}
	r2 := newTestReceiver(t, "tcp://127.0.0.1:0", func(o *Options) { o.SilenceAfter = time.Hour })
	if err := r2.Listen(); err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	started := time.Unix(0, r2.startedAt.Load())
	if st := r2.StatusAt(started.Add(30 * time.Minute)); st.Status != "ok" {
		t.Fatalf("custom threshold not reached: %+v", st)
	}
	if st := r2.StatusAt(started.Add(61 * time.Minute)); st.Status != "degraded" {
		t.Fatalf("custom threshold reached: %+v", st)
	}
}

// TestStatusErrorCountersAgeOut: drops/parse errors degrade while rising and
// recover after the window; the cumulative counts stay in Counters.
func TestStatusErrorCountersAgeOut(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0", func(o *Options) { o.MaxQueuedEvents = 1; o.SilenceAfter = -1 })
	now := time.Now()
	raw := responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg())
	for i := 0; i < 3; i++ {
		r.HandleFrame(raw, now)
	}
	st := r.StatusAt(now)
	if st.Status != "degraded" || !strings.Contains(st.Reason, "receiver errors rose by 2") || st.Drops != 2 {
		t.Fatalf("rising: %+v", st)
	}
	st = r.StatusAt(now.Add(11 * time.Minute))
	if st.Status != "ok" || st.Counters["dropped"] != 2 || st.Drops != 2 || st.LastError != "" {
		t.Fatalf("aged out: %+v", st)
	}
}
