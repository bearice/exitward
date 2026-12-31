package dnstap

import (
	"context"
	"encoding/binary"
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

// chaosMsg is a CHAOS-class response (counted as invalid_messages).
func chaosMsg() []byte {
	m := BuildDNSResponse(7, 0, "version.bind", TypeA, nil)
	binary.BigEndian.PutUint16(m[len(m)-2:], 3)
	return m
}

// TestStatusErrorRates: isolated errors stay visible but leave the adapter
// ok; only a material error rate degrades, and it recovers afterwards.
func TestStatusErrorRates(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0", func(o *Options) { o.SilenceAfter = -1 })
	now := time.Now()
	good := responseFrame(MessageClientResponse, clientV4, resolverV4, cnameChainMsg())
	// Zero-question / CHAOS-style message: counted as invalid_messages.
	invalid := responseFrame(MessageClientResponse, clientV4, resolverV4, chaosMsg())
	for i := 0; i < 500; i++ {
		r.HandleFrame(good, now)
	}
	// A LAN host sends a few bad messages and garbage frames: no alert.
	for i := 0; i < 5; i++ {
		r.HandleFrame(invalid, now)
		r.HandleFrame([]byte{0xff, 0xff, 0xff}, now)
	}
	st := r.StatusAt(now)
	if st.Status != "ok" || st.Counters["invalid_messages"] == 0 || st.Counters["parse_errors"] == 0 {
		t.Fatalf("isolated errors must stay ok: %+v", st)
	}
	// A mostly failing producer degrades once it passes the minimum.
	for i := 0; i < 30; i++ {
		r.HandleFrame([]byte{0xff}, now.Add(time.Minute))
	}
	st = r.StatusAt(now.Add(time.Minute))
	if st.Status != "degraded" || !strings.Contains(st.Reason, "malformed input: ") {
		t.Fatalf("material malformed rate: %+v", st)
	}
	// Errors stop: recovers after the window, counters stay.
	st = r.StatusAt(now.Add(12 * time.Minute))
	if st.Status != "ok" || st.Counters["parse_errors"] < 35 {
		t.Fatalf("must recover: %+v", st)
	}

	// Queue loss: 2 drops stay ok, a sustained overflow degrades.
	q := newTestReceiver(t, "tcp://127.0.0.1:0", func(o *Options) { o.MaxQueuedEvents = 1; o.SilenceAfter = -1 })
	for i := 0; i < 3; i++ {
		q.HandleFrame(good, now)
	}
	if st := q.StatusAt(now); st.Status != "ok" || st.Drops != 2 {
		t.Fatalf("two drops: %+v", st)
	}
	q.HandleFrame(good, now)
	if st := q.StatusAt(now); st.Status != "degraded" || !strings.Contains(st.Reason, "queue drops: 3 of 4") {
		t.Fatalf("sustained loss: %+v", st)
	}
}

// TestGarbageDoesNotHideSilence: undecodable or invalid frames do not count
// as data for silence detection.
func TestGarbageDoesNotHideSilence(t *testing.T) {
	r := newTestReceiver(t, "tcp://127.0.0.1:0")
	if err := r.Listen(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	started := time.Unix(0, r.startedAt.Load())
	r.HandleFrame([]byte{0xff, 0x01}, started.Add(time.Minute))
	r.HandleFrame(responseFrame(MessageClientResponse, clientV4, resolverV4, chaosMsg()), started.Add(time.Minute))
	if !r.LastFrameAt().IsZero() {
		t.Fatalf("garbage must not count as data: %v", r.LastFrameAt())
	}
	if st := r.StatusAt(started.Add(11 * time.Minute)); st.Status != "degraded" || !strings.Contains(st.Reason, "no data received since start") {
		t.Fatalf("silence hidden by garbage: %+v", st)
	}
	// A valid query (ignored, not queued) is data.
	r.HandleFrame(responseFrame(MessageClientQuery, clientV4, resolverV4, cnameChainMsg()), started.Add(12*time.Minute))
	if st := r.StatusAt(started.Add(13 * time.Minute)); st.Status != "ok" {
		t.Fatalf("valid message must reset silence: %+v", st)
	}
}
