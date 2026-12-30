package correlator

import (
	"context"

	"github.com/bearice/exitward/internal/domain"
	"github.com/bearice/exitward/internal/protocol"
)

// SignalDirectionResponseNormalized is recorded as evidence "direction" when
// an external signal raised on a server response (remote -> local) was
// re-oriented to the client -> server view.
const SignalDirectionResponseNormalized = "response_normalized"

// signalOrientation is the client -> server view of one external signal.
type signalOrientation struct {
	clientIP   string // local client
	clientPort int
	remoteIP   string // remote server
	remotePort int
	// responseNormalized is true when the sensor reported the response
	// direction (src remote, dst local) and the view was swapped.
	responseNormalized bool
}

// orientSignal returns the client -> server view of sig. IDS sensors fire on
// whichever packet matched: an alert on a server response (TLS certificate,
// HTTP response body, Tor relay handshake, ...) carries src = remote server
// and dst = local client, so dst_port is the client's ephemeral port. Keying
// reviews (and matching dst_port-scoped suppressions) on that port splits one
// destination into many reviews and makes ":443" suppressions never match.
//
// A signal is a response when src is outside and dst is inside the network's
// local_cidrs (without local_cidrs: src public and dst non-public, the same
// fallback the Suricata adapter uses to pick the indicator). Outbound
// signals, and signals without both IPs, are returned unchanged.
func (e *Engine) orientSignal(networkID string, sig *protocol.ExternalSignal) signalOrientation {
	o := signalOrientation{clientIP: sig.SrcIP, clientPort: sig.SrcPort, remoteIP: sig.DstIP, remotePort: sig.DstPort}
	src, srcOK := domain.CanonicalIP(sig.SrcIP)
	dst, dstOK := domain.CanonicalIP(sig.DstIP)
	if !srcOK || !dstOK {
		return o
	}
	o.clientIP, o.remoteIP = src.String(), dst.String()
	response := false
	if prefixes := e.networkCIDRs[networkID]; len(prefixes) > 0 {
		response = domain.InAnyPrefix(dst, prefixes) && !domain.InAnyPrefix(src, prefixes)
	} else {
		response = domain.IsPublicIP(src) && !domain.IsPublicIP(dst)
	}
	if !response {
		return o
	}
	// The remote server port is the sensor's src_port. Agents predating
	// src_port on signals send 0: the review then keys on port 0 (never on
	// the client's ephemeral port).
	return signalOrientation{
		clientIP: dst.String(), clientPort: sig.DstPort,
		remoteIP: src.String(), remotePort: sig.SrcPort,
		responseNormalized: true,
	}
}

// reviewOrigin identifies the connection whose observation raised or
// updated a review. It is recorded in review evidence only and never takes
// part in the review deduplication key.
type reviewOrigin struct {
	srcIP        string
	srcPort      int
	sensorFlowID string
}

type reviewOriginKey struct{}

// withReviewOrigin attaches the originating connection to ctx so that every
// review raised while processing it carries src_ip / src_port /
// sensor_flow_id evidence.
func withReviewOrigin(ctx context.Context, o reviewOrigin) context.Context {
	return context.WithValue(ctx, reviewOriginKey{}, o)
}

// originEvidence returns evidence extended with the ctx review origin
// (src_ip, src_port when > 0, sensor_flow_id when non-empty). Keys already
// present in evidence win. evidence itself is never mutated.
func originEvidence(ctx context.Context, evidence map[string]any) map[string]any {
	o, ok := ctx.Value(reviewOriginKey{}).(reviewOrigin)
	if !ok || (o.srcIP == "" && o.srcPort <= 0 && o.sensorFlowID == "") {
		return evidence
	}
	out := make(map[string]any, len(evidence)+3)
	for k, v := range evidence {
		out[k] = v
	}
	setIfAbsent := func(k string, v any) {
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	if o.srcIP != "" {
		setIfAbsent("src_ip", o.srcIP)
	}
	if o.srcPort > 0 {
		setIfAbsent("src_port", o.srcPort)
	}
	if o.sensorFlowID != "" {
		setIfAbsent("sensor_flow_id", o.sensorFlowID)
	}
	return out
}
