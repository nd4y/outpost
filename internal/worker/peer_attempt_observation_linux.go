package worker

import (
	"context"
	"sync"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
)

// Count receipts at the client before any optional, lossy per-object
// sampling. A normal job owns one meter across parallel object transfers.
type peerReceiptCounts struct {
	mu                         sync.Mutex
	objects, accepted, present int64
	unknownPresence            bool
}

func (r *peerReceiptCounts) accept(n int, present *int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.objects++
	r.accepted += int64(n)
	if present == nil {
		r.unknownPresence = true
	} else {
		r.present += int64(*present)
	}
}

func attemptRoute(t generation.Trust, j control.Job) string {
	if j.Kind == "pull" {
		return peerPullObjectBodyRoute(t, j.Peer, j.Executor)
	}
	return peerObjectBodyRoute(t, j.Executor, j.Peer)
}

func observePeerAttempt(v *view, client *peer.Client, trust generation.Trust, j control.Job, attempt uint64) func(bool) {
	if v.peerAttempts == nil || j.Repair != "" || j.Kind != "push" && j.Kind != "pull" {
		return nil
	}
	meter := new(peer.ObjectTrafficMeter)
	client.ObjectTraffic = meter
	counts := new(peerReceiptCounts)
	if j.Kind == "push" {
		sample := client.ObservePushedObject
		client.ObservePushedObject = func(body peer.PushedObjectBodyObservation) {
			counts.accept(body.AcknowledgedBodyBytes, body.AlreadyPresentBodyBytes)
			if sample != nil {
				sample(body)
			}
		}
	} else {
		sample := client.ObservePulledObject
		client.ObservePulledObject = func(body peer.PulledObjectBodyObservation) {
			counts.accept(body.ReceivedBodyBytes, &body.AlreadyPresentBodyBytes)
			if sample != nil {
				sample(body)
			}
		}
	}
	started := time.Now()
	return func(complete bool) {
		ended := time.Now()
		t := meter.Snapshot()
		counts.mu.Lock()
		a := peerAttempt{
			Route: attemptRoute(trust, j), Operation: j.Operation, Direction: j.Kind, Revision: v.cfg.Revision, Attempt: attempt,
			FinishedMillis: ended.UnixMilli(), ElapsedNanos: ended.Sub(started).Nanoseconds(),
			BodyBytes: t.BodyBytes, RetryBodyBytes: t.RetryBodyBytes, Requests: t.Requests, Retries: t.Retries,
			AcceptedBytes: counts.accepted, Objects: counts.objects, Complete: complete, Incomplete: t.Incomplete,
		}
		if !counts.unknownPresence {
			present := counts.present
			a.AlreadyPresentBytes = &present
		}
		counts.mu.Unlock()
		// A replay can leave a valid ACK without a uniquely attributable
		// request sample. Never infer the missing measurements from the catalog.
		if complete && a.Objects != t.Requests-t.Retries {
			a.Incomplete = true
		}
		select {
		case v.peerAttempts <- a:
		default:
			// A previous attempt cannot stand in for this one on readback.
		}
	}
}

// The writer has a separate queue so a full per-object sample queue does
// not discard the whole attempt. No telemetry I/O runs on the data path.
func (w *Worker) recordPeerAttempts(v *view) {
	for {
		select {
		case <-v.ctx.Done():
			return
		case a := <-v.peerAttempts:
			ctx, cancel := context.WithTimeout(v.ctx, time.Second)
			_ = w.writePeerAttempt(ctx, a)
			cancel()
		}
	}
}
