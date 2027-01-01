package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/observation"
)

// A holder may have a fresh observation in its journal after the owner
// withdrew the route. Reusing the evidence must still require current policy.
func TestOutboundObservationRechecksPolicyBeforeReusingProof(t *testing.T) {
	f := newFixture(t)
	target, collector, reader := f.nodes[0], f.nodes[1], f.nodes[2]
	f.cfg.Nodes[2].Class = "trusted"
	f.cfg.Limits.PollSeconds = 3600
	f.cfg.Limits.AttemptMillis = 30000
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	var sent atomic.Int32
	published := make(chan struct{}, 1)
	f.endpoint(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sent.Add(1)
			next.ServeHTTP(w, r)
			select {
			case published <- struct{}{}:
			default:
			}
		})
	})
	grant := observation.Grant{Format: observation.GrantFormat, Trust: f.domain.Trust, Reader: reader.node, Collector: collector.node,
		Targets: []string{target.node}, Epoch: 1, NotBefore: f.cfg.NotBefore, ExpiresUnix: f.cfg.ExpiresUnix, MaxAgeSeconds: 3600}
	raw, err := observation.SignGrant(grant, f.owner)
	must(t, err)
	f.cfg.Observations = []json.RawMessage{raw}
	startHolder := func(i int) *view {
		t.Helper()
		f.config(t, i, nil)
		w := f.nodes[i]
		c, err := w.cache.CurrentNow(ctx)
		must(t, err)
		v, err := w.start(ctx, c)
		must(t, err)
		t.Cleanup(func() { must(t, w.stop(v)) })
		return v
	}
	// The collector may retain a proof only for a generation that
	// already exists in its own complete inventory.
	seedAcceptedPeerGeneration(t, ctx, f, startHolder(1))
	active := startHolder(0)
	select {
	case <-published:
	case <-ctx.Done():
		t.Fatal("no authorized observation arrived")
	}
	original, err := collector.readObservation(ctx, raw, f.generation, target.node)
	must(t, err)
	local, err := target.readObservation(ctx, raw, f.generation, target.node)
	must(t, err)
	if len(original) == 0 || !bytes.Equal(original, local) || sent.Load() != 1 {
		t.Fatal("initial collector receipt was not the original proof")
	}

	updater, err := Open(Options{Directory: target.dir, Node: target.node, Owner: target.owner, Certificate: target.cert, Roots: target.roots})
	must(t, err)
	defer updater.Close()
	next := active.cfg
	next.Revision++
	next.Observations = nil
	policy, err := control.Sign(next, f.owner)
	must(t, err)
	must(t, updater.Accept(ctx, policy))
	if err = target.observeOne(ctx, active, raw, grant, f.generation, &observationPoll{}); !errors.Is(err, control.ErrInactive) || active.ctx.Err() != nil {
		t.Fatalf("refused observation did not stop at durable policy: %v", err)
	}
	retained, err := collector.readObservation(ctx, raw, f.generation, target.node)
	must(t, err)
	if sent.Load() != 1 || !bytes.Equal(retained, original) {
		t.Fatal("old view sent another proof or changed the retained observation")
	}
}
