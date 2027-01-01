package worker

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/peer"
)

func TestObjectBodyWriterToleratesSlowAdmissionAndStopsWithView(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop bool
	}{{"busy disk", false}, {"retired view", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			receiver, sender := f.nodes[2], f.nodes[1]
			receiver.observePeerObjectBodies = true
			f.endpoint(t, nil)
			_, pull := f.jobs()
			cfg := f.config(t, 2, []control.Job{pull})
			ctx, cancel := context.WithCancel(t.Context())
			v := &view{ctx: ctx, cfg: cfg, peerObjectBodies: make(chan peerObjectBodyEvent, 1)}
			status := func() *PeerPullObjectBodyObservation {
				value, err := receiver.PeerPullObjectTransferStatus(t.Context(), pull.Domain, sender.node)
				must(t, err)
				return value.Sample
			}
			if status() != nil {
				t.Fatal("unexpected prior observation")
			}
			var first atomic.Bool
			entered := make(chan struct{})
			result := make(chan error, 1)
			guard := receiver.guard
			receiver.guard = func(c context.Context) error {
				if first.CompareAndSwap(false, true) {
					close(entered)
					if tc.stop {
						<-c.Done()
					} else {
						// Model a local budget check taking longer than the old 150 ms
						// deadline. The transfer itself never waits on the writer.
						select {
						case <-time.After(350 * time.Millisecond):
						case <-c.Done():
						}
					}
					result <- c.Err()
					if c.Err() != nil {
						return c.Err()
					}
				}
				if guard != nil {
					return guard(c)
				}
				return nil
			}
			joined := make(chan struct{})
			go func() { defer close(joined); receiver.recordObjectBodies(v) }()
			defer func() {
				cancel()
				select {
				case <-joined:
					receiver.guard = guard
				case <-time.After(3 * time.Second):
					t.Fatal("retired observer did not stop")
				}
			}()
			sample := peer.PulledObjectBodyObservation{ObservedUnixMillis: time.Now().Add(-time.Second).UnixMilli(), ReceivedBodyBytes: 18, ElapsedNanos: 3}
			peerPullObjectBodyObserver(v, f.domain.Trust, sender.node, receiver.node)(sample)
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("observer did not start admission")
			}
			if tc.stop {
				cancel()
			}
			select {
			case err := <-result:
				if tc.stop {
					if err != context.Canceled {
						t.Fatal("view did not cancel admission", err)
					}
					select {
					case <-joined:
					case <-time.After(3 * time.Second):
						t.Fatal("writer still running")
					}
					if status() != nil {
						t.Fatal("retired observer persisted the queued sample")
					}
					return
				}
				must(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("local admission did not finish")
			}
			waitFor(t, 12*time.Second, func() bool { return status() != nil })
			if got := status(); got == nil || got.PulledObjectBodyObservation != sample {
				t.Fatal("slow admission lost authenticated sample", got)
			}
		})
	}
}
