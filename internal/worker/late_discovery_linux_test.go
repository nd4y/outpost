package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestLateDiscoveryCannotEnqueueAfterWithdrawalOrPause(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pause bool
		push  bool
	}{
		{name: "withdrawal-pull"},
		{name: "pause-pull", pause: true},
		{name: "withdrawal-repair-push", push: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
			defer cancel()
			f := newFixture(t)
			f.cfg.Limits.AttemptMillis = 90000
			push, pull := f.rules()
			index, rule, resource := 2, pull, "inventory"
			if tc.push {
				push.Repair = true
				index, rule, resource = 0, push, "repair-needs"
			}
			w := f.nodes[index]
			trust := f.domain.Trust
			ruleID := rule.ID(trust)
			first := generation.InventoryEntry{Generation: storage.Hash([]byte("previous discovery")), Sequence: 2}
			late := generation.InventoryEntry{Generation: f.generation, Sequence: 1}
			repairToken := func(entry generation.InventoryEntry) string {
				return storage.Hash([]byte("repair " + entry.Generation))
			}
			reply := func(entry generation.InventoryEntry) []byte {
				var value any = inventoryReply{
					Format: inventoryFormat, Domain: trust.Domain, Repository: trust.Repository,
					Epoch: trust.Epoch, Rule: ruleID, Generations: []generation.InventoryEntry{entry},
				}
				if tc.push {
					value = repairNeedsReply{
						Format: repairNeedsFormat, Domain: trust.Domain, Repository: trust.Repository,
						Epoch: trust.Epoch, Rule: ruleID,
						Needs: []generation.RepairNeed{{Generation: entry.Generation, Sequence: entry.Sequence, Token: repairToken(entry)}},
					}
				}
				raw, err := json.Marshal(value)
				must(t, err)
				return raw
			}
			initialResponse, lateResponse := reply(first), reply(late)
			received := make(chan struct{})
			release := make(chan struct{})
			written := make(chan error, 1)
			var requests atomic.Int32
			f.endpoint(t, func(http.Handler) http.Handler {
				return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
					if !currentPeer(r.TLS, w.node) || r.Method != http.MethodGet ||
						r.URL.Path != "/v1/"+trust.Domain+"/"+resource ||
						r.Header.Get("Outpost-Replication") != ruleID ||
						r.Header.Get("Outpost-Required-Revision") != strconv.FormatUint(rule.PeerRevision, 10) {
						http.Error(out, "unexpected discovery request", http.StatusBadRequest)
						return
					}
					out.Header().Set("Content-Type", "application/json")
					switch requests.Add(1) {
					case 1:
						_, _ = out.Write(initialResponse)
					case 2:
						close(received)
						select {
						case <-release:
							_, err := out.Write(lateResponse)
							written <- err
						case <-r.Context().Done():
							written <- r.Context().Err()
						}
					default:
						http.Error(out, "unexpected additional request", http.StatusBadRequest)
					}
				})
			})

			f.replicationConfig(t, index, 1, rule)
			signed, err := w.cache.CurrentNow(ctx)
			must(t, err)
			v := domainJobView(t, w, signed)
			w.bindRequestPolicy(v)
			v.domains = map[string]*domainState{trust.Domain: {}}
			if tc.push {
				local, err := generation.Open(filepath.Join(DomainDirectory(w.dir, trust), "replica"), trust, false)
				must(t, err)
				defer func() { must(t, local.Close()) }()
				v.domains[trust.Domain].replica = local
			}
			firstEntries := []generation.InventoryEntry{first}
			if !tc.push {
				entries, err := w.inventory(ctx, v, rule)
				must(t, err)
				if !reflect.DeepEqual(entries, firstEntries) {
					t.Fatal("authorized inventory did not yield its expected entry")
				}
				firstEntries = entries
			}
			must(t, w.admitDiscovered(ctx, v, rule, firstEntries))
			before, err := w.Status(ctx)
			must(t, err)
			initialJobs := []control.Job{rule.Job(trust, first.Generation)}
			if tc.push {
				initialJobs = append(initialJobs, rule.RepairJob(trust, first.Generation, repairToken(first)))
			}
			if requests.Load() != 1 || len(before.Jobs) != len(initialJobs) {
				t.Fatal("authorized discovery did not queue the expected batch")
			}
			for _, job := range initialJobs {
				if item := before.Jobs[job.Operation]; item.Phase != "QUEUED" || item.Binding != binding(job) {
					t.Fatal("authorized discovery did not retain the expected job")
				}
			}

			opts := Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots}
			updater, err := Open(opts)
			must(t, err)
			defer func() {
				if updater != nil {
					must(t, updater.Close())
				}
			}()
			var replacement []byte
			if !tc.pause {
				next := signed
				next.Revision++
				next.Replication = nil
				next.Domains = append([]control.Domain(nil), signed.Domains...)
				next.Domains[0].Placement.Edges = nil
				replacement, err = control.Sign(next, f.owner)
				must(t, err)
			}

			attempt, stop := context.WithTimeout(ctx, 90*time.Second)
			defer stop()
			type result struct {
				entries      []generation.InventoryEntry
				inventoryErr error
				admissionErr error
			}
			finished := make(chan result, 1)
			go func() {
				entries, err := w.inventory(attempt, v, rule)
				out := result{entries: entries, inventoryErr: err}
				if err == nil {
					out.admissionErr = w.admitDiscovered(attempt, v, rule, entries)
				}
				finished <- out
			}()
			select {
			case <-received:
			case out := <-finished:
				t.Fatalf("discovery ended before its delayed request: inventory=%v admission=%v", out.inventoryErr, out.admissionErr)
			case <-attempt.Done():
				t.Fatal("delayed discovery did not reach the mTLS server")
			}

			changeCtx, stopChange := context.WithTimeout(attempt, 45*time.Second)
			defer stopChange()
			if tc.pause {
				err = updater.update(changeCtx, func(s *Status) error {
					s.Controls.Revision++
					s.Controls.Domains[trust.Domain] = true
					return nil
				})
			} else {
				err = updater.Accept(changeCtx, replacement)
			}
			if err != nil {
				t.Fatalf("commit while the mTLS response was held: %v", err)
			}
			held, err := w.Status(attempt)
			must(t, err)
			if held.Revision != signed.Revision || !reflect.DeepEqual(held.Jobs, before.Jobs) ||
				held.Controls.paused(trust.Domain, "") != tc.pause || v.paused(trust.Domain, "") {
				t.Fatal("test did not establish the unchanged old view and durable policy or pause")
			}
			if !tc.pause {
				raw, err := w.cache.Raw(attempt)
				must(t, err)
				if !bytes.Equal(raw, replacement) {
					t.Fatal("the signed withdrawal is not durable")
				}
			}
			beforeReply, err := w.state.Read("worker.json")
			must(t, err)
			close(release)

			select {
			case err := <-written:
				must(t, err)
			case <-attempt.Done():
				t.Fatal("the delayed HTTP response did not complete")
			}
			select {
			case out := <-finished:
				must(t, out.inventoryErr)
				if len(out.entries) != 1 || out.entries[0] != late {
					t.Fatal("the completed discovery did not yield the expected late generation")
				}
				if !errors.Is(out.admissionErr, control.ErrInactive) && !errors.Is(out.admissionErr, ErrDenied) {
					t.Fatalf("late batch was not rejected by admission: %v", out.admissionErr)
				}
			case <-attempt.Done():
				t.Fatal("late discovery did not return an admission result")
			}
			if requests.Load() != 2 || attempt.Err() != nil || v.ctx.Err() != nil {
				t.Fatal("the late result did not complete within the live view")
			}
			afterReply, err := w.state.Read("worker.json")
			must(t, err)
			if !bytes.Equal(beforeReply, afterReply) {
				t.Fatal("late discovery changed the durable worker journal")
			}

			must(t, updater.Close())
			updater = nil
			must(t, w.Close())
			reopened, err := Open(opts)
			must(t, err)
			defer func() { must(t, reopened.Close()) }()
			afterRestart, err := reopened.Status(ctx)
			must(t, err)
			if !reflect.DeepEqual(afterRestart.Jobs, before.Jobs) ||
				afterRestart.Controls.paused(trust.Domain, "") != tc.pause {
				t.Fatal("cold reopening changed the queue or lost the pause")
			}
			if !tc.pause {
				raw, err := reopened.cache.Raw(ctx)
				must(t, err)
				if !bytes.Equal(raw, replacement) {
					t.Fatal("cold reopening lost the signed withdrawal")
				}
			}
		})
	}
	if !t.Failed() {
		t.Log("LATE_DISCOVERY_PASS")
	}
}
