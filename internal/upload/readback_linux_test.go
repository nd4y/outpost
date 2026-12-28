package upload

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/readback"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

func TestCloudReadbackReusePreservesAgeAndReadsOnlyChangedObjects(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			f := fixtureBytes(t, 16<<20)
			ctx := context.Background()
			var mu sync.Mutex
			reads := map[string]int{}
			var descriptors map[string]bool
			var firstDescriptor time.Time
			var partGETs int
			type transferCounts struct {
				getKeys, putKeys                             map[string]bool
				partPUTs, claimPUTs, markerGETs, uncommitted int
			}
			var counts *transferCounts
			committed := map[string]bool{}
			s := f.server(t, kind, 0, func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
				mu.Lock()
				defer mu.Unlock()
				if r.Method == "GET" {
					reads[key]++
					if strings.HasPrefix(key, "part-") {
						partGETs++
						if counts != nil {
							counts.getKeys[key] = true
							// The before hook cannot observe HTTP status. Count GETs
							// before confirmed writes, including repeats across attempts.
							if !committed[key] {
								counts.uncommitted++
							}
						}
					} else if counts != nil && strings.HasPrefix(key, "complete-") {
						counts.markerGETs++
					}
					if descriptors[key] && firstDescriptor.IsZero() {
						firstDescriptor = time.Now()
					}
				} else if counts != nil && r.Method == "PUT" {
					if strings.HasPrefix(key, "part-") {
						counts.partPUTs++
						counts.putKeys[key] = true
					} else if strings.HasPrefix(key, "claim-") {
						counts.claimPUTs++
					}
				}
				return false
			})
			s.Options.AfterWrite = func(_ http.ResponseWriter, _ *http.Request, _, key string, _ []byte) bool {
				if strings.HasPrefix(key, "part-") {
					mu.Lock()
					committed[key] = true
					mu.Unlock()
				}
				return false
			}
			cacheDir := filepath.Join(f.base, "readback")
			cache, e := statefile.Open(cacheDir, readback.MaxPage, true)
			must(t, e)
			defer func() { cache.Close() }()
			q, dir := queueFor(t, f, queueLimits())
			q.Readback = ReadbackOptions{Store: cache, MaxAgeSeconds: 3600}
			run := func(stage string, raw []byte) Receipt {
				plan, err := Verify(raw, f.authority)
				must(t, err)
				started := time.Now()
				must(t, q.Enqueue(ctx, f.replicas[0], raw))
				trace := stage == "initial" || stage == "delta"
				var priorEvents, priorRequests int
				if trace {
					prior := s.Snapshot()
					priorEvents, priorRequests = len(prior.Events), prior.Requests
				}
				mu.Lock()
				if trace {
					counts = &transferCounts{getKeys: map[string]bool{}, putKeys: map[string]bool{}}
				}
				descriptors = make(map[string]bool, len(plan.Blobs))
				for _, blob := range plan.Blobs {
					descriptors["blob-"+blob.Object.ID] = true
				}
				partGETs, firstDescriptor = 0, time.Time{}
				mu.Unlock()
				drain := time.Now()
				bounded, cancel := context.WithTimeout(ctx, 60*time.Second)
				defer cancel()
				runErr := q.Run(bounded, f.replicas[0], f.resolve(t, s), f.keys[0])
				elapsed := time.Since(drain)
				mu.Lock()
				firstMS := int64(-1)
				if !firstDescriptor.IsZero() {
					firstMS = firstDescriptor.Sub(drain).Milliseconds()
				}
				gets, transfer := partGETs, counts
				counts = nil
				mu.Unlock()
				t.Logf("readback stage=%s drain-ms=%d objects=%d first-payload-descriptor-get-ms=%d part-gets=%d", stage, elapsed.Milliseconds(), len(plan.Blobs), firstMS, gets)
				var total, longest, maxGap time.Duration
				var requests, durable int
				if transfer != nil {
					after := s.Snapshot()
					requests = after.Requests - priorRequests
					var previous time.Time
					for _, event := range after.Events[priorEvents:] {
						if event.Start.Before(drain) || event.End.After(drain.Add(elapsed)) {
							continue
						}
						durable++
						duration := event.End.Sub(event.Start)
						total += duration
						longest = max(longest, duration)
						if !previous.IsZero() {
							maxGap = max(maxGap, event.Start.Sub(previous))
						}
						previous = event.End
					}
				}
				state, se := q.Status(ctx)
				must(t, se)
				job := state.Jobs[planOperation(t, raw, f.authority)]
				if transfer != nil {
					t.Logf("readback transfer stage=%s attempts=%d requests=%d unique-part-get=%d part-puts=%d unique-part-put=%d claim-puts=%d part-get-before-write=%d marker-gets=%d durable-part-puts=%d put-total=%s put-max=%s gap-max=%s",
						stage, job.Attempts, requests, len(transfer.getKeys), transfer.partPUTs, len(transfer.putKeys),
						transfer.claimPUTs, transfer.uncommitted, transfer.markerGETs, durable, total, longest, maxGap)
				}
				if runErr != nil {
					j, se := q.journal(job, false)
					must(t, se)
					journalState, se := j.Status(ctx)
					must(t, se)
					complete := 0
					for _, part := range journalState.Parts {
						if part.Complete {
							complete++
						}
					}
					a, se := j.newAudit(ctx, f.backend(t, s, 0))
					must(t, se)
					proofs := 0
					if a != nil {
						proofs = len(a.proofs)
						unsealed, next, parts, sealedWithoutProof := 0, 0, 0, 0
						se = a.cache.Store.WithLock(ctx, func() error {
							for id, blob := range a.blobs {
								if _, ok := a.proofs[id]; ok {
									continue
								}
								p, err := a.hashWindow(id).load()
								if err != nil {
									return err
								}
								if p.Sealed {
									sealedWithoutProof++
									continue
								}
								unsealed++
								next += p.Next
								parts += len(blob.Parts)
							}
							return nil
						})
						a.close()
						must(t, se)
						t.Logf("readback unsealed-objects=%d unsealed-next=%d unsealed-parts=%d sealed-without-proof=%d", unsealed, next, parts, sealedWithoutProof)
					}
					j.Close()
					t.Fatalf("cloud operation failed: %v, attempts=%d phase=%s error=%s completeParts=%d recordedParts=%d objectProofs=%d plannedParts=%d", runErr, job.Attempts, job.Phase, job.ErrorCode, complete, len(journalState.Parts), proofs, len(j.tasks))
				}
				t.Logf("operation finished in %s", time.Since(started))
				return *job.Receipt
			}
			raw := f.plan(t, s, 1, 500)
			raw = changePlan(t, f, raw, func(p *Plan) { p.ExpiresUnix = time.Now().Add(5 * time.Minute).Unix() })
			p, e := Verify(raw, f.authority)
			must(t, e)
			first := run("initial", raw)
			initialState, e := q.Status(ctx)
			must(t, e)
			attempts := initialState.Jobs[p.Operation].Attempts
			if !validVerification(first.Verification) || first.Verification == "cached-target-readback" && attempts < 2 {
				t.Fatal("cache evidence without an earlier attempt", first, attempts)
			}
			t.Logf("initial upload completed in %d bounded attempts with %s", attempts, first.Verification)
			must(t, q.Close())
			must(t, cache.Close())
			cache, e = statefile.Open(cacheDir, readback.MaxPage, false)
			must(t, e)
			q, e = OpenQueue(dir, f.workers[0].ID, f.authority, queueLimits(), false)
			must(t, e)
			defer q.Close()
			q.Readback = ReadbackOptions{Store: cache, MaxAgeSeconds: 3600}
			time.Sleep(1100 * time.Millisecond)
			mu.Lock()
			reads = map[string]int{}
			mu.Unlock()
			repeat := run("repeat", changePlan(t, f, raw, func(p *Plan) { p.Operation = storage.Hash([]byte("repeat")) }))
			if repeat.Verification != "cached-target-readback" || repeat.ObservedUnix != first.ObservedUnix || repeat.ObservedUnix >= time.Now().Unix() {
				t.Fatal("cache invented fresh evidence", repeat, first)
			}
			mu.Lock()
			for _, blob := range p.Blobs {
				for _, part := range blob.Parts {
					if reads["part-"+part.ID] != 0 {
						t.Error("unchanged payload reread", part.ID)
					}
				}
			}
			mu.Unlock()
			// A fresh full scan deliberately cannot use saved object evidence.
			// Give that distinct operation a budget for its complete scan; the
			// cached upload still retries with the original 4s attempt limit.
			cachedQueue := q
			freshLimits := queueLimits()
			freshLimits.AttemptMillis = 30000
			q, _ = queueFor(t, f, freshLimits)
			fresh := run("fresh", changePlan(t, f, raw, func(p *Plan) { p.Operation = storage.Hash([]byte("fresh-only")) }))
			if fresh.Verification != "full-target-readback" || fresh.ObservedUnix <= repeat.ObservedUnix {
				t.Fatal("fresh policy not applied", fresh)
			}
			q = cachedQueue
			oldID, oldVersion := f.id, f.version
			changed := bytes.Clone(f.data)
			copy(changed[10000:18000], bytes.Repeat([]byte{73}, 8000))
			must(t, os.WriteFile(f.input, changed, 0640))
			envelope, _, e := f.store.LoadVersionContext(ctx, oldVersion)
			must(t, e)
			v, e := f.store.Backup(ctx, f.input, filekit.BackupOptions{File: envelope.File, Previous: oldVersion, Names: []string{"do-not-export-private-name.bin", "alias.bin"}})
			must(t, e)
			f.id, e = generation.Seal(ctx, f.store, []string{v.Version}, f.replicas[0], generation.Catalog{Format: generation.Format, Domain: f.authority.Generation.Domain, Repository: f.authority.Generation.Repository, Epoch: 1, Sequence: 2, Parent: oldID, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat}, f.writer)
			must(t, e)
			nextRaw := f.plan(t, s, 1, 500)
			next, e := Verify(nextRaw, f.authority)
			must(t, e)
			// The oldest original object may itself have changed. The new
			// receipt uses the oldest evidence among dependencies actually retained.
			must(t, q.Enqueue(ctx, f.replicas[0], nextRaw))
			pending, e := q.Status(ctx)
			must(t, e)
			journal, e := q.journal(pending.Jobs[next.Operation], false)
			must(t, e)
			audit, e := journal.newAudit(ctx, f.backend(t, s, 0))
			must(t, e)
			expectedAge := time.Now().Unix()
			if len(audit.proofs) == 0 {
				t.Fatal("new generation retained no cached evidence")
			}
			for _, proof := range audit.proofs {
				expectedAge = min(expectedAge, proof.ObservedUnix)
			}
			audit.close()
			must(t, journal.Close())
			old := map[string]bool{}
			for _, blob := range p.Blobs {
				old[blob.Object.ID] = true
			}
			mu.Lock()
			reads = map[string]int{}
			mu.Unlock()
			delta := run("delta", nextRaw)
			if delta.Verification != "cached-target-readback" || delta.ObservedUnix != expectedAge {
				t.Fatal("delta lost old evidence age", delta)
			}
			reused, newBytes := 0, 0
			mu.Lock()
			for _, blob := range next.Blobs {
				if old[blob.Object.ID] {
					reused++
					for _, part := range blob.Parts {
						if reads["part-"+part.ID] != 0 {
							t.Error("delta reread unchanged blob")
						}
					}
				} else {
					newBytes += blob.Object.Bytes
				}
			}
			mu.Unlock()
			if reused == 0 || newBytes == 0 {
				t.Fatal("fixture lacked real delta")
			}
			t.Logf("%s: reused %d objects; new object closure %d bytes after 8000-byte edit", kind, reused, newBytes)
			for _, r := range f.replicas {
				must(t, r.Close())
			}
			for _, d := range f.dirs {
				must(t, os.RemoveAll(d))
			}
			must(t, f.store.Close())
			must(t, os.RemoveAll(filepath.Join(f.base, "source-store")))
			must(t, os.Remove(f.input))
			recoverBytes(t, f, s, oldID, oldVersion, f.data)
			recoverBytes(t, f, s, f.id, v.Version, changed)
		})
	}
}

func TestCloudReadbackRestartDescriptorBindingAndMissingDataInvalidation(t *testing.T) {
	f := newFixture(t)
	s := f.server(t, "webdav", 0, nil)
	raw := f.plan(t, s, 1, 500)
	dir := filepath.Join(f.base, "journal")
	must(t, os.Mkdir(dir, 0700))
	j, e := Open(dir, raw, f.workers[0].ID, f.authority, true)
	must(t, e)
	defer j.Close()
	b := f.backend(t, s, 0)
	// Run already enforces the signed plan expiry. Keep the restart and
	// invalidation budget independent of the initial durable upload.
	started := time.Now()
	_, e = j.Run(t.Context(), f.replicas[0], b, f.keys[0])
	t.Logf("initial upload of %d bytes across %d parts took %s", len(f.data), len(j.tasks), time.Since(started))
	must(t, e)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	j.Readback.MaxAgeSeconds = 3600
	a, e := j.newAudit(ctx, b)
	must(t, e)
	blob := j.plan.Blobs[0]
	must(t, a.verify(ctx, blob.Object.ID, false))
	first := a.proofs[blob.Object.ID]
	stopped, stop := context.WithCancel(ctx)
	stop()
	if e = a.verify(stopped, j.plan.Blobs[len(j.plan.Blobs)-1].Object.ID, false); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled audit proceeded", e)
	}
	a.close()
	a, e = j.newAudit(ctx, b)
	must(t, e)
	defer a.close()
	if !a.proofs[blob.Object.ID].Reused || a.proofs[blob.Object.ID].Record != first.Record {
		t.Fatal("successful bounded audit lost across restart")
	}
	must(t, a.verify(ctx, blob.Object.ID, false))
	descriptorPath := s.Path("blob-" + blob.Object.ID)
	original, e := os.ReadFile(descriptorPath)
	must(t, e)
	bad := blob
	bad.Parts = append([]generation.Object(nil), blob.Parts...)
	bad.Parts[0].ID = storage.Hash([]byte("forged physical map"))
	forged, e := json.Marshal(bad)
	must(t, e)
	must(t, os.WriteFile(descriptorPath, forged, 0600))
	if e = a.verify(ctx, blob.Object.ID, false); !errors.Is(e, storage.ErrConflict) {
		t.Fatal("cached evidence accepted altered descriptor", e)
	}
	got, e := a.cache.Lookup(ctx, []generation.Object{a.keys[blob.Object.ID]}, time.Now(), 3600)
	must(t, e)
	if len(got) != 0 {
		t.Fatal("observed conflict retained evidence")
	}
	must(t, os.WriteFile(descriptorPath, original, 0600))
	must(t, a.verify(ctx, blob.Object.ID, false))
	must(t, a.invalidate(stopped, blob.Object.ID))
	got, e = a.cache.Lookup(ctx, []generation.Object{a.keys[blob.Object.ID]}, time.Now(), 3600)
	must(t, e)
	if len(got) != 0 {
		t.Fatal("cancelled request left known-invalid evidence")
	}
	must(t, a.verify(ctx, blob.Object.ID, false))
	// A missing descriptor invalidates even a valid previous payload proof.
	must(t, os.Remove(descriptorPath))
	must(t, os.Remove(s.Path("part-"+blob.Parts[0].ID)))
	if e = a.verify(ctx, blob.Object.ID, true); !storage.Missing(e) {
		t.Fatal("lost descriptor bypassed missing payload", e)
	}
	got, e = a.cache.Lookup(ctx, []generation.Object{a.keys[blob.Object.ID]}, time.Now(), 3600)
	must(t, e)
	if len(got) != 0 {
		t.Fatal("known loss retained cache evidence")
	}
	if _, e = os.Stat(descriptorPath); !os.IsNotExist(e) {
		t.Fatal("incomplete blob resealed")
	}
	// Failure during an actual recovery must never use the uploader's cache.
	if _, e = b.ReadBlob(ctx, blob.Object); !storage.Missing(e) {
		t.Fatal("restore trusted cached proof", e)
	}
	must(t, os.WriteFile(descriptorPath, original, 0600))
	ref := a.keys[blob.Object.ID]
	must(t, a.cache.Remember(ctx, map[string]readback.Record{ref.ID: {Bytes: ref.Bytes, ObservedUnix: time.Now().Add(-5 * time.Second).Unix()}}, time.Now()))
	j.Readback.MaxAgeSeconds = 1
	expired, e := j.newAudit(ctx, b)
	must(t, e)
	if e = expired.verify(ctx, blob.Object.ID, false); !storage.Missing(e) {
		t.Fatal("expired evidence hid missing payload", e)
	}
	expired.close()
	current, e := j.newAudit(ctx, b)
	must(t, e)
	ref = current.keys[blob.Object.ID]
	current.close()
	page := filepath.Join(dir, "readback-"+a.cache.Scope+"-"+ref.ID[:2]+".json")
	must(t, os.WriteFile(page, []byte("{}"), 0600))
	if _, e = j.newAudit(ctx, b); !errors.Is(e, readback.ErrInvalid) {
		t.Fatal("malformed cloud evidence ignored", e)
	}
	kept, e := os.ReadFile(page)
	must(t, e)
	if string(kept) != "{}" {
		t.Fatal("corrupt evidence overwritten")
	}
}

func TestCloudReadbackCancellationAfterSealPreservesAge(t *testing.T) {
	f := fixtureBytes(t, 128<<10)
	var gets atomic.Int64
	s := f.server(t, "webdav", 0, func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
		if r.Method == http.MethodGet && strings.HasPrefix(key, "part-") {
			gets.Add(1)
		}
		return false
	})
	ctx := t.Context()
	b := f.backend(t, s, 0)
	dir := filepath.Join(f.base, "seal-journal")
	must(t, os.Mkdir(dir, 0700))
	j, err := Open(dir, f.plan(t, s, 1, 500), f.workers[0].ID, f.authority, true)
	must(t, err)
	defer j.Close()
	j.Readback.MaxAgeSeconds = 3600
	blob := j.plan.Blobs[0]
	id := blob.Object.ID
	data, err := f.replicas[0].ReadObject(ctx, f.id, blob.Object)
	must(t, err)
	must(t, b.PutBlob(ctx, blob.Object, data))
	a, err := j.newAudit(ctx, b)
	must(t, err)
	progress, _, err := a.readParts(ctx, id, true)
	must(t, err)
	// Model an older, fully read prefix without waiting for a clock tick.
	w := a.hashWindow(id)
	progress.ObservedUnix -= 10
	progress, err = w.commit(ctx, progress)
	must(t, err)
	stopped, cancel := context.WithCancel(ctx)
	defer cancel()
	// Cancel immediately after the seal is durable, before the page write.
	// This is the actual store admission callback, not a timer.
	seals, pages := 0, 0
	must(t, a.cache.Store.SetAdmission(ctx, func(name string, _ int) (func(bool) error, error) {
		return func(committed bool) error {
			if committed {
				if name == w.name() {
					seals++
					cancel()
				} else {
					pages++
				}
			}
			return nil
		}, nil
	}))
	gets.Store(0)
	err = a.verify(stopped, id, false)
	if !errors.Is(err, context.Canceled) || seals != 1 || pages != 1 || a.verified[id] {
		t.Fatal("cancelled verification committed incorrectly", err, seals, pages)
	}
	a.close()
	reopened, err := j.newAudit(ctx, b)
	must(t, err)
	proof := reopened.proofs[id]
	if !proof.Reused || proof.ObservedUnix != progress.ObservedUnix || proof.Bytes != blob.Object.Bytes {
		t.Fatal("reopened evidence lost or refreshed")
	}
	must(t, reopened.verify(ctx, id, false))
	if gets.Load() != 0 {
		t.Fatal("verified prefix read again")
	}
	// A sealed prefix alone still cannot replace missing evidence.
	must(t, reopened.cache.Invalidate(ctx, []generation.Object{reopened.keys[id]}, time.Now()))
	reopened.close()
	must(t, os.Remove(s.Path("part-"+blob.Parts[0].ID)))
	withoutPage, err := j.newAudit(ctx, b)
	must(t, err)
	defer withoutPage.close()
	if err = withoutPage.verify(ctx, id, false); !storage.Missing(err) || gets.Load() == 0 {
		t.Fatal("sealed prefix hid missing payload", err)
	}
}

func TestInitialSealCheckpointLimits(t *testing.T) {
	for _, c := range []struct {
		parts, size, next int
		remaining         time.Duration
		want              bool
	}{
		{15, 15 << 16, 1 << 16, time.Second, false},
		{16, 16, 1, time.Second, true},
		{2, 800 << 10, 400 << 10, time.Second, true},
		{1, 1, 1 << 20, time.Second, true},
		{1, 2 << 20, 1, time.Second, true},
		{1, 1, 0, time.Second, true},
		{1, 1, 1, 250 * time.Millisecond, true},
		{1, 1, 1, 250*time.Millisecond + 1, false},
	} {
		if sealCheckpoint(c.parts, c.size, c.next, c.remaining) != c.want {
			t.Fatalf("wrong initial seal boundary: %+v", c)
		}
	}
	id := "object"
	p := hashProgress{Epoch: 1}
	fresh := cloudAudit{epochs: map[string]uint64{id: 0}}
	if !fresh.initialSeal(id, false, p) || fresh.initialSeal(id, true, p) {
		t.Fatal("incorrect initial descriptor gate")
	}
	for _, state := range []hashProgress{{Epoch: 1, DescriptorSeen: true}, {Epoch: 2}, {Epoch: 1, Sealed: true}} {
		if fresh.initialSeal(id, false, state) {
			t.Fatal("reused grouped checkpoints for a previous descriptor or window")
		}
	}
	for _, a := range []cloudAudit{{group: 1}, {independentWindow: true}, {epochs: map[string]uint64{id: 1}}} {
		if a.initialSeal(id, false, p) {
			t.Fatal("separate or invalidated evidence used grouped checkpoints")
		}
	}
}

func TestInitialSealRetriesOnlyFromDurablePrefix(t *testing.T) {
	f := fixtureBytes(t, 512<<10)
	// Reject the third GET after the second part has been checked but before
	// it has a durable prefix. A new audit must read that second part again.
	var first, second, third atomic.Int32
	var watching atomic.Bool
	var keys [3]string
	target := f.server(t, "s3", 0, func(w http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
		if watching.Load() && r.Method == http.MethodGet {
			switch key {
			case keys[0]:
				first.Add(1)
			case keys[1]:
				second.Add(1)
			case keys[2]:
				if third.Add(1) == 1 {
					w.WriteHeader(http.StatusForbidden)
					return true
				}
			}
		}
		return false
	})
	ctx := t.Context()
	backend := f.backend(t, target, 0)
	dir := filepath.Join(f.base, "seal-checkpoint")
	must(t, os.Mkdir(dir, 0700))
	j, err := Open(dir, f.plan(t, target, 1, 500), f.workers[0].ID, f.authority, true)
	must(t, err)
	defer j.Close()
	j.Readback.MaxAgeSeconds = 3600
	var blob storage.Blob
	for _, candidate := range j.plan.Blobs {
		if len(candidate.Parts) > len(blob.Parts) {
			blob = candidate
		}
	}
	if len(blob.Parts) < 4 || len(blob.Parts) > 16 {
		t.Fatal("need a short multipart object")
	}
	id := blob.Object.ID
	data, err := f.replicas[0].ReadObject(ctx, f.id, blob.Object)
	must(t, err)
	offset := 0
	for idx, part := range blob.Parts {
		if idx < len(keys) {
			keys[idx] = "part-" + part.ID
		}
		must(t, backend.PutPart(ctx, part, data[offset:offset+part.Bytes]))
		offset += part.Bytes
	}
	a, err := j.newAudit(ctx, backend)
	must(t, err)
	watching.Store(true)
	if err := a.verify(ctx, id, true); !errors.Is(err, storage.ErrDenied) {
		t.Fatal("expected an interrupted read", err)
	}
	prefix, err := a.hashWindow(id).load()
	must(t, err)
	if prefix.Next != 1 || prefix.Sealed || prefix.ObservedUnix <= 0 || len(a.proofs) != 0 {
		t.Fatal("uncommitted read became durable")
	}
	if _, err := os.Stat(target.Path("blob-" + id)); !os.IsNotExist(err) {
		t.Fatal("premature descriptor")
	}
	a.close()
	again, err := j.newAudit(ctx, backend)
	must(t, err)
	defer again.close()
	var checkpoints []int
	again.afterPart = func() error {
		next, err := again.hashWindow(id).load()
		checkpoints = append(checkpoints, next.Next)
		return err
	}
	must(t, again.verify(ctx, id, true))
	if len(checkpoints) != 2 || checkpoints[0] != 2 || checkpoints[1] != len(blob.Parts) {
		t.Fatal("wrong durable prefixes", checkpoints)
	}
	r := again.proofs[id]
	if !r.Reused || r.ObservedUnix != prefix.ObservedUnix || r.Bytes != blob.Object.Bytes {
		t.Fatal("resumed proof lost its age")
	}
	if first.Load() != 1 || second.Load() != 2 || third.Load() != 2 {
		t.Fatal("wrong range read after interruption", first.Load(), second.Load(), third.Load())
	}
	must(t, checkDescriptor(ctx, backend, blob))
}
