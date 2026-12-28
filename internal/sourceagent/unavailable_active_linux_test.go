package sourceagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestSourceActiveCaptureSurvivesAllReceiversUnavailable(t *testing.T) {
	exerciseActiveCaptureOutage(t, newFixture(t), nil)
}

func TestPreparedSourceActiveCaptureSurvivesAllReceiversUnavailable(t *testing.T) {
	f, key, manifest, _ := preparedSourceFixture(t)
	// Each signed pointer names a new immutable producer-owned directory.
	publish := func(root string, data []byte) []byte {
		t.Helper()
		dir := filepath.Join(f.tree, root)
		must(t, os.Mkdir(dir, 0700))
		must(t, os.WriteFile(filepath.Join(dir, "private.bin"), data, 0600))
		manifest.Sequence++
		manifest.SnapshotUnix += 10
		manifest.CompletedUnix += 10
		manifest.Root = root
		manifest.Files = []capture.PreparedFile{{Name: "private.bin", Bytes: int64(len(data)), SHA256: storage.Hash(data)}}
		raw, err := capture.SignPreparedExport(manifest, f.b.Prepared.Trust, key, time.Now())
		must(t, err)
		must(t, os.WriteFile(f.b.Prepared.ManifestFile, raw, 0600))
		return raw
	}
	exerciseActiveCaptureOutage(t, f, publish)
}

func exerciseActiveCaptureOutage(t *testing.T, f *fixture, publish func(string, []byte) []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	if f.b.Companion != nil || len(f.b.Profile.CopyTargets) != 1 || f.b.Profile.CopyTargets[0] != f.grant.Ingress {
		t.Fatal("expected one eligible, authenticated receiver")
	}
	must(t, f.a.Next(ctx))
	must(t, f.a.Run(ctx))
	prior, err := f.a.Status(ctx)
	must(t, err)
	checkpoint, err := f.a.Checkpoint(ctx)
	must(t, err)
	if prior.Phase != "COMPLETE" || prior.Sequence != 1 {
		t.Fatal("old source generation did not complete", prior)
	}
	replica, err := generation.Open(f.replicaPath, f.grant.Trust, false)
	must(t, err)
	defer replica.Close()

	input := filepath.Join(f.tree, "private.bin")
	if publish != nil {
		input = filepath.Join(f.tree, "export-1", "private.bin")
	}
	old, err := os.ReadFile(input)
	must(t, err)
	changed := bytes.Repeat([]byte("new bytes held through the active capture outage"), 8192)
	var frozen, pointer []byte
	if publish != nil {
		frozen = publish("export-2", changed)
		pointer = frozen
	} else {
		must(t, os.WriteFile(input, changed, 0640))
	}
	must(t, f.a.Next(ctx))
	preparing, err := f.a.Status(ctx)
	must(t, err)
	if preparing.Phase != "PREPARING" || preparing.Operation == prior.Operation || preparing.Receiver != f.grant.Ingress {
		t.Fatal("new exact operation was not prepared while its receiver was healthy", preparing)
	}
	volume, err := os.Stat(f.b.Local.Volume.Root)
	must(t, err)
	operations := filepath.Join(f.b.Local.Directory, "operations")
	initialOps, err := os.ReadDir(operations)
	must(t, err)
	operation := filepath.Join(operations, preparing.Operation)
	view, err := os.Stat(filepath.Join(operation, "provider"))
	must(t, err)
	checkPrepared := func(s Status, released bool) {
		t.Helper()
		if publish == nil {
			return
		}
		m, err := capture.VerifyPreparedExport(frozen, f.b.Prepared.Trust, time.Now())
		must(t, err)
		if s.Operation != storage.Hash(frozen) || s.Prepared == nil || s.Prepared.ProducerSequence != m.Sequence ||
			s.Prepared.SnapshotUnix != m.SnapshotUnix || s.Prepared.CompletedUnix != m.CompletedUnix ||
			s.Milestones == nil || s.Milestones.SnapshotUnix != m.SnapshotUnix || (s.Milestones.ProviderReleaseUnix != 0) != released {
			t.Fatal("prepared capture changed the frozen export or its release time")
		}
		current, err := os.ReadFile(f.b.Prepared.ManifestFile)
		must(t, err)
		if !bytes.Equal(current, pointer) {
			t.Fatal("consumer rewrote the producer pointer")
		}
		if !bytes.Equal(pointer, frozen) {
			_, err := os.Stat(filepath.Join(f.b.Local.Directory, "prepared-views", storage.Hash(pointer)+".json"))
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatal("retry admitted the newer producer export", err)
			}
		}
		// Check the durable provider record as well as the optional release observation.
		raw, err := os.ReadFile(filepath.Join(operation, "provider", "view.json"))
		must(t, err)
		var saved struct {
			Operation string
			Manifest  json.RawMessage
			Released  *bool
		}
		must(t, json.Unmarshal(raw, &saved))
		if saved.Operation != s.Operation || !bytes.Equal(saved.Manifest, frozen) || saved.Released == nil || *saved.Released != released {
			t.Fatal("provider changed or released the wrong prepared view")
		}
	}

	var down atomic.Bool
	var fileReceipts, refusals atomic.Int32
	f.registryMu.Lock()
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if !down.Load() {
			return false
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
			peer.Identity(r.TLS.PeerCertificates[0]) != f.grant.Source {
			t.Error("outage fixture received a request outside the authenticated source scope")
			http.Error(w, "wrong source", http.StatusForbidden)
			return true
		}
		refusals.Add(1)
		http.Error(w, "all eligible ingress unavailable", http.StatusServiceUnavailable)
		return true
	}
	f.registryMu.Unlock()
	failAfterFile := func(point string) error {
		if point == "source-file-durable" && fileReceipts.Add(1) == 1 {
			down.Store(true)
		}
		return nil
	}
	f.a.Fault = failAfterFile

	failRun := func() {
		t.Helper()
		before := refusals.Load()
		if err := f.a.Run(ctx); !errors.Is(err, ingress.ErrUnavailable) || refusals.Load() <= before {
			t.Fatal("active capture did not reach an actual authenticated refusal", err)
		}
	}
	var peakCharged int64
	verifyPending := func() Status {
		t.Helper()
		s, err := f.a.Status(ctx)
		must(t, err)
		saved, err := f.a.Checkpoint(ctx)
		must(t, err)
		if s.Phase != "ACTIVE" || s.Operation != preparing.Operation || s.Receiver != preparing.Receiver ||
			s.Sequence != prior.Sequence || s.Generation != prior.Generation || !bytes.Equal(saved, checkpoint) ||
			s.Pending == nil || s.Pending.Action != "RESUME" || s.Job == nil || s.Job.CompletedFiles != 1 ||
			s.Job.Generation != "" || s.Job.Receipt != nil || len(s.Job.Copies) != 0 || s.Job.StagedRelease != "" ||
			s.Milestones == nil || s.Milestones.ProviderReleaseUnix != 0 {
			t.Fatal("failed active capture changed the head or advertised completion", s)
		}
		checkPrepared(s, false)
		currentVolume, err := os.Stat(f.b.Local.Volume.Root)
		must(t, err)
		currentView, err := os.Stat(filepath.Join(operation, "provider"))
		must(t, err)
		if !os.SameFile(volume, currentVolume) || !os.SameFile(view, currentView) {
			t.Fatal("retry moved the admitted volume or replaced the original provider view")
		}
		currentOps, err := os.ReadDir(operations)
		must(t, err)
		if len(currentOps) != len(initialOps) {
			t.Fatal("retry admitted an extra source operation")
		}
		for i, entry := range currentOps {
			if entry.Name() != initialOps[i].Name() {
				t.Fatal("retry replaced an existing source operation")
			}
		}
		target, err := replica.Status(ctx)
		must(t, err)
		if target.LatestComplete != prior.Generation || len(target.Complete) != 1 || len(target.Receiving) != 0 {
			t.Fatal("receiver advanced or admitted a catalog while unavailable", target)
		}
		budget, err := f.a.budget.Status(ctx)
		must(t, err)
		var charged int64
		for _, size := range budget.Used {
			charged += size
		}
		for _, held := range budget.Pending {
			charged += held.Bytes
		}
		peakCharged = max(peakCharged, charged)
		if budget.Limits != f.b.Limits || charged > budget.Limits.Capacity-budget.Limits.Reserve {
			t.Fatal("retry exceeded its admitted source budget", charged, budget.Limits)
		}
		return s
	}

	failRun()
	if fileReceipts.Load() != 1 {
		t.Fatal("outage did not follow the actual durable file receipt", fileReceipts.Load())
	}
	pending := verifyPending()
	cache := filepath.Join(f.b.Local.Directory, "cache")
	cacheFiles, cacheBytes := unavailableCacheSnapshot(t, cache)
	const cacheLimit = 2 << 20
	if len(cacheFiles) == 0 || cacheBytes > cacheLimit {
		t.Fatal("active fixture exceeds its logical cache bound", cacheBytes)
	}

	var nextSequence uint64
	if publish != nil {
		third := bytes.Clone(changed)
		third[0] ^= 1
		pointer = publish("export-3", third)
		next, err := capture.VerifyPreparedExport(pointer, f.b.Prepared.Trust, time.Now())
		must(t, err)
		if next.Sequence != pending.Prepared.ProducerSequence+1 || next.SnapshotUnix <= pending.Prepared.SnapshotUnix {
			t.Fatal("expected a newer signed producer export during the outage")
		}
		nextSequence = next.Sequence
	}
	for range 2 {
		f.reopen(t)
		f.a.Fault = failAfterFile
		must(t, f.a.Next(ctx))
		failRun()
		s := verifyPending()
		if s.Job.Plan != pending.Job.Plan || s.Milestones.SnapshotUnix != pending.Milestones.SnapshotUnix {
			t.Fatal("retry admitted a different plan or snapshot", s)
		}
		currentFiles, size := unavailableCacheSnapshot(t, cache)
		if size != cacheBytes || !reflect.DeepEqual(currentFiles, cacheFiles) {
			t.Fatal("unavailable receiver grew or changed the active cache", size, cacheBytes)
		}
	}

	owner := f.owner
	owner.SigningKey = nil
	restore := func(label, id string, want []byte) {
		t.Helper()
		output := filepath.Join(f.base, label)
		_, err := generation.RecoverMaterialized(ctx, f.replicaPath, id, f.grant.Trust, owner, generation.RecoverySelection{}, output)
		must(t, err)
		actual, err := os.ReadFile(filepath.Join(output, "private.bin"))
		must(t, err)
		if !bytes.Equal(actual, want) {
			t.Fatal("independently restored bytes differ", label)
		}
	}
	beforeRestore := refusals.Load()
	restore("old-while-active-receiver-unavailable", prior.Generation, old)
	if refusals.Load() != beforeRestore {
		t.Fatal("immutable recovery contacted unavailable ingress")
	}

	down.Store(false)
	must(t, f.a.Run(ctx))
	completed, err := f.a.Status(ctx)
	must(t, err)
	raw, err := f.a.Checkpoint(ctx)
	must(t, err)
	receipts, err := capture.VerifyCheckpoint(raw, f.grant.Trust)
	must(t, err)
	if completed.Phase != "COMPLETE" || completed.Sequence != 2 || completed.Operation != preparing.Operation ||
		completed.Generation == prior.Generation || completed.Receiver != preparing.Receiver ||
		receipts.Sequence != 2 || receipts.Operation != completed.Operation || receipts.Generation != completed.Generation || len(receipts.Copies) != 1 ||
		receipts.Copies[0].Target != preparing.Receiver {
		t.Fatal("returning receiver did not finish the same operation exactly once", completed)
	}
	checkPrepared(completed, true)
	must(t, f.a.Run(ctx))
	if fileReceipts.Load() != 1 {
		t.Fatal("retry replaced the durable file receipt", fileReceipts.Load())
	}
	target, err := replica.Status(ctx)
	must(t, err)
	if target.LatestComplete != completed.Generation || len(target.Complete) != 2 || len(target.Receiving) != 0 {
		t.Fatal("additional resume displaced protected history or published a duplicate", target)
	}
	must(t, f.a.Close())
	f.a = nil
	must(t, os.Rename(f.tree, filepath.Join(f.base, "source-offline")))
	down.Store(true)
	beforeRestore = refusals.Load()
	restore("old-after-active-receiver-return", prior.Generation, old)
	restore("new-after-active-receiver-return", completed.Generation, changed)
	if refusals.Load() != beforeRestore {
		t.Fatal("retained recovery depended on the source or ingress")
	}
	if publish != nil {
		t.Logf("PREPARED_ACTIVE_INGRESS_OUTAGE receivers=1 refusedRequests=%d attempts=3 cacheBytes=%d sampledChargeBytes=%d durableFileReceipts=1 completeCopiesWhileUnavailable=0 preservedRestores=3 generationSequence=%d frozenProducerSequence=%d currentProducerSequence=%d",
			refusals.Load(), cacheBytes, peakCharged, completed.Sequence, completed.Prepared.ProducerSequence, nextSequence)
	} else {
		t.Logf("ACTIVE_INGRESS_OUTAGE receivers=1 refusedRequests=%d attempts=3 cacheBytes=%d sampledChargeBytes=%d durableFileReceipts=1 completeCopiesWhileUnavailable=0 preservedRestores=3",
			refusals.Load(), cacheBytes, peakCharged)
	}
}
