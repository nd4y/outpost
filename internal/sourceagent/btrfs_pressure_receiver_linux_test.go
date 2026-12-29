package sourceagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/observation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// The caller owns live writes, quota observations and disposal of the snapshot.
func exerciseBtrfsReceiverOutage(t *testing.T, ctx context.Context, f *fixture, profile capture.BtrfsProducerProfile, manifest, original []byte, during func()) []byte {
	t.Helper()
	m, err := capture.VerifyPreparedExport(manifest, profile.Trust, time.Now())
	must(t, err)
	sample := capture.PreparedFile{Name: "sample", Bytes: int64(len(original)), SHA256: storage.Hash(original)}
	if f.a != nil || f.b.Companion != nil || len(f.b.Profile.CopyTargets) != 1 || f.b.Profile.CopyTargets[0] != f.grant.Ingress ||
		m.Method != capture.BtrfsSnapshotMethod || m.Sequence != 1 || len(m.Files) != 1 || m.Files[0] != sample {
		t.Fatal("expected one initial native sample and one eligible receiver")
	}
	operation := storage.Hash(manifest)
	f.b.Format = PreparedAgentFormat
	f.b.Profile.Consistency = "filesystem"
	f.b.Local.Directory += "-native-pressure"
	f.b.Tree = profile.Staging
	f.b.Prepared = &PreparedSource{Trust: profile.Trust, ManifestFile: filepath.Join(f.base, "pressure-manifest.json"), NativeReleaseTickets: true}
	must(t, os.WriteFile(f.b.Prepared.ManifestFile, manifest, 0600))
	f.a, err = Open(ctx, f.b, true)
	must(t, err)

	var down atomic.Bool
	var files, refusals atomic.Int32
	f.registryMu.Lock()
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if !down.Load() {
			return false
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
			peer.Identity(r.TLS.PeerCertificates[0]) != f.grant.Source {
			t.Error("unexpected caller during the native receiver outage")
			http.Error(w, "wrong source", http.StatusForbidden)
			return true
		}
		refusals.Add(1)
		http.Error(w, "receiver unavailable", http.StatusServiceUnavailable)
		return true
	}
	f.registryMu.Unlock()
	defer func() {
		f.registryMu.Lock()
		f.intercept = nil
		f.registryMu.Unlock()
	}()
	failAfterFile := func(point string) error {
		if point == "source-file-durable" && files.Add(1) == 1 {
			down.Store(true)
		}
		return nil
	}
	checkView := func(s Status, released bool) {
		t.Helper()
		if s.Operation != operation || s.Receiver != f.grant.Ingress || s.Prepared == nil || s.Prepared.ProducerSequence != m.Sequence ||
			s.Prepared.SnapshotUnix != m.SnapshotUnix || s.Prepared.CompletedUnix != m.CompletedUnix || s.Milestones == nil ||
			s.Milestones.SnapshotUnix != m.SnapshotUnix || (s.Milestones.ProviderReleaseUnix != 0) != released ||
			(s.Prepared.NativeRelease != nil) != released {
			t.Fatal("source lost the original native view or its release boundary")
		}
		raw, err := os.ReadFile(filepath.Join(f.b.Local.Directory, "operations", operation, "provider", "view.json"))
		must(t, err)
		var view struct {
			Operation string
			Manifest  json.RawMessage
			Released  *bool
		}
		must(t, json.Unmarshal(raw, &view))
		if view.Operation != operation || !bytes.Equal(view.Manifest, manifest) || view.Released == nil || *view.Released != released {
			t.Fatal("durable native view changed or was released out of order")
		}
		data, err := os.ReadFile(filepath.Join(profile.Staging.Path, m.Root, sample.Name))
		must(t, err)
		if !bytes.Equal(data, original) {
			t.Fatal("retained snapshot no longer holds the original sample")
		}
	}
	tryWhileDown := func() string {
		t.Helper()
		f.a.Fault = failAfterFile
		must(t, f.a.Next(ctx))
		before := refusals.Load()
		if err := f.a.Run(ctx); !errors.Is(err, ingress.ErrUnavailable) || refusals.Load() <= before || files.Load() != 1 {
			t.Fatal("expected authenticated receiver refusal after one durable file", err)
		}
		s, err := f.a.Status(ctx)
		must(t, err)
		checkView(s, false)
		if s.Phase != "ACTIVE" || s.Pending == nil || s.Pending.Action != "RESUME" || s.Sequence != 0 || s.Generation != "" ||
			s.Job == nil || s.Job.CompletedFiles != 1 || !storage.ID(s.Job.Plan) || s.Job.Generation != "" || s.Job.Receipt != nil ||
			len(s.Job.Copies) != 0 || s.Job.StagedRelease != "" || len(s.Milestones.Replicas) != 0 {
			t.Fatal("source did not retain the single uncommitted capture")
		}
		if raw, err := f.a.Checkpoint(ctx); !errors.Is(err, capture.ErrCopies) || len(raw) != 0 {
			t.Fatal("unavailable receiver yielded an unexpected checkpoint result", err)
		}
		if raw, err := NativeReleaseTicket(ctx, f.b, operation); !errors.Is(err, observation.ErrPending) || len(raw) != 0 {
			t.Fatal("unavailable receiver yielded an unexpected release result", err)
		}
		target, err := f.replica.Status(ctx)
		must(t, err)
		if target.LatestComplete != "" || len(target.Complete) != 0 || len(target.Receiving) != 0 || len(target.Corrupt) != 0 {
			t.Fatal("receiver admitted the catalog during the outage")
		}
		budget, err := f.a.budget.Status(ctx)
		must(t, err)
		var used int64
		for _, size := range budget.Used {
			used += size
		}
		for _, pending := range budget.Pending {
			used += pending.Bytes
		}
		if budget.Limits != f.b.Limits || used > budget.Limits.Capacity-budget.Limits.Reserve {
			t.Fatal("unavailable receiver exhausted the local source reserve")
		}
		return s.Job.Plan
	}
	plan := tryWhileDown()
	cache := filepath.Join(f.b.Local.Directory, "cache")
	saved, size := unavailableCacheSnapshot(t, cache)
	if len(saved) == 0 || size <= 0 || size > f.b.Limits.Spool {
		t.Fatal("initial native cache was absent or exceeded the spool limit")
	}
	during()
	f.reopen(t)
	if tryWhileDown() != plan {
		t.Fatal("retry replaced the frozen capture plan")
	}
	if current, n := unavailableCacheSnapshot(t, cache); n != size || !maps.Equal(current, saved) {
		t.Fatal("retry changed the active source cache")
	}

	down.Store(false)
	must(t, f.a.Run(ctx))
	s, err := f.a.Status(ctx)
	must(t, err)
	checkView(s, true)
	raw, err := f.a.Checkpoint(ctx)
	must(t, err)
	cp, err := capture.VerifyCheckpoint(raw, f.grant.Trust)
	must(t, err)
	if files.Load() != 1 || s.Phase != "COMPLETE" || s.Sequence != 1 || s.Pending != nil ||
		cp.Sequence != s.Sequence || cp.Operation != operation || cp.Generation != s.Generation ||
		len(cp.Copies) != 1 || cp.Copies[0].Target != f.grant.Ingress {
		t.Fatal("returning receiver did not complete the exact retained capture")
	}
	must(t, f.replica.VerifyComplete(ctx, cp.Generation))
	target, err := f.replica.Status(ctx)
	must(t, err)
	if target.LatestComplete != cp.Generation || len(target.Complete) != 1 || len(target.Receiving) != 0 || len(target.Corrupt) != 0 {
		t.Fatal("receiver did not retain exactly one complete generation")
	}
	must(t, f.a.Close())
	f.a = nil
	down.Store(true)
	before := refusals.Load()
	ticket, err := NativeReleaseTicket(ctx, f.b, operation)
	must(t, err)
	proof, err := capture.VerifyNativeRelease(ticket, manifest, profile.Trust, f.grant.Trust, time.Now())
	must(t, err)
	if proof.Policy != "complete-copy" || proof.Operation != cp.Operation || proof.Generation != cp.Generation ||
		proof.Sequence != cp.Sequence || proof.Snapshot != m.SnapshotID || s.Prepared.NativeRelease.TicketSHA256 != storage.Hash(ticket) ||
		s.Milestones.ProviderReleaseUnix < m.SnapshotUnix || s.Milestones.ProviderReleaseUnix > proof.IssuedUnix {
		t.Fatal("native release did not match the retained snapshot and checkpoint")
	}

	owner := f.owner
	owner.SigningKey = nil
	output := filepath.Join(f.base, "pressure-recovered")
	receipt, err := generation.RecoverMaterialized(ctx, f.replicaPath, cp.Generation, f.grant.Trust, owner, generation.RecoverySelection{}, output)
	must(t, err)
	actual, err := os.ReadFile(filepath.Join(output, sample.Name))
	must(t, err)
	if refusals.Load() != before || !receipt.CheckpointMatch || receipt.Generation != cp.Generation || receipt.Sequence != cp.Sequence ||
		receipt.Restored.Files != 1 || receipt.Restored.Bytes != sample.Bytes || !bytes.Equal(actual, original) {
		t.Fatal("independent replica recovery did not reproduce the original sample")
	}
	return ticket
}
