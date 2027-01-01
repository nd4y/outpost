package worker

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

func TestWorkerPeerCapacityReportExactLimits(t *testing.T) {
	job := JobState{Job: control.Job{Kind: "pull"}, Attempts: management.MaxSafeInteger}
	peak := diskbudget.PeakError{Required: diskbudget.Peak{Data: 1 << 60, Spool: 1 << 60}}
	want := management.PeerCapacity{Direction: "PULL", Attempt: management.MaxSafeInteger,
		DataBytes: "1152921504606846976", SpoolBytes: "1152921504606846976", SharedBytes: "2305843009213693952"}
	if got := peerCapacityShortfall(job, peak); got == nil || *got != want {
		t.Fatal("maximum deficits must survive without rounding")
	}
	for _, n := range []uint64{0, management.MaxSafeInteger + 1} {
		job.Attempts = n
		if peerCapacityShortfall(job, peak) != nil {
			t.Fatal("invalid attempt")
		}
	}
	job.Attempts, job.Job.Kind = 1, "push"
	peak.Required.Spool++
	if peerCapacityShortfall(job, peak) != nil {
		t.Fatal("oversized requirement")
	}
	peak = diskbudget.PeakError{Required: diskbudget.Peak{Data: 8, Spool: 5}, Available: diskbudget.Peak{Data: 9, Spool: 5}, Shared: 13}
	if peerCapacityShortfall(job, peak) != nil {
		t.Fatal("exact fit reported as a shortfall")
	}
	peak.Available.Spool--
	want = management.PeerCapacity{Direction: "PUSH", Attempt: 1, DataBytes: "0", SpoolBytes: "1", SharedBytes: "0"}
	if got := peerCapacityShortfall(job, peak); got == nil || *got != want {
		t.Fatal("spool-only shortfall changed")
	}
	peak.Available.Spool++
	peak.Shared--
	want.SpoolBytes, want.SharedBytes = "0", "1"
	if got := peerCapacityShortfall(job, peak); got == nil || *got != want {
		t.Fatal("combined shortfall lost")
	}
}

func TestWorkerPeerCapacityReportReceiverQuotaAndRetry(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	f.cfg.Limits.AttemptMillis = 30000
	f.cfg.Limits.CapacityBytes = 16 << 20
	f.cfg.Limits.ReserveBytes = 6 << 20
	f.cfg.Limits.SpoolBytes = 6 << 20
	f.cfg.Limits.TelemetryBytes = 1 << 20
	a, c := enrollCapacityExecutor(t, f, 0), enrollCapacityExecutor(t, f, 2)
	f.endpoint(t, nil)
	push, pull := f.jobs()
	f.config(t, 0, []control.Job{push})
	f.config(t, 1, []control.Job{push, pull})
	f.config(t, 2, []control.Job{pull})

	// A pushes to B. Once B has the generation, C pulls it from B.
	for _, route := range []struct {
		job                control.Job
		executor, receiver int
		profile            *capacityExecutor
		direction          string
	}{{push, 0, 1, a, "PUSH"}, {pull, 2, 2, c, "PULL"}} {
		i, job := route.executor, route.job
		dir := filepath.Join(f.nodes[route.receiver].dir, "capacity-fixture", "objects")
		must(t, os.MkdirAll(dir, 0700))
		pressure := filepath.Join(dir, "pressure")
		// Leave less than the 256 KiB seed in the receiver's 3 MiB data quota.
		data := make([]byte, (3<<20)-(128<<10))
		_, err := rand.Read(data)
		must(t, err)
		file, err := os.OpenFile(pressure, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(t, err)
		if _, err = file.Write(data); err == nil {
			err = file.Sync()
		}
		must(t, file.Close())
		must(t, err)
		runCapacityTransfer(t, f, i, job, "BLOCKED")
		measured := measuredPeerShortfall(t, f, i, route.receiver, job)
		grant := workerEnrollment(t, f, i)
		snapshot := func() management.Job {
			t.Helper()
			s, err := f.nodes[i].ManagementSnapshot(ctx, grant, job.Domain)
			must(t, err)
			if s.ConfigurationRevision != 1 || len(s.Jobs) != 1 || s.Jobs[0].Operation != job.Operation {
				t.Fatal("wrong capacity observation scope")
			}
			return s.Jobs[0]
		}
		if got := snapshot(); got.Phase != "BLOCKED" || got.PeerCapacity != nil {
			t.Fatal("reporting was not opt-in")
		}
		p := route.profile
		p.close()
		p.close = nil
		p.bootstrap.EnablePeerCapacityReport = true
		w, closeWorker, err := p.bootstrap.Open(false)
		must(t, err)
		f.nodes[i], p.close = w, closeWorker
		state, err := w.Status(ctx)
		must(t, err)
		saved := state.Jobs[job.Operation]
		want := management.PeerCapacity{Direction: route.direction, Attempt: saved.Attempts,
			DataBytes:  strconv.FormatInt(measured.Required.Data-measured.Available.Data, 10),
			SpoolBytes: "0", SharedBytes: strconv.FormatInt(max(0, measured.Required.Data+measured.Required.Spool-measured.Shared), 10)}
		signed := signedDiscoveryReport(t, f, i, "capacity-"+job.Kind)
		if signed.Format != management.PeerCapacityReportFormat || len(signed.Jobs) != 1 || signed.ConfigurationRevision != state.Revision {
			t.Fatal("missing signed capacity report")
		}
		got := signed.Jobs[0]
		if got.Operation != job.Operation || got.UpdatedUnix != saved.UpdatedUnix || got.PeerCapacity == nil ||
			*got.PeerCapacity != want || got.CompletedBytes != nil || got.TotalBytes != nil {
			t.Fatal("signed report differs from the receiving quota refusal")
		}
		raw, err := json.Marshal(got)
		must(t, err)
		for _, private := range []string{"required", "available", "binding", job.Peer, w.dir} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatal("private diagnostic leaked into job")
			}
		}
		must(t, os.Remove(pressure))
		must(t, w.Retry(ctx, job.Operation))
		if got := snapshot(); got.Phase != "QUEUED" || got.PeerCapacity != nil {
			t.Fatal("queued retry retained the earlier shortfall")
		}
		runCapacityTransfer(t, f, i, job, "COMPLETE")
		if got := snapshot(); got.Phase != "COMPLETE" || got.PeerCapacity != nil {
			t.Fatal("completed retry retained the earlier shortfall")
		}
	}
}

func TestWorkerPeerCapacityReportRequiresCurrentAttemptAndPolicy(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	w := f.nodes[0]
	w.enablePeerCapacityReport = true
	grant := workerEnrollment(t, f, 0)
	job, _ := f.jobs()
	cfg := f.config(t, 0, []control.Job{job})
	must(t, w.admit(ctx, cfg))
	now := time.Now().Unix()
	peak := &diskbudget.PeakError{Required: diskbudget.Peak{Data: 10, Spool: 4}, Available: diskbudget.Peak{Data: 9, Spool: 8}, Shared: 12}
	record := func(j control.Job, attempt uint64, updated int64, cause error) {
		t.Helper()
		must(t, w.updateObserved(ctx, func(s *Status) error {
			s.Jobs[j.Operation] = JobState{Job: j, Binding: binding(j), Phase: "BLOCKED", ErrorCode: "CAPACITY_BLOCKED", Attempts: attempt, UpdatedUnix: updated}
			return nil
		}, func(s Status) { w.recordPeerCapacity(s, j.Operation, cause) }))
	}
	check := func(label string, op string, attempt uint64) {
		t.Helper()
		got, err := w.ManagementSnapshot(ctx, grant, job.Domain)
		must(t, err)
		found := false
		for _, j := range got.Jobs {
			if j.Operation == op {
				found = true
				if j.Phase != "BLOCKED" || j.ErrorCode != "CAPACITY_BLOCKED" {
					t.Fatal(label, "diagnostic altered the stored refusal")
				}
				if attempt > 0 {
					want := management.PeerCapacity{Direction: "PUSH", Attempt: attempt, DataBytes: "1", SpoolBytes: "0", SharedBytes: "2"}
					if j.PeerCapacity == nil || *j.PeerCapacity != want {
						t.Fatal(label, "missing or altered observation")
					}
					continue
				}
			}
			if j.PeerCapacity != nil {
				t.Fatal(label, "unconfirmed capacity observation")
			}
		}
		if !found {
			t.Fatal(label, "missing job")
		}
	}

	record(job, 1, now, peer.ErrCapacity)
	check("bare 507", job.Operation, 0)
	record(job, 2, now, peak)
	check("current refusal", job.Operation, 2)
	previous, err := w.Status(ctx)
	must(t, err)
	record(job, 3, now, peer.ErrCapacity)
	check("same second, later attempt", job.Operation, 0)
	// A snapshot can race a retry even if its old diagnostic still exists.
	stale := management.Snapshot{ConfigurationRevision: cfg.Revision, Jobs: []management.Job{{
		Operation: job.Operation, Domain: job.Domain, Generation: job.Generation, Kind: "PEER",
		Phase: "BLOCKED", ErrorCode: "CAPACITY_BLOCKED", UpdatedUnix: now,
	}}}
	w.observePeerCapacity(ctx, cfg, job.Domain, previous, stale)
	if stale.Jobs[0].PeerCapacity != nil {
		t.Fatal("retry during report kept the old attempt")
	}
	record(job, 4, now, peak)
	record(job, 4, now-1, peer.ErrCapacity)
	check("changed time", job.Operation, 0)
	record(job, 5, now, peak)
	check("new measurement", job.Operation, 5)
	f.cfg.Revision++
	cfg = f.config(t, 0, []control.Job{job})
	if _, err = w.ManagementSnapshot(ctx, grant, job.Domain); !errors.Is(err, management.ErrConflict) {
		t.Fatal("cached policy presented as applied", err)
	}
	must(t, w.admit(ctx, cfg))
	check("same job, new revision", job.Operation, 0)
	wrong := job
	wrong.Generation = storage.Hash([]byte("other generation"))
	record(wrong, 6, now, peak)
	check("signed observation for changed binding", job.Operation, 0)
	record(job, 7, now, peak)
	check("current policy", job.Operation, 7)
	must(t, w.state.WithLock(ctx, func() error {
		return w.state.Write(peerCapacityName(job.Operation), []byte("{}"))
	}))
	check("damaged observation", job.Operation, 0)

	rule, _ := f.rules()
	f.cfg.Revision++
	f.cfg.Replication = []control.Replication{rule}
	cfg = f.config(t, 0, nil)
	must(t, w.admit(ctx, cfg))
	auto := rule.Job(f.domain.Trust, f.generation)
	record(auto, 1, now, peak)
	check("autonomous replication", auto.Operation, 1)
	f.cfg.Revision++
	f.cfg.Replication = nil
	cfg = f.config(t, 0, nil)
	must(t, w.admit(ctx, cfg))
	record(auto, 2, now, peak)
	check("placement without replication authority", auto.Operation, 0)
	f.cfg.Revision++
	f.domain.OfflineUntilUnix = now - 1
	cfg = f.config(t, 0, []control.Job{job})
	must(t, w.admit(ctx, cfg))
	record(job, 8, now-2, peak)
	check("expired domain despite active reporting enrollment", job.Operation, 0)
}
