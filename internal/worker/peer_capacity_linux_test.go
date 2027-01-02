package worker

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// Each executor has its own enrolled runtime. The optional CLI uses exactly
// the same bootstrap as the reopened worker, with telemetry flags left off.
type capacityExecutor struct {
	bootstrap Bootstrap
	profile   string
	close     func()
}

func enrollCapacityExecutor(t *testing.T, f *fixture, index int) *capacityExecutor {
	t.Helper()
	base, err := os.MkdirTemp(f.base, "executor-")
	must(t, err)
	old := f.nodes[index]
	b := boundBootstrapFixture(t, &fixture{base: base, nodes: []*Worker{old}, owner: f.owner, ca: f.ca})
	w, closeWorker, err := b.Open(true)
	must(t, err)
	p := &capacityExecutor{bootstrap: b, profile: filepath.Join(base, "bootstrap.json"), close: closeWorker}
	t.Cleanup(func() {
		if p.close != nil {
			p.close()
		}
	})
	if index == 0 {
		// Move only A's synthetic seed before installing its first policy.
		must(t, os.Rename(filepath.Join(old.dir, "domains"), filepath.Join(w.dir, "domains")))
	}
	f.nodes[index] = w
	raw, err := json.Marshal(b)
	must(t, err)
	must(t, os.WriteFile(p.profile, raw, 0600))
	return p
}

func capacityCLI(t *testing.T) string {
	t.Helper()
	binary, selected := os.LookupEnv("OUTPOST_PEER_CAPACITY_CLI")
	want, pinned := os.LookupEnv("OUTPOST_PEER_CAPACITY_CLI_SHA256")
	if !selected && !pinned {
		return ""
	}
	if !filepath.IsAbs(binary) || !storage.ID(want) {
		t.Fatal("both the absolute peer capacity CLI and its digest are required")
	}
	info, err := os.Lstat(binary)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 128<<20 {
		t.Fatal("invalid peer capacity CLI")
	}
	raw, err := os.ReadFile(binary)
	if err != nil || storage.Hash(raw) != want {
		t.Fatal("peer capacity CLI digest mismatch")
	}
	return binary
}

func checkCapacityStatus(t *testing.T, w *Worker, job control.Job, phase string, want *diskbudget.PeakError, binary, profile string) uint64 {
	t.Helper()
	out, err := w.LocalStatus(t.Context())
	must(t, err)
	op := job.Operation
	state := out.Jobs[op]
	if out.Node != job.Executor || out.Revision != 2 || state.Phase != phase || state.Attempts == 0 ||
		state.Binding != binding(job) || binding(state.Job) != state.Binding {
		t.Fatal("capacity observation is not for the expected operation and revision")
	}
	if want != nil {
		if phase != "BLOCKED" || state.ErrorCode != "CAPACITY_BLOCKED" || len(state.Receipt) != 0 ||
			len(out.PeerCapacity) != 1 || out.PeerCapacity[op] != *want {
			t.Fatal("local status lost the blocked attempt or reported a false receipt")
		}
	} else if state.ErrorCode != "" || len(out.PeerCapacity) != 0 {
		t.Fatal("stale capacity refusal after retry")
	}
	checkJSON := func(raw []byte) {
		t.Helper()
		var wire struct {
			Status
			Capacity json.RawMessage `json:"peerCapacity"`
		}
		must(t, json.Unmarshal(raw, &wire))
		got := wire.Jobs[op]
		if wire.Node != out.Node || wire.Revision != out.Revision || got.Binding != state.Binding ||
			got.Attempts != state.Attempts || got.Phase != phase || got.ErrorCode != state.ErrorCode {
			t.Fatal("worker-status differs from the current attempt")
		}
		if want == nil {
			if len(wire.Capacity) != 0 {
				t.Fatal("worker-status still advertises a capacity block")
			}
			return
		}
		var details map[string]diskbudget.PeakError
		must(t, json.Unmarshal(wire.Capacity, &details))
		if len(details) != 1 || details[op] != *want {
			t.Fatal("worker-status changed the receiving volume's capacity numbers")
		}
	}
	raw, err := json.Marshal(out)
	must(t, err)
	checkJSON(raw)
	if binary != "" {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		raw, err := exec.CommandContext(ctx, binary, "worker-status", "--bootstrap", profile).Output()
		var envelope struct {
			Format string          `json:"format"`
			Result json.RawMessage `json:"result"`
		}
		if err != nil || json.Unmarshal(raw, &envelope) != nil || envelope.Format != "outpost-cli-1" {
			t.Fatal("failed to obtain the selected worker-status response")
		}
		checkJSON(envelope.Result)
	}
	return state.Attempts
}

func runCapacityTransfer(t *testing.T, f *fixture, executor int, job control.Job, phase string) {
	t.Helper()
	bridge, runner := f.nodes[1], f.nodes[executor]
	stopB := start(t, bridge)
	waitFor(t, 45*time.Second, func() bool {
		bridge.mu.Lock()
		defer bridge.mu.Unlock()
		return bridge.active != nil && bridge.active.cfg.Revision == job.PeerRevision
	})
	stop := start(t, runner)
	var observed JobState
	waitFor(t, 45*time.Second, func() bool {
		s, err := runner.Status(t.Context())
		must(t, err)
		observed = s.Jobs[job.Operation]
		return observed.Phase == "BLOCKED" || observed.Phase == "COMPLETE"
	})
	stop()
	stopB()
	if observed.Phase != phase {
		t.Fatalf("%s expected %s, got %s (%s)", job.Kind, phase, observed.Phase, observed.ErrorCode)
	}
	if phase == "COMPLETE" {
		var result peer.Result
		must(t, json.Unmarshal(observed.Receipt, &result))
		target, transferred := job.Peer, result.Counters.ObjectBytesSubmitted
		if job.Kind == "pull" {
			target, transferred = job.Executor, result.Counters.ObjectBytesReceived
		}
		r := result.Receipt
		if r.Operation != job.Operation || r.Generation != job.Generation || r.CatalogDigest != job.Generation ||
			r.Target != target || r.Verification == "" || transferred <= 0 {
			t.Fatal("missing peer transfer and verification receipt")
		}
	}
}

// The receiving volume is stopped. Recompute charges from the signed
// dependencies still missing and compare usable data space with its ledger.
func measuredPeerShortfall(t *testing.T, f *fixture, executor, target int, job control.Job) diskbudget.PeakError {
	t.Helper()
	ctx := t.Context()
	out, err := f.nodes[executor].LocalStatus(ctx)
	must(t, err)
	short := out.PeerCapacity[job.Operation]
	receiver := f.nodes[target]
	ledger, err := receiver.budget.Status(ctx)
	must(t, err)
	limits := ledger.Limits
	available := limits.Capacity - limits.Reserve - limits.Spool - limits.Telemetry - ledger.Used["data"]
	trust := f.domain.Trust
	r, err := receiver.openReplicaAt(filepath.Join(DomainDirectory("", trust), "replica"), trust, false)
	must(t, err)
	defer r.Close()
	donor, err := generation.Open(filepath.Join(DomainDirectory(f.nodes[0].dir, trust), "replica"), trust, false)
	must(t, err)
	defer donor.Close()
	raw, err := donor.Catalog(ctx, job.Generation)
	must(t, err)
	refs, err := generation.Dependencies(raw, trust)
	must(t, err)
	writes, err := r.EstimatePublication(ctx, raw, refs)
	must(t, err)
	var want diskbudget.Peak
	for _, n := range writes.ObjectSizes {
		want.Data += diskbudget.WriteCharge(n)
	}
	for _, n := range writes.MetadataSizes {
		want.Spool += diskbudget.WriteCharge(n)
	}
	// The catalog estimate is shared with direct ingress. Only peer
	// publication needs these three extra, separately charged atomic writes.
	// Reconstruct the v1 envelope sizes independently of the peer estimator.
	audit := [3]int{4096, 4096, len(`{"format":"outpost-publication-slot-1","pending":false}`)}
	if got := generation.PublicationJournalWrites(); got != audit {
		t.Fatalf("unexpected peer publication journal reservation %v, want %v", got, audit)
	}
	for _, n := range audit {
		want.Spool += diskbudget.WriteCharge(n)
	}
	if len(ledger.Pending) != 0 || !short.Shortfall() || short.Required != want || short.Available.Data != available ||
		available <= 0 || want.Data <= available || want.Spool <= 0 || short.Available.Spool < want.Spool || short.Shared <= 0 {
		t.Fatalf("%s has no measured data deficit, got %+v, expected %+v with %d data bytes free", job.Kind, short, want, available)
	}
	return short
}

func TestPeerCapacityShortfallSurvivesReopenAndClearsAfterRetry(t *testing.T) {
	binary := capacityCLI(t)
	f := newFixture(t)
	f.cfg.Limits.AttemptMillis = 30000
	f.cfg.Limits.CapacityBytes = 16 << 20
	f.cfg.Limits.ReserveBytes = 6 << 20
	f.cfg.Limits.SpoolBytes = 6 << 20
	f.cfg.Limits.TelemetryBytes = 1 << 20
	a, c := enrollCapacityExecutor(t, f, 0), enrollCapacityExecutor(t, f, 2)
	f.endpoint(t, nil)
	push, pull := f.jobs()
	install := func() {
		f.config(t, 0, []control.Job{push})
		f.config(t, 1, []control.Job{push, pull})
		f.config(t, 2, []control.Job{pull})
	}
	install()
	runCapacityTransfer(t, f, 0, push, "COMPLETE")
	runCapacityTransfer(t, f, 2, pull, "COMPLETE")
	next, prior := sealCapacityGeneration(t, f)
	f.cfg.Revision = 2
	for _, job := range []*control.Job{&push, &pull} {
		job.Generation, job.PeerRevision = next, 2
		job.Operation = storage.Hash([]byte("capacity-" + job.Kind))
	}
	install()
	for _, route := range []struct {
		job              control.Job
		executor, target int
		profile          *capacityExecutor
	}{{push, 0, 1, a}, {pull, 2, 2, c}} {
		job, executor, target, p := route.job, route.executor, route.target, route.profile
		// The fixed data budget is 3 MiB. Keep a real, unrelated test file
		// beside the retained copy until admission has measured a shortfall.
		dir := filepath.Join(f.nodes[target].dir, "capacity-fixture", "objects")
		must(t, os.MkdirAll(dir, 0700))
		pressure := filepath.Join(dir, "pressure")
		data := make([]byte, 2<<20)
		_, err := rand.Read(data)
		must(t, err)
		file, err := os.OpenFile(pressure, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		must(t, err)
		if _, err = file.Write(data); err == nil {
			err = file.Sync()
		}
		must(t, file.Close())
		must(t, err)
		runCapacityTransfer(t, f, executor, job, "BLOCKED")
		short := measuredPeerShortfall(t, f, executor, target, job)
		attempt := checkCapacityStatus(t, f.nodes[executor], job, "BLOCKED", &short, "", "")
		checkCapacityHistory(t, f, target, prior, f.generation)

		p.close()
		p.close = nil
		reopened, closeWorker, err := p.bootstrap.Open(false)
		must(t, err)
		f.nodes[executor], p.close = reopened, closeWorker
		if checkCapacityStatus(t, reopened, job, "BLOCKED", &short, binary, p.profile) != attempt {
			t.Fatal("reopening consumed a blocked attempt")
		}
		must(t, os.Remove(pressure))
		must(t, reopened.Retry(t.Context(), job.Operation))
		if checkCapacityStatus(t, reopened, job, "QUEUED", nil, "", "") != attempt {
			t.Fatal("queuing a retry changed the attempt count")
		}
		runCapacityTransfer(t, f, executor, job, "COMPLETE")
		if checkCapacityStatus(t, reopened, job, "COMPLETE", nil, binary, p.profile) <= attempt {
			t.Fatal("completion did not execute a new attempt")
		}
		checkCapacityHistory(t, f, target, prior, next)
	}
	if binary != "" {
		t.Log("PEER_CAPACITY_CLI_PASS push=1 pull=1 blocked=2 cleared=2")
	}
}
