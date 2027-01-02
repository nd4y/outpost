package worker

import (
	"bytes"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise the actual pull queue, receipt and registry slots. An untouched
// second job must not prevent the operator seeing the occupied first slot.
func TestWorkerPullReportsQueuedAndWithdrawnBeforeFirstAttempt(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	f.cfg.Limits.Parallel = 1
	f.endpoint(t, nil)
	w := f.nodes[0]
	first, _ := f.jobs()
	second := first
	second.Operation = storage.Hash([]byte("next-generation-operation"))
	second.Generation = storage.Hash([]byte("next-generation"))
	cfg := f.config(t, 0, []control.Job{first, second})
	v := domainJobView(t, w, cfg)
	attempt, err := w.beginJob(v, first)
	must(t, err)
	if attempt != 1 {
		t.Fatal("unexpected first attempt")
	}
	raw := workerEnrollment(t, f, 0)
	owner := f.owner.Public().(ed25519.PublicKey)
	grant, err := management.VerifyEnrollment(raw, owner)
	must(t, err)
	cert, target := f.ca.node(t)
	center, err := management.Open(management.Options{Directory: filepath.Join(f.base, "registry"), Owner: owner, Signer: cert.PrivateKey.(ed25519.PrivateKey), Initialize: true})
	must(t, err)
	defer center.Close()
	op := management.Principal{Actor: storage.Hash([]byte("supervisor")), Roles: []string{"owner"}, Scopes: []management.Scope{{Tenant: grant.Tenant, Domain: first.Domain}}}
	_, err = center.ApplyEnrollment(ctx, op, storage.Hash([]byte("worker-registration")), "INITIAL_ENROLLMENT", raw, 0)
	must(t, err)
	schedule := management.DispatchConfig{Format: management.DispatchFormat, Revision: 1, IntervalSeconds: 60, RetrySeconds: 10, AttemptSeconds: 5}
	publish := func(node *Worker, seq uint64, wanted string) int64 {
		t.Helper()
		reporter, err := node.OpenReporter(ctx, target, first.Domain, raw, seq == 1)
		must(t, err)
		defer reporter.Close()
		if seq == 1 {
			must(t, reporter.SetDispatch(ctx, schedule))
		}
		snapshot, err := node.ManagementSnapshot(ctx, raw, first.Domain)
		must(t, err)
		document, err := reporter.EnqueuePull(ctx, raw, schedule, snapshot)
		must(t, err)
		receipt, err := center.PublishReport(ctx, node.node, grant.Tenant, node.node, document)
		must(t, err)
		pending, err := reporter.PullPending(ctx, raw, schedule)
		must(t, err)
		if !bytes.Equal(document, pending) {
			t.Fatal("pending observation changed")
		}
		must(t, reporter.AcknowledgePull(ctx, raw, schedule, receipt))
		result, err := center.Report(ctx, op, grant.Tenant, node.node, first.Domain, time.Minute)
		must(t, err)
		if result.Sequence != seq || result.ConfigurationRevision != cfg.Revision || len(result.Jobs) != 2 {
			t.Fatal("report dropped a job or used the wrong revision")
		}
		found := map[string]management.Job{}
		for _, j := range result.Jobs {
			found[j.Operation] = j
		}
		if seq == 1 && found[first.Operation].Phase != "RUNNING" {
			t.Fatal("active attempt not visible")
		}
		q := found[second.Operation]
		if q.Phase != wanted || q.UpdatedUnix <= 0 || q.UpdatedUnix > result.ObservedUnix || q.CompletedBytes != nil || q.TotalBytes != nil ||
			(wanted == "WITHDRAWN") != (q.ErrorCode == "POLICY_WITHDRAWN") || wanted == "QUEUED" && q.ErrorCode != "" {
			t.Fatalf("unexpected second job: phase=%s time=%d reason=%s", q.Phase, q.UpdatedUnix, q.ErrorCode)
		}
		return q.UpdatedUnix
	}
	publish(w, 1, "QUEUED")
	v.cancel()
	// Avoid sleep-based tests across a wall-clock second.
	old := time.Now().Unix() - 25
	age := func(node *Worker) {
		t.Helper()
		must(t, node.update(ctx, func(s *Status) error {
			j := s.Jobs[second.Operation]
			j.UpdatedUnix = old
			s.Jobs[second.Operation] = j
			return nil
		}))
	}
	age(w)
	f.cfg.Revision++
	cfg = f.config(t, 0, []control.Job{first})
	must(t, w.admit(ctx, cfg))
	if publish(w, 2, "WITHDRAWN") <= old {
		t.Fatal("withdrawal not dated")
	}
	other, err := Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots})
	must(t, err)
	defer other.Close()
	age(other)
	must(t, other.admit(ctx, cfg))
	if publish(other, 3, "WITHDRAWN") != old {
		t.Fatal("unchanged withdrawal looked fresh after reopening")
	}
	f.cfg.Revision++
	cfg = f.config(t, 0, []control.Job{first, second})
	must(t, other.admit(ctx, cfg))
	if publish(other, 4, "QUEUED") <= old {
		t.Fatal("readmission reused withdrawal time")
	}
	s, err := other.Status(ctx)
	must(t, err)
	if s.Jobs[second.Operation].Attempts != 0 || len(s.Jobs[second.Operation].Receipt) != 0 {
		t.Fatal("reporting created work")
	}
}

func TestWorkerDiscoveryDatesQueuedJobsAndReinstatement(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	f.cfg.Nodes[1].Endpoint = "https://peer.invalid"
	w := f.nodes[0]
	rule, _ := f.rules()
	job := rule.Job(f.domain.Trust, f.generation)
	f.replicationConfig(t, 0, 1, rule)
	v := signedDiscoveryView(t, w)
	entries := []generation.InventoryEntry{{Generation: f.generation, Sequence: 1}}
	must(t, w.admitDiscovered(ctx, v, rule, entries))
	before, err := w.Status(ctx)
	must(t, err)
	initial := before.Jobs[job.Operation]
	if initial.UpdatedUnix < 1 || initial.Phase != "QUEUED" || initial.Attempts != 0 {
		t.Fatal("undated discovery")
	}
	old := time.Now().Unix() - 25
	age := func() {
		must(t, w.update(ctx, func(s *Status) error {
			j := s.Jobs[job.Operation]
			j.UpdatedUnix = old
			s.Jobs[job.Operation] = j
			return nil
		}))
	}
	age()
	must(t, w.admitDiscovered(ctx, v, rule, entries))
	must(t, w.admit(ctx, v.cfg))
	stable, err := w.Status(ctx)
	must(t, err)
	if stable.Jobs[job.Operation].UpdatedUnix != old {
		t.Fatal("rediscovery renewed the original observation")
	}
	v.cancel()
	must(t, w.admit(ctx, f.replicationConfig(t, 0, 2)))
	s, err := w.Status(ctx)
	must(t, err)
	if j := s.Jobs[job.Operation]; j.Phase != "WITHDRAWN" || j.UpdatedUnix <= old {
		t.Fatal("withdrawal not recorded")
	}
	age()
	_ = domainJobView(t, w, f.replicationConfig(t, 0, 3, rule))
	s, err = w.Status(ctx)
	must(t, err)
	if j := s.Jobs[job.Operation]; j.Phase != "QUEUED" || j.ErrorCode != "" || j.Attempts != 0 || j.UpdatedUnix <= old {
		t.Fatal("reinstatement not recorded")
	}
}

func TestWorkerLegacyAdmissionTimeUsesDurableObservationOnly(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	f.endpoint(t, nil)
	w := f.nodes[0]
	job, _ := f.jobs()
	cfg := f.config(t, 0, []control.Job{job})
	must(t, w.admit(ctx, cfg))
	old := time.Now().Unix() - 30
	for _, phase := range []string{"QUEUED", "WITHDRAWN", "COMPLETE", "RUNNING", "BLOCKED", "RETRY_WAIT"} {
		must(t, w.state.WithLock(ctx, func() error {
			s, err := w.load()
			if err != nil {
				return err
			}
			j := s.Jobs[job.Operation]
			j.UpdatedUnix = 0
			j.Phase = phase
			s.Jobs[job.Operation] = j
			s.UpdatedUnix = old
			return w.save(s)
		}))
		prior, err := w.state.Read("worker.json")
		must(t, err)
		s, err := w.Status(ctx)
		must(t, err)
		next, err := w.state.Read("worker.json")
		must(t, err)
		if !bytes.Equal(prior, next) {
			t.Fatal("read migrated state on disk")
		}
		want := int64(0)
		if phase == "QUEUED" || phase == "WITHDRAWN" {
			want = old
		}
		if s.Jobs[job.Operation].UpdatedUnix != want {
			t.Fatal("incorrect legacy observation", phase)
		}
		must(t, w.update(ctx, func(*Status) error { return nil }))
		after, err := w.Status(ctx)
		must(t, err)
		if after.Jobs[job.Operation].UpdatedUnix != want || after.UpdatedUnix <= old {
			t.Fatal("unrelated update renewed job time", phase)
		}
	}
}
