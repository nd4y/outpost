package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

// Use a signed policy and delegation, with distinct parts of a real sealed
// generation. Only the scheduled observations and job phases are synthetic.
func repairRaceFixture(t *testing.T) (*fixture, *view, control.Job, control.Job, control.Job) {
	t.Helper()
	f, _ := domainUploadFixture(t)
	w := f.nodes[0]
	var grant upload.Delegation
	must(t, json.Unmarshal(f.cfg.Uploads[0], &grant))
	pub, planner := key(t)
	f.domain.Planner = pub
	f.domain.ExternalAuditGenerations = 2
	f.domain.ExternalRepairMissing = true
	f.domain.ExternalRepairGenerations = 2
	grant.AllowMissingRepair = true
	raw, err := upload.SignDelegation(grant, planner)
	must(t, err)
	f.cfg.Uploads = []json.RawMessage{raw}
	v := domainJobView(t, w, f.config(t, 0, nil))
	replica, err := generation.Open(filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
	must(t, err)
	t.Cleanup(func() { must(t, replica.Close()) })
	v.domains = map[string]*domainState{f.domain.Trust.Domain: {replica: replica}}
	authority := upload.Authority{Generation: f.domain.Trust, Planner: pub}
	plan, err := upload.BuildDerived(t.Context(), replica, f.generation, raw, authority)
	must(t, err)
	verified, err := upload.Verify(plan, authority)
	must(t, err)
	tasks, err := verified.Tasks()
	must(t, err)
	if len(tasks) < 2 || tasks[0].Part.ID == tasks[1].Part.ID {
		t.Fatal("expected two distinct parts")
	}
	original := control.UploadJob(raw, grant, f.generation, w.node)
	observed := time.Now().Unix()
	job := func(i int) control.Job {
		return control.UploadRepairJob(raw, grant, f.generation, w.node, upload.MissingRepair{Part: tasks[i].Part.ID, ObservedUnix: observed})
	}
	return f, v, original, job(0), job(1)
}

func TestWorkerExternalRepairStaleViewStopsAdmissionAndStart(t *testing.T) {
	f, v, original, first, second := repairRaceFixture(t)
	w, ctx := f.nodes[0], t.Context()
	must(t, w.update(ctx, func(s *Status) error {
		s.Jobs[original.Operation] = JobState{Job: original, Binding: binding(original), Phase: "COMPLETE", Attempts: 1, UpdatedUnix: first.MissingRepair.ObservedUnix - 1}
		return nil
	}))
	calls := 0
	action := func(ctx context.Context) error {
		calls++
		return ctx.Err()
	}
	must(t, w.withCurrentRepair(ctx, v, first, action))
	if calls != 1 {
		t.Fatal("current signed policy did not reach the protected action")
	}
	status, err := w.Status(ctx)
	must(t, err)
	w.admitExternalRepair(v, status, original, *first.MissingRepair)
	status, err = w.Status(ctx)
	must(t, err)
	if got := status.Jobs[first.Operation]; got.Phase != "QUEUED" || got.Attempts != 0 || len(status.Jobs) != 2 {
		t.Fatal("first repair did not reach durable admission", got)
	}
	before, err := w.state.Read("worker.json")
	must(t, err)

	// Accept has replaced the cache, but the next worker poll has not yet
	// replaced v. This generation still fits both windows. The revision
	// check alone must prevent work using the old snapshot.
	f.domain.ExternalRepairGenerations = 1
	f.cfg.Revision++
	current := f.config(t, 0, nil)
	if v.ctx.Err() != nil || !v.cfg.DomainActive(first.Domain, time.Now()) {
		t.Fatal("old view unexpectedly expired")
	}
	if err := w.withCurrentRepair(ctx, v, first, action); !errors.Is(err, control.ErrInactive) || calls != 1 {
		t.Fatal("stale policy reached the protected action", err, calls)
	}
	w.admitExternalRepair(v, status, original, *second.MissingRepair)
	if attempt, err := w.beginJob(v, first); attempt != 0 || !errors.Is(err, control.ErrInactive) {
		t.Fatal("stale policy started a queued repair", attempt, err)
	}
	after, err := w.state.Read("worker.json")
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("stale policy changed the queue or counted an attempt")
	}
	// A running repair can outlive a policy change while waiting for its
	// upload slot. Check the write guard without contacting a target.
	fresh := domainJobView(t, w, current)
	fresh.domains = v.domains
	attempt, err := w.beginJob(fresh, first)
	must(t, err)
	if attempt != 1 {
		t.Fatal("current view lost the original queued repair")
	}
	round, stop := context.WithCancel(ctx)
	defer stop()
	guard := w.repairWriteGuard(fresh, first, stop)
	must(t, guard(round))
	f.cfg.Revision++
	f.domain.ExternalRepairGenerations = 0
	f.domain.ExternalRepairMissing = false
	f.config(t, 0, nil)
	if err := w.checkRepairWrite(ctx, fresh, first); !errors.Is(err, control.ErrInactive) {
		t.Fatal("policy change did not stop a running repair before a target write", err)
	}
	if err := guard(round); err != context.Canceled || round.Err() != context.Canceled {
		t.Fatal("a stale authorization must cancel the attempt without blocking the nested queue", err)
	}
}

func TestWorkerExternalRepairUnknownWindowPreservesQueue(t *testing.T) {
	f, v, _, blocked, retry := repairRaceFixture(t)
	ctx, w := t.Context(), f.nodes[0]
	now := time.Now()
	must(t, w.update(ctx, func(s *Status) error {
		s.Jobs[blocked.Operation] = JobState{Job: blocked, Binding: binding(blocked), Phase: "BLOCKED", Attempts: 2, UpdatedUnix: now.Unix(), ErrorCode: "TARGET_INTEGRITY"}
		s.Jobs[retry.Operation] = JobState{Job: retry, Binding: binding(retry), Phase: "RETRY_WAIT", Attempts: 3, UpdatedUnix: now.Unix(), NextMillis: now.Add(time.Minute).UnixMilli(), ErrorCode: "RETRY_REQUIRED"}
		return nil
	}))
	before, err := w.Status(ctx)
	must(t, err)
	reopened, err := Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots})
	must(t, err)
	defer reopened.Close()
	for _, windows := range []map[string][]string{
		{}, // A failed inventory read does not prove a withdrawal.
		{blocked.Domain: {blocked.Generation}},
	} {
		must(t, reopened.admitWithWindows(ctx, v.cfg, windows))
		status, err := reopened.Status(ctx)
		must(t, err)
		if !reflect.DeepEqual(before.Jobs, status.Jobs) {
			t.Fatal("unavailable or restored inventory changed a block or retry deadline")
		}
	}
	must(t, reopened.admitWithWindows(ctx, v.cfg, map[string][]string{blocked.Domain: nil}))
	after, err := reopened.Status(ctx)
	must(t, err)
	for op, old := range before.Jobs {
		got := after.Jobs[op]
		if got.Phase != "WITHDRAWN" || got.ErrorCode != "POLICY_WITHDRAWN" || got.NextMillis != 0 || got.Binding != old.Binding || got.Attempts != old.Attempts {
			t.Fatal("confirmed empty window did not withdraw the exact job", got)
		}
	}
	must(t, reopened.admitWithWindows(ctx, v.cfg, map[string][]string{}))
	unknown, err := reopened.Status(ctx)
	must(t, err)
	if !reflect.DeepEqual(after.Jobs, unknown.Jobs) {
		t.Fatal("missing inventory revived a withdrawn repair")
	}
}

func TestWorkerExternalRepairSupersededObservation(t *testing.T) {
	id := func(value string) string { return storage.Hash([]byte(value)) }
	const observed int64 = 100
	repair := func(generation, delegation, part string, at int64) control.Job {
		missing := upload.MissingRepair{Part: id(part), ObservedUnix: at}
		return control.Job{Operation: upload.RepairOperation(id(delegation), id(generation), missing), Kind: "upload", Generation: id(generation), Delegation: id(delegation), MissingRepair: &missing}
	}
	job := repair("generation", "grant", "part", observed)
	prior := repair("generation", "grant", "part", observed-5)
	for _, tc := range []struct {
		name    string
		job     control.Job
		phase   string
		updated int64
		want    bool
	}{
		{"queued", prior, "QUEUED", observed - 3, true},
		{"in flight", prior, "RUNNING", observed - 3, true},
		{"retry pending", prior, "RETRY_WAIT", observed - 3, true},
		{"manual intervention", prior, "BLOCKED", observed - 3, true},
		{"withdrawn", prior, "WITHDRAWN", observed + 1, false},
		{"new loss", prior, "COMPLETE", observed - 1, false},
		{"same second", prior, "COMPLETE", observed, true},
		{"finished after audit", prior, "COMPLETE", observed + 1, true},
		{"same operation", job, "QUEUED", observed, false},
		{"different part", repair("generation", "grant", "other", observed-5), "RUNNING", observed, false},
		{"different generation", repair("other", "grant", "part", observed-5), "COMPLETE", observed, false},
		{"different delegation", repair("generation", "other", "part", observed-5), "BLOCKED", observed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := Status{Jobs: map[string]JobState{tc.job.Operation: {Job: tc.job, Phase: tc.phase, UpdatedUnix: tc.updated}}}
			if got := supersededExternalRepair(status, job); got != tc.want {
				t.Fatalf("superseded=%t, want %t", got, tc.want)
			}
		})
	}
}
