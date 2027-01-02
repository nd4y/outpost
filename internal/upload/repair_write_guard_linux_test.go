package upload

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueueRepairWriteGuardAtEachRemoteWrite(t *testing.T) {
	f := fixtureBytes(t, 128<<10)
	var puts, probes, claims, payloads atomic.Int64
	target := f.server(t, "webdav", 0, func(_ http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
		if r.Method == http.MethodPut {
			puts.Add(1)
			switch {
			case strings.HasPrefix(key, "probe-"):
				probes.Add(1)
			case strings.HasPrefix(key, "claim-"):
				claims.Add(1)
			case strings.HasPrefix(key, "part-"):
				payloads.Add(1)
			}
		}
		return false
	})
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	grant, err := SignDelegation(Delegation{
		Format: DelegationFormat, Trust: f.authority.Generation, Epoch: 1, Profile: profile(target),
		AllowedClasses: []string{"trusted"}, Workers: f.workers[:1], AllowMissingRepair: true,
		StartMillis: time.Now().Add(-time.Second).UnixMilli(), ExpiresUnix: f.expiresUnix(), SlotMillis: 30000,
	}, f.planner)
	must(t, err)
	source := f.replicas[0]
	raw, err := BuildDerived(ctx, source, f.id, grant, f.authority)
	must(t, err)
	original, err := Verify(raw, f.authority)
	must(t, err)
	limits := queueLimits()
	limits.AttemptMillis = 30000
	q, _ := queueFor(t, f, limits)
	run := func() error { return q.Run(ctx, source, f.resolve(t, target), f.keys[0]) }
	q.BeforeRepairWrite = func(context.Context) error { return ErrDenied }
	must(t, q.Enqueue(ctx, source, raw))
	must(t, run()) // Ordinary uploads never consult the repair guard.

	part := original.Blobs[0].Parts[0]
	path := target.Path("part-" + part.ID)
	healthy, err := os.ReadFile(path)
	must(t, err)
	must(t, os.Remove(path))
	repair, err := DeriveMissingRepair(raw, f.authority, MissingRepair{Part: part.ID, ObservedUnix: time.Now().Unix()})
	must(t, err)
	op := planOperation(t, repair, f.authority)
	must(t, q.Enqueue(ctx, source, repair))
	state, err := q.Status(ctx)
	must(t, err)
	journal, err := q.journal(state.Jobs[op], false)
	must(t, err)
	defer journal.Close()

	for denyAt, stage := range []string{"first probe", "second probe", "claim", "payload"} {
		if denyAt > 0 {
			must(t, q.Retry(ctx, op))
		}
		var calls atomic.Int64
		q.BeforeRepairWrite = func(active context.Context) error {
			if _, ok := active.Deadline(); !ok || active.Err() != nil {
				return ErrConflict
			}
			// Policy checks can consult durable state outside its edit locks.
			check, stop := context.WithTimeout(active, 2*time.Second)
			defer stop()
			if _, err := q.Status(check); err != nil {
				return ErrConflict
			}
			if _, err := journal.Status(check); err != nil {
				return ErrConflict
			}
			if calls.Add(1) >= int64(denyAt+1) {
				return ErrDenied
			}
			return nil
		}
		before, probeBefore, claimBefore, partBefore := puts.Load(), probes.Load(), claims.Load(), payloads.Load()
		if err := run(); !errors.Is(err, ErrBlocked) {
			t.Fatalf("refusal before %s did not block the queue: %v", stage, err)
		}
		state, err := q.Status(ctx)
		must(t, err)
		job := state.Jobs[op]
		if calls.Load() != int64(denyAt+1) || job.Phase != "BLOCKED" || job.ErrorCode != "AUTH" || job.Receipt != nil {
			t.Fatalf("refusal before %s did not preserve the authorization failure", stage)
		}
		if puts.Load()-before != int64(denyAt) || probes.Load()-probeBefore != min(int64(denyAt), 2) ||
			(claims.Load() > claimBefore) != (denyAt >= 3) || payloads.Load() != partBefore {
			t.Fatalf("unexpected writes at %s: probes %d, claims %d, payloads %d", stage,
				probes.Load()-probeBefore, claims.Load()-claimBefore, payloads.Load()-partBefore)
		}
		progress, err := journal.Status(ctx)
		must(t, err)
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || progress.Receipt != nil || progress.Parts[part.ID].Complete {
			t.Fatalf("refusal before %s published a part or recorded success", stage)
		}
	}

	q.BeforeRepairWrite = nil
	must(t, q.Retry(ctx, op))
	must(t, run())
	state, err = q.Status(ctx)
	must(t, err)
	got, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(got, healthy) || state.Jobs[op].Phase != "COMPLETE" || state.Jobs[op].Receipt == nil {
		t.Fatal("explicit retry did not restore the original part")
	}
}
