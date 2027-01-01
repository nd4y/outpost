package management

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/statefile"
)

func installedObservation(t *testing.T, f *sourceScheduleFixture) sourceorder.Observation {
	t.Helper()
	v, _, err := f.r.sourceSchedule(t.Context(), f.read, &f.input, nil)
	must(t, err)
	local := v.Revision + 6
	receipt := f.sign(t, v, local, v.IssuedUnix)
	applied, _, err := f.r.sourceSchedule(t.Context(), f.fetch, nil, receipt)
	must(t, err)
	return sourceorder.Observation{
		Tenant: v.Tenant, Node: v.Node, Domain: v.Domain, Source: v.Source, Profile: v.Profile,
		OperationID: v.OperationID, Revision: v.Revision, OrderDigest: v.OrderDigest,
		LocalRevision: local, ObservedUnix: time.Now().Unix(), UpdatedUnix: applied.AppliedUnix, Enabled: true,
		Phase: "READY", NextUnix: v.IssuedUnix + v.IntervalMinutes*60,
	}
}

func signSourceStatus(t *testing.T, f *sourceScheduleFixture, o sourceorder.Observation) []byte {
	t.Helper()
	raw, err := sourceorder.SignObservation(o, f.key)
	must(t, err)
	return raw
}

func TestSourceObservationClockReplayAndLocalHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := installSourceSchedule(t, newJournalFixture(t, true), nil)
		ctx := t.Context()
		read := func(maxAge time.Duration) SourceObservationView {
			t.Helper()
			v, err := f.r.sourceObservation(ctx, f.read, nil, maxAge)
			must(t, err)
			return v
		}
		if v := read(time.Minute); v.Revision != 0 || v.OrderDigest != "" || v.Observation != nil || v.State != "NONE" {
			t.Fatal("unassigned state", v)
		}
		pending, _, err := f.r.sourceSchedule(ctx, f.read, &f.input, nil)
		must(t, err)
		if v := read(time.Minute); v.Revision != 1 || v.OrderDigest != pending.OrderDigest || v.State != "NONE" {
			t.Fatal("pending is not evidence")
		}
		if _, err = f.r.sourceObservation(ctx, f.fetch, []byte("not-yet"), time.Minute); !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
		o := installedObservation(t, f)
		original, err := f.r.store.Read("registry.json")
		must(t, err)
		first := signSourceStatus(t, f, o)
		v, err := f.r.sourceObservation(ctx, f.fetch, first, time.Minute)
		must(t, err)
		if v.State != "CURRENT" || v.Observation == nil || v.Observation.ObservedUnix != o.ObservedUnix {
			t.Fatal("first observation")
		}
		time.Sleep(60 * time.Second)
		f.reopen(t)
		if read(time.Minute).State != "CURRENT" || read(59*time.Second).State != "STALE" {
			t.Fatal("reader maxAge ignored")
		}
		time.Sleep(60 * time.Second)
		if read(time.Hour).State != "CURRENT" {
			t.Fatal("prematurely stale")
		}
		time.Sleep(time.Second)
		f.r.store.Admit = func(string, int) (func(bool) error, error) { return nil, statefile.ErrCapacity }
		stale, err := f.r.sourceObservation(ctx, f.fetch, first, time.Hour)
		must(t, err)
		if stale.State != "STALE" || stale.Observation == nil || stale.Observation.ObservedUnix != o.ObservedUnix {
			t.Fatal("replay refreshed evidence")
		}
		o.Hold, o.Enabled, o.Phase = true, false, "PAUSED"
		o.LocalRevision++
		o.UpdatedUnix = time.Now().Unix()
		o.ObservedUnix = o.UpdatedUnix
		o.LastGeneration, o.LastSequence, o.LastCompletedUnix = id("snapshot"), 4, o.ObservedUnix-1
		hold := signSourceStatus(t, f, o)
		if _, err = f.r.sourceObservation(ctx, f.fetch, hold, time.Hour); !errors.Is(err, statefile.ErrCapacity) {
			t.Fatal("ignored budget", err)
		}
		f.r.store.Admit = nil
		if read(time.Hour).State != "STALE" {
			t.Fatal("failed write replaced prior evidence")
		}
		v, err = f.r.sourceObservation(ctx, f.fetch, hold, time.Hour)
		must(t, err)
		if v.State != "CURRENT" || v.Observation == nil || !v.Observation.Hold {
			t.Fatal("missing local pause")
		}
		if _, err = f.r.sourceObservation(ctx, f.fetch, first, time.Minute); !errors.Is(err, ErrConflict) {
			t.Fatal("accepted replay", err)
		}
		time.Sleep(time.Second)
		o.ObservedUnix = time.Now().Unix()
		o.Hold = false
		for _, change := range []func(*sourceorder.Observation){
			func(p *sourceorder.Observation) { p.LocalRevision--; p.Enabled = true; p.Phase = "READY" },
			func(p *sourceorder.Observation) { p.LastGeneration = id("replacement") },
			func(p *sourceorder.Observation) { p.LastSequence-- },
			func(p *sourceorder.Observation) { p.LastCompletedUnix++ },
			func(p *sourceorder.Observation) { p.UpdatedUnix-- },
		} {
			bad := o
			change(&bad)
			if _, err = f.r.sourceObservation(ctx, f.fetch, signSourceStatus(t, f, bad), time.Minute); !errors.Is(err, ErrConflict) {
				t.Fatal("accepted regression", err)
			}
		}
		release := signSourceStatus(t, f, o)
		_, err = f.r.sourceObservation(ctx, f.fetch, release, time.Minute)
		must(t, err)
		f.reopen(t)
		last := read(time.Hour)
		exact, err := json.Marshal(last.Observation)
		must(t, err)
		if !bytes.Equal(exact, release) || last.State != "CURRENT" || last.Observation.Hold || last.Observation.Enabled {
			t.Fatal("release authorized work or replay changed bytes")
		}
		after, err := f.r.store.Read("registry.json")
		must(t, err)
		if !bytes.Equal(original, after) {
			t.Fatal("observations rewrote registry")
		}
	})
}

func TestSourceObservationBoundToActiveInstallation(t *testing.T) {
	f := installSourceSchedule(t, newFixture(t), nil)
	ctx := t.Context()
	for i, actor := range []*Enrollment{&f.source, &f.e, nil} {
		o := installedObservation(t, f)
		raw := signSourceStatus(t, f, o)
		if _, err := f.r.sourceObservation(ctx, f.fetch, raw, time.Minute); err != nil {
			t.Fatal(err)
		}
		if actor != nil {
			actor.Revision++
			signed, err := SignEnrollment(*actor, f.owner)
			must(t, err)
			_, err = f.r.ApplyEnrollment(ctx, f.p, id("new-observer"+actor.Node), "POLICY_CHANGE", signed, actor.Revision-1)
			must(t, err)
		} else {
			applyDomainDeadline(t, f.fixture, &f.cfg, time.Now().Unix()+300, "shorter-window")
		}
		f.reopen(t)
		v, err := f.r.sourceObservation(ctx, f.read, nil, time.Minute)
		must(t, err)
		if v.State != "NONE" || v.Revision != uint64(i+1) || v.Observation != nil || v.OrderDigest != "" {
			t.Fatal("old observation survived a change of authority")
		}
		if _, err = f.r.sourceObservation(ctx, f.fetch, raw, time.Minute); !errors.Is(err, ErrConflict) {
			t.Fatal("obsolete order accepted", err)
		}
		f.input.OperationID = id("next" + o.OperationID)
		f.input.ConfigurationDigest = v.ConfigurationDigest
		f.input.ExpectedRevision = v.Revision
	}
	current := installedObservation(t, f)
	v, err := f.r.sourceObservation(ctx, f.read, nil, time.Minute)
	must(t, err)
	if v.State != "NONE" || v.Revision != 4 || v.OrderDigest != current.OrderDigest {
		t.Fatal("fresh installation borrowed earlier evidence")
	}
}

func TestSourceObservationRejectsDamagedOrUnboundEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := installSourceSchedule(t, newFixture(t), nil)
		ctx := t.Context()
		o := installedObservation(t, f)
		raw := signSourceStatus(t, f, o)
		denied := func(access sourceScheduleAccess, doc []byte, expected error) {
			t.Helper()
			v, err := f.r.sourceObservation(ctx, access, doc, time.Minute)
			if !errors.Is(err, expected) || v != (SourceObservationView{}) {
				t.Fatal("unexpected observation", err)
			}
		}
		denied(f.read, raw, ErrDenied)
		denied(f.fetch, nil, ErrDenied)
		other := f.fetch
		other.principal.Actor = f.e.Node
		denied(other, raw, ErrDenied)
		forged := bytes.Replace(raw, []byte(`"blocked":false`), []byte(`"blocked":true`), 1)
		denied(f.fetch, forged, ErrDenied)
		future := o
		future.ObservedUnix++
		denied(f.fetch, signSourceStatus(t, f, future), ErrDenied)
		wrong := o
		wrong.Profile = id("different-profile")
		denied(f.fetch, signSourceStatus(t, f, wrong), ErrDenied)
		wrong = o
		wrong.OrderDigest = id("different-digest")
		denied(f.fetch, signSourceStatus(t, f, wrong), ErrConflict)
		denied(f.fetch, append(bytes.Clone(raw), '\n'), ErrInvalid)
		_, err := f.r.sourceObservation(ctx, f.fetch, raw, time.Minute)
		must(t, err)
		must(t, f.r.store.Write(sourceObservationFile(o.OrderDigest), forged))
		f.reopen(t)
		denied(f.read, nil, ErrUnavailable)
		denied(f.fetch, raw, ErrUnavailable)
		status, _, err := f.r.sourceSchedule(ctx, f.read, nil, nil)
		must(t, err)
		if status.Phase != "APPLIED" {
			t.Fatal("observation failure changed assignment")
		}
		time.Sleep(1200 * time.Second)
		denied(f.read, nil, ErrDenied)
		denied(f.fetch, raw, ErrDenied)
	})
}
