package worker

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

func samplePublication(node string) publicationSample {
	return publicationSample{Node: node, Domain: storage.Hash([]byte("d")), Repository: storage.Hash([]byte("r")), Epoch: 1,
		Generation: storage.Hash([]byte("g")), Sequence: 4, PublishedUnix: time.Now().Add(-time.Minute).Unix()}
}

func TestLocalPublicationKeepsFirstObservationAndTelemetryBudget(t *testing.T) {
	w, pub := peerAttemptWorker(t)
	ctx := t.Context()
	a := samplePublication(w.node)
	if !errors.Is(w.writePublication(ctx, a), ErrDenied) {
		t.Fatal("disabled writer admitted sample")
	}
	w.observeLocalPublication = true
	must(t, w.writePublication(ctx, a))
	store, err := statefile.OpenAt(w.root, publicationDirectory, maxPublicationBytes, false)
	must(t, err)
	defer store.Close()
	name := publicationName(w.node, a.Domain, a.Repository, a.Epoch)
	baseline, err := store.Read(name)
	must(t, err)
	read := func(want publicationSample) {
		t.Helper()
		raw, e := store.Read(name)
		must(t, e)
		got, e := decodePublication(raw, name, pub)
		must(t, e)
		if want != got {
			t.Fatal("sample changed", want, got)
		}
	}
	read(a)
	newer := a
	newer.PublishedUnix++
	must(t, w.writePublication(ctx, newer))
	newer.Generation = storage.Hash([]byte("other"))
	if !errors.Is(w.writePublication(ctx, newer), ErrDenied) {
		t.Fatal("conflicting sequence accepted")
	}
	newer.Sequence--
	must(t, w.writePublication(ctx, newer))
	newer.Sequence = a.Sequence + 1
	earlierClock := newer
	earlierClock.PublishedUnix = a.PublishedUnix - 1
	if !errors.Is(w.writePublication(ctx, earlierClock), ErrDenied) {
		t.Fatal("clock regression accepted")
	}
	finish, err := w.budget.Reserve(ctx, publicationDirectory+"/"+name, len(baseline))
	must(t, err)
	err = w.writePublication(ctx, newer)
	must(t, finish(false))
	if !errors.Is(err, diskbudget.ErrBusy) {
		t.Fatal("ignored pending telemetry reservation", err)
	}
	raw, err := store.Read(name)
	must(t, err)
	if !bytes.Equal(raw, baseline) {
		t.Fatal("prior observation overwritten")
	}
	must(t, w.writePublication(ctx, newer))
	must(t, w.writePublication(ctx, a))
	read(newer)
}

func TestLocalPublicationRejectsWrongScopeAndAlteredTime(t *testing.T) {
	w, pub := peerAttemptWorker(t)
	w.observeLocalPublication = true
	a := samplePublication(w.node)
	ctx := t.Context()
	must(t, w.writePublication(ctx, a))
	store, e := statefile.OpenAt(w.root, publicationDirectory, maxPublicationBytes, false)
	must(t, e)
	defer store.Close()
	name := publicationName(w.node, a.Domain, a.Repository, a.Epoch)
	raw, e := store.Read(name)
	must(t, e)
	for _, alt := range []string{
		publicationName(w.node, a.Domain, a.Repository, a.Epoch+1),
		publicationName(w.node, a.Domain, a.Generation, a.Epoch),
		publicationName(w.node, a.Generation, a.Repository, a.Epoch),
		publicationName(a.Generation, a.Domain, a.Repository, a.Epoch),
	} {
		if got, err := decodePublication(raw, alt, pub); err == nil || got != (publicationSample{}) {
			t.Fatal("scope substitution")
		}
	}
	other, _ := key(t)
	if _, err := decodePublication(raw, name, other); err == nil {
		t.Fatal("wrong signer")
	}
	var r signedPublication
	must(t, json.Unmarshal(raw, &r))
	r.PublishedUnix++
	altered, e := json.Marshal(r)
	must(t, e)
	if _, err := decodePublication(altered, name, pub); err == nil {
		t.Fatal("changed time accepted")
	}
	must(t, store.Write(name, altered))
	must(t, w.writePublication(ctx, a))
	restored, e := store.Read(name)
	must(t, e)
	if !bytes.Equal(restored, raw) {
		t.Fatal("untrusted evidence suppressed a legitimate sample")
	}
	a.PublishedUnix = time.Now().Add(time.Hour).Unix()
	if !errors.Is(w.writePublication(ctx, a), ErrDenied) {
		t.Fatal("future publication accepted")
	}
}

func TestLocalPublicationMatchesExactCompleteGeneration(t *testing.T) {
	a := samplePublication(storage.Hash([]byte("holder")))
	trust := generation.Trust{Domain: a.Domain, Repository: a.Repository, Epoch: a.Epoch}
	latest := management.Generation{Generation: a.Generation, Sequence: a.Sequence, Target: a.Node, Status: "COMPLETE", CreatedUnix: a.PublishedUnix}
	observed := a.PublishedUnix + 31
	ready, lag := publicationValues(a, a.Node, trust, latest, observed)
	if ready == nil || lag == nil || *ready != a.PublishedUnix || *lag != 0 {
		t.Fatal("zero lag must be a known value")
	}
	latest.CreatedUnix -= 59
	latest.VerifiedUnix = observed
	ready, lag = publicationValues(a, a.Node, trust, latest, observed)
	if ready == nil || lag == nil || *ready != a.PublishedUnix || *lag != 59 {
		t.Fatal("scrub time replaced publication")
	}
	for _, edit := range []func(*publicationSample, *management.Generation){
		func(x *publicationSample, _ *management.Generation) { x.Epoch++ },
		func(x *publicationSample, _ *management.Generation) { x.Domain = a.Node },
		func(x *publicationSample, _ *management.Generation) { x.Repository = a.Node },
		func(x *publicationSample, _ *management.Generation) { x.Generation = a.Node },
		func(x *publicationSample, _ *management.Generation) { x.Sequence++ },
		func(x *publicationSample, _ *management.Generation) { x.Node = a.Domain },
		func(x *publicationSample, _ *management.Generation) { x.PublishedUnix = observed + 1 },
		func(_ *publicationSample, g *management.Generation) { g.CreatedUnix = a.PublishedUnix + 1 },
		func(_ *publicationSample, g *management.Generation) { g.Status = "CORRUPT" },
		func(_ *publicationSample, g *management.Generation) { g.MetadataState = "UNAVAILABLE" },
	} {
		x, g := a, latest
		edit(&x, &g)
		if p, l := publicationValues(x, a.Node, trust, g, observed); p != nil || l != nil {
			t.Fatal("unmatched or uncertain evidence counted")
		}
	}
}
