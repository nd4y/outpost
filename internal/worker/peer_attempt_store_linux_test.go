package worker

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/upload"
)

func samplePeerAttempt() peerAttempt {
	return peerAttempt{
		Route: storage.Hash([]byte("route one")), Operation: storage.Hash([]byte("one operation")),
		Direction: "push", Revision: 2, Attempt: 2, FinishedMillis: time.Now().Add(-time.Minute).UnixMilli(),
		ElapsedNanos: 4_000_000, BodyBytes: 19, RetryBodyBytes: 9, Requests: 3, Retries: 1,
		AcceptedBytes: 17, Objects: 2, Complete: true,
	}
}

func TestPeerAttemptBoundsAndUnknownTraffic(t *testing.T) {
	a := samplePeerAttempt()
	partial := a
	partial.Complete, partial.Objects, partial.AcceptedBytes = false, 1, 8
	missing := a
	missing.Incomplete, missing.BodyBytes, missing.RetryBodyBytes = true, 3, 0
	empty := a
	empty.Requests, empty.Retries, empty.Objects = 0, 0, 0
	empty.BodyBytes, empty.RetryBodyBytes, empty.AcceptedBytes = 0, 0, 0
	oversized := empty
	oversized.Direction, oversized.Complete = "pull", false
	oversized.Requests, oversized.BodyBytes = 1, generation.MaxObject+1
	for _, v := range []peerAttempt{a, partial, missing, empty, oversized} {
		if !v.valid() {
			t.Fatal("legitimate activity or uncertain counters were discarded")
		}
	}
	negative, tooLarge := int64(-1), a.AcceptedBytes+1
	for name, change := range map[string]func(*peerAttempt){
		"route":                 func(p *peerAttempt) { p.Route = "../route" },
		"operation":             func(p *peerAttempt) { p.Operation = "" },
		"direction":             func(p *peerAttempt) { p.Direction = "other" },
		"revision":              func(p *peerAttempt) { p.Revision = 0 },
		"attempt":               func(p *peerAttempt) { p.Attempt = 0 },
		"time":                  func(p *peerAttempt) { p.FinishedMillis = 0 },
		"elapsed":               func(p *peerAttempt) { p.ElapsedNanos = 0 },
		"duration":              func(p *peerAttempt) { p.ElapsedNanos = math.MaxInt64 },
		"negative":              func(p *peerAttempt) { p.Incomplete, p.Retries = true, -1 },
		"negative bytes":        func(p *peerAttempt) { p.Incomplete, p.RetryBodyBytes = true, -1 },
		"retry bytes":           func(p *peerAttempt) { p.RetryBodyBytes = p.BodyBytes + 1 },
		"retry count":           func(p *peerAttempt) { p.Retries = p.Requests },
		"retry without request": func(p *peerAttempt) { p.Retries = 0 },
		"objects":               func(p *peerAttempt) { p.Objects = generation.MaxObjects + 1 },
		"requests":              func(p *peerAttempt) { p.Requests = math.MaxInt64 },
		"above body":            func(p *peerAttempt) { p.AcceptedBytes = p.BodyBytes + 1 },
		"zero bytes":            func(p *peerAttempt) { p.AcceptedBytes = 0 },
		"above object limit":    func(p *peerAttempt) { p.Incomplete, p.AcceptedBytes = true, math.MaxInt64 },
		"negative presence":     func(p *peerAttempt) { p.AlreadyPresentBytes = &negative },
		"above accepted":        func(p *peerAttempt) { p.Incomplete, p.AlreadyPresentBytes = true, &tooLarge },
		"oversized push":        func(p *peerAttempt) { *p = oversized; p.Direction = "push" },
		"oversized retry":       func(p *peerAttempt) { p.BodyBytes, p.RetryBodyBytes = math.MaxInt64, math.MaxInt64 },
	} {
		v := a
		change(&v)
		if v.valid() {
			t.Fatal("accepted inconsistent counters", name)
		}
	}
}

func peerAttemptWorker(t *testing.T) (*Worker, ed25519.PublicKey) {
	t.Helper()
	pub, priv := key(t)
	root, err := os.OpenRoot(teststore.Root(t))
	must(t, err)
	w := &Worker{root: root, node: upload.Identity(pub)}
	w.cert.PrivateKey = priv
	t.Cleanup(func() { must(t, w.Close()) })
	limits := diskbudget.Limits{Capacity: 32 << 20, Reserve: 1 << 20, Spool: 4 << 20, Telemetry: 1 << 20}
	w.budget, err = diskbudget.OpenAt(root, t.Context(), ".", limits, true)
	must(t, err)
	return w, pub
}

func TestPeerAttemptSignedRouteReopen(t *testing.T) {
	w, pub := peerAttemptWorker(t)
	first := samplePeerAttempt()
	second := first
	second.Route, second.Direction = storage.Hash([]byte("route two")), "pull"
	zero := int64(0)
	second.AlreadyPresentBytes = &zero
	must(t, w.writePeerAttempt(t.Context(), first))
	must(t, w.writePeerAttempt(t.Context(), second))

	// Use a fresh handle independent of the closed writer. Unknown presence
	// on one route must remain distinct from a measured zero on the other.
	store, err := statefile.OpenAt(w.root, peerBodiesDirectory, maxPeerBodyObservation, false)
	must(t, err)
	defer store.Close()
	for _, want := range []peerAttempt{first, second} {
		got, err := readPeerAttempt(store, want.Route, pub)
		must(t, err)
		if !reflect.DeepEqual(got, want) {
			t.Fatal("route observation changed on reopen")
		}
	}
	name := first.Route + ".attempt.json"
	raw, err := store.Read(name)
	must(t, err)
	reject := func(route string, public ed25519.PublicKey) {
		t.Helper()
		if got, err := readPeerAttempt(store, route, public); err == nil || got != (peerAttempt{}) {
			t.Fatal("untrusted attempt returned")
		}
	}
	other, _ := key(t)
	reject(first.Route, other)
	reject(first.Route, nil)
	must(t, store.Write(second.Route+".attempt.json", raw))
	reject(second.Route, pub)
	must(t, store.Write(name, append(raw, '\n')))
	reject(first.Route, pub)
	var tampered signedPeerAttempt
	must(t, json.Unmarshal(raw, &tampered))
	tampered.Attempt++
	changed, err := json.Marshal(tampered)
	must(t, err)
	must(t, store.Write(name, changed))
	reject(first.Route, pub)
	must(t, w.writePeerAttempt(t.Context(), first))
	got, err := readPeerAttempt(store, first.Route, pub)
	must(t, err)
	if got != first {
		t.Fatal("a forged attempt prevented recovery")
	}
}

func TestPeerAttemptClockRollbackAndAdmission(t *testing.T) {
	w, pub := peerAttemptWorker(t)
	ctx := t.Context()
	a := samplePeerAttempt()
	must(t, w.writePeerAttempt(ctx, a))
	store, err := statefile.OpenAt(w.root, peerBodiesDirectory, maxPeerBodyObservation, false)
	must(t, err)
	defer store.Close()
	name := a.Route + ".attempt.json"
	path := peerBodiesDirectory + "/" + name
	baseline, err := store.Read(name)
	must(t, err)
	unchanged := func(expected []byte) {
		t.Helper()
		got, err := store.Read(name)
		must(t, err)
		if !bytes.Equal(got, expected) {
			t.Fatal("newer signed observation was lost")
		}
	}
	// Two attempts can finish in the same millisecond. A delayed event
	// from an earlier attempt must not replace its successor.
	earlier := a
	earlier.Attempt--
	must(t, w.writePeerAttempt(ctx, earlier))
	unchanged(baseline)
	next := a
	next.Attempt++
	next.FinishedMillis++
	next.Revision--
	must(t, w.writePeerAttempt(ctx, next))
	unchanged(baseline)
	next.Revision = a.Revision
	must(t, w.root.Chmod(path, 0640))
	err = w.writePeerAttempt(ctx, next)
	must(t, w.root.Chmod(path, 0600))
	if !errors.Is(err, statefile.ErrInvalid) {
		t.Fatal("unreadable record did not prevent replacement")
	}
	unchanged(baseline)
	finish, err := w.budget.Reserve(ctx, path, len(baseline))
	must(t, err)
	err = w.writePeerAttempt(ctx, next)
	must(t, finish(false))
	if !errors.Is(err, diskbudget.ErrBusy) {
		t.Fatal("write did not respect pending telemetry reservation")
	}
	unchanged(baseline)
	must(t, w.writePeerAttempt(ctx, next))
	got, err := readPeerAttempt(store, a.Route, pub)
	must(t, err)
	if got != next {
		t.Fatal("newer admitted attempt unavailable")
	}
	future := a
	future.FinishedMillis = time.Now().Add(time.Hour).UnixMilli()
	if !errors.Is(w.writePeerAttempt(ctx, future), ErrDenied) {
		t.Fatal("admitted a new observation from the future")
	}
	// Simulate an existing record created before a wall clock rollback.
	signed, err := signPeerAttempt(future, w.cert.PrivateKey.(ed25519.PrivateKey))
	must(t, err)
	must(t, store.Write(name, signed))
	must(t, w.writePeerAttempt(ctx, next))
	unchanged(signed)
	if got, err := readPeerAttempt(store, a.Route, pub); err == nil || got != (peerAttempt{}) {
		t.Fatal("reader exposed a future observation")
	}
}
