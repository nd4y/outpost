package worker

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io/fs"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

const peerAttemptFormat = "outpost-peer-attempt-1"

// peerAttempt covers one client transfer on one route. Complete describes
// the transfer outcome. Incomplete separately marks unreliable traffic
// counters. An interrupted transfer can still have accepted objects.
type peerAttempt struct {
	Route               string `json:"route"`
	Operation           string `json:"operation"`
	Direction           string `json:"direction"`
	Revision            uint64 `json:"revision"`
	Attempt             uint64 `json:"attempt"`
	FinishedMillis      int64  `json:"finishedMillis"`
	ElapsedNanos        int64  `json:"elapsedNanos"`
	BodyBytes           int64  `json:"bodyBytes"`
	RetryBodyBytes      int64  `json:"retryBodyBytes"`
	Requests            int64  `json:"requests"`
	Retries             int64  `json:"retries"`
	AcceptedBytes       int64  `json:"acceptedBytes"`
	Objects             int64  `json:"objects"`
	AlreadyPresentBytes *int64 `json:"alreadyPresentBytes,omitempty"`
	Complete            bool   `json:"complete"`
	Incomplete          bool   `json:"incomplete"`
}

type signedPeerAttempt struct {
	Format string `json:"format"`
	peerAttempt
	Signature []byte `json:"signature,omitempty"`
}

func (a peerAttempt) valid() bool {
	if !storage.ID(a.Route) || !storage.ID(a.Operation) || a.Revision == 0 || a.Attempt == 0 ||
		(a.Direction != "push" && a.Direction != "pull") ||
		a.FinishedMillis <= 0 || a.ElapsedNanos <= 0 || a.ElapsedNanos/int64(time.Millisecond) > a.FinishedMillis {
		return false
	}
	if a.Objects < 0 || a.Objects > generation.MaxObjects ||
		a.AcceptedBytes < a.Objects || a.AcceptedBytes > a.Objects*generation.MaxObject ||
		a.BodyBytes < 0 || a.RetryBodyBytes < 0 || a.RetryBodyBytes > a.BodyBytes ||
		a.Requests < 0 || a.Retries < 0 || a.Retries > a.Requests {
		return false
	}
	if n := a.AlreadyPresentBytes; n != nil && (*n < 0 || *n > a.AcceptedBytes) {
		return false
	}
	if a.Incomplete {
		// Saturated or unfinished counters cannot bound independent receipts.
		return true
	}

	// Each missing object starts at most one original request. Retries
	// include transport replays and can contribute accepted bytes.
	first := a.Requests - a.Retries
	if first > generation.MaxObjects || a.Objects > first || a.AcceptedBytes > a.BodyBytes ||
		(first == 0 && a.Retries != 0) {
		return false
	}
	limit := int64(generation.MaxObject)
	if a.Direction == "pull" {
		limit++ // one lookahead byte can be read on an oversized response
	}
	// Avoid multiplying an untrusted retry count by the maximum object size.
	return a.BodyBytes-a.RetryBodyBytes <= first*limit &&
		(a.RetryBodyBytes == 0 || (a.RetryBodyBytes-1)/limit < a.Retries)
}

func signPeerAttempt(a peerAttempt, key ed25519.PrivateKey) ([]byte, error) {
	record := signedPeerAttempt{Format: peerAttemptFormat, peerAttempt: a}
	unsigned, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	record.Signature = ed25519.Sign(key, append([]byte(peerAttemptFormat+"\x00"), unsigned...))
	return json.Marshal(record)
}

func decodePeerAttempt(raw []byte, route string, key ed25519.PublicKey) (peerAttempt, error) {
	var record signedPeerAttempt
	if len(key) != ed25519.PublicKeySize || storage.Decode(raw, &record, maxPeerBodyObservation) != nil ||
		record.Format != peerAttemptFormat || record.Route != route || !record.valid() {
		return peerAttempt{}, ErrDenied
	}
	signature := record.Signature
	record.Signature = nil
	unsigned, err := json.Marshal(record)
	if err != nil || !ed25519.Verify(key, append([]byte(peerAttemptFormat+"\x00"), unsigned...), signature) {
		return peerAttempt{}, ErrDenied
	}
	return record.peerAttempt, nil
}

func readPeerAttempt(store *statefile.Store, route string, key ed25519.PublicKey) (peerAttempt, error) {
	if !storage.ID(route) {
		return peerAttempt{}, ErrDenied
	}
	raw, err := store.Read(route + ".attempt.json")
	if err != nil {
		return peerAttempt{}, err
	}
	a, err := decodePeerAttempt(raw, route, key)
	if err != nil || a.FinishedMillis > time.Now().UnixMilli() {
		return peerAttempt{}, ErrDenied
	}
	return a, nil
}

// Only the telemetry writer calls this method. Its errors never change the
// transfer outcome. Each route retains at most one signed observation.
func (w *Worker) writePeerAttempt(ctx context.Context, a peerAttempt) error {
	if w.root == nil || w.budget == nil || !a.valid() || a.FinishedMillis > time.Now().UnixMilli() {
		return ErrDenied
	}
	key := w.externalHTTPKey()
	if key == nil {
		return ErrDenied
	}
	if err := w.check(ctx); err != nil {
		return err
	}
	store, err := statefile.OpenAt(w.root, peerBodiesDirectory, maxPeerBodyObservation, true)
	if err != nil {
		return err
	}
	defer store.Close()
	store.Admit = func(name string, size int) (func(bool) error, error) {
		if err := w.check(ctx); err != nil {
			return nil, err
		}
		return w.budget.Reserve(ctx, peerBodiesDirectory+"/"+name, size)
	}
	return store.WithLock(ctx, func() error {
		name := a.Route + ".attempt.json"
		existing, err := store.Read(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil {
			// A clock rollback hides future observations from readers but
			// must not discard them. A forgery cannot pin the route.
			prior, e := decodePeerAttempt(existing, a.Route, key.Public().(ed25519.PublicKey))
			if e == nil {
				sameJob := prior.Operation == a.Operation && prior.Revision == a.Revision
				if prior.FinishedMillis > a.FinishedMillis || prior.Revision > a.Revision ||
					(sameJob && prior.FinishedMillis == a.FinishedMillis && prior.Attempt > a.Attempt) {
					return nil
				}
			}
		}
		raw, err := signPeerAttempt(a, key)
		if err != nil {
			return err
		}
		return store.Write(name, raw)
	})
}
