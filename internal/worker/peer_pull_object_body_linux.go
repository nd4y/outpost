package worker

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io/fs"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

const peerPullBodiesFormat = "outpost-peer-pull-object-body-1"

type peerObjectBodyEvent struct {
	push *PeerObjectBodyObservation
	pull *PeerPullObjectBodyObservation
}

type PeerPullObjectBodyObservation struct {
	Route string `json:"route"`
	peer.PulledObjectBodyObservation
}

type signedPeerPullObjectBody struct {
	Format string `json:"format"`
	PeerPullObjectBodyObservation
	Signature []byte `json:"signature,omitempty"`
}

func peerPullObjectBodyRoute(trust generation.Trust, sender, receiver string) string {
	return storage.Hash([]byte(peerPullBodiesFormat + "/" + peerObjectBodyRoute(trust, sender, receiver)))
}

func peerPullObjectBodyObserver(v *view, trust generation.Trust, sender, receiver string) func(peer.PulledObjectBodyObservation) {
	if v.peerObjectBodies == nil {
		return nil
	}
	route := peerPullObjectBodyRoute(trust, sender, receiver)
	return func(body peer.PulledObjectBodyObservation) {
		observation := PeerPullObjectBodyObservation{Route: route, PulledObjectBodyObservation: body}
		select {
		case v.peerObjectBodies <- peerObjectBodyEvent{pull: &observation}:
		default:
		}
	}
}

func (m PeerPullObjectBodyObservation) valid() bool {
	return storage.ID(m.Route) && m.ObservedUnixMillis > 0 &&
		m.ReceivedBodyBytes > 0 && m.ReceivedBodyBytes <= generation.MaxObject &&
		m.ElapsedNanos > 0 && (m.AlreadyPresentBodyBytes == 0 || m.AlreadyPresentBodyBytes == m.ReceivedBodyBytes)
}

func (w *Worker) writePeerPullObjectBody(ctx context.Context, observation PeerPullObjectBodyObservation) error {
	if w.budget == nil || !observation.valid() || observation.ObservedUnixMillis > time.Now().UnixMilli() {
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
	key := w.cert.PrivateKey.(ed25519.PrivateKey)
	name := observation.Route + ".pull.json"
	// Preserve a newer authenticated record even when the wall clock moved
	// back and the record is temporarily ineligible for readback.
	prior, err := readPeerPullObjectBody(store, observation.Route, key.Public().(ed25519.PublicKey))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if prior != nil && prior.ObservedUnixMillis > observation.ObservedUnixMillis {
		return nil
	}
	store.Admit = func(name string, size int) (func(bool) error, error) {
		if err := w.check(ctx); err != nil {
			return nil, err
		}
		return w.budget.Reserve(ctx, peerBodiesDirectory+"/"+name, size)
	}
	raw, err := signPeerPullObjectBody(observation, key)
	if err != nil {
		return err
	}
	return store.Write(name, raw)
}

func signPeerPullObjectBody(observation PeerPullObjectBodyObservation, key ed25519.PrivateKey) ([]byte, error) {
	record := signedPeerPullObjectBody{Format: peerPullBodiesFormat, PeerPullObjectBodyObservation: observation}
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	record.Signature = ed25519.Sign(key, append([]byte(record.Format+"\x00"), raw...))
	return json.Marshal(record)
}

func readPeerPullObjectBody(store *statefile.Store, route string, key ed25519.PublicKey) (*PeerPullObjectBodyObservation, error) {
	raw, err := store.Read(route + ".pull.json")
	if err != nil {
		return nil, err
	}
	var record signedPeerPullObjectBody
	if storage.Decode(raw, &record, maxPeerBodyObservation) != nil ||
		record.Format != peerPullBodiesFormat || record.Route != route || !record.valid() {
		return nil, nil
	}
	signature := record.Signature
	record.Signature = nil
	raw, err = json.Marshal(record)
	if err != nil || !ed25519.Verify(key, append([]byte(record.Format+"\x00"), raw...), signature) {
		return nil, nil
	}
	return &record.PeerPullObjectBodyObservation, nil
}

type PeerPullObjectTransferStatus struct {
	Format string                         `json:"format"`
	Route  string                         `json:"route"`
	Sample *PeerPullObjectBodyObservation `json:"sample,omitempty"`
}

// PeerPullObjectTransferStatus reads a locally accepted body on the exact
// currently authorized sender-to-node pull route.
func (w *Worker) PeerPullObjectTransferStatus(ctx context.Context, domain, sender string) (PeerPullObjectTransferStatus, error) {
	scope, err := w.peerObjectBodyScope(ctx, domain, sender, "pull")
	if err != nil {
		return PeerPullObjectTransferStatus{}, err
	}
	out := PeerPullObjectTransferStatus{Format: "outpost-peer-pull-object-transfer-status-1", Route: scope.route}
	if !w.observePeerObjectBodies {
		return out, nil
	}
	store, err := statefile.OpenAt(w.root, peerBodiesDirectory, maxPeerBodyObservation, false)
	if err != nil {
		return out, nil
	}
	defer store.Close()
	key := w.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	sample, _ := readPeerPullObjectBody(store, scope.route, key)
	if sample != nil && w.peerObjectBodyScopeCurrent(ctx, scope) && sample.ObservedUnixMillis <= time.Now().UnixMilli() {
		out.Sample = sample
	}
	return out, nil
}
