package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

const peerBodiesFormatV1 = "outpost-peer-object-body-1"
const peerBodiesFormatV2 = "outpost-peer-object-body-2"
const peerBodiesDirectory = "telemetry/peer-object-bodies"
const maxPeerBodyObservation = 1024

type PeerObjectBodyObservation struct {
	Route string `json:"route"`
	peer.PushedObjectBodyObservation
}

type signedPeerObjectBody struct {
	Format string `json:"format"`
	PeerObjectBodyObservation
	Signature []byte `json:"signature,omitempty"`
}

func peerObjectBodyRoute(trust generation.Trust, sender, receiver string) string {
	return storage.Hash([]byte(fmt.Sprintf("%s/%s/%s/%d/%s/%s", peerBodiesFormatV1,
		trust.Domain, trust.Repository, trust.Epoch, sender, receiver)))
}

func peerObjectBodyObserver(v *view, trust generation.Trust, sender, receiver string) func(peer.PushedObjectBodyObservation) {
	if v.peerObjectBodies == nil {
		return nil
	}
	route := peerObjectBodyRoute(trust, sender, receiver)
	return func(body peer.PushedObjectBodyObservation) {
		observation := PeerObjectBodyObservation{Route: route, PushedObjectBodyObservation: body}
		select {
		case v.peerObjectBodies <- peerObjectBodyEvent{push: &observation}:
		default:
		}
	}
}

func (m PeerObjectBodyObservation) valid(format string) bool {
	if !storage.ID(m.Route) || m.ObservedUnixMillis <= 0 ||
		m.TransportReadBodyBytes <= 0 || m.TransportReadBodyBytes > generation.MaxObject ||
		m.AcknowledgedBodyBytes != m.TransportReadBodyBytes {
		return false
	}
	switch format {
	case peerBodiesFormatV1:
		return m.ElapsedNanos == 0 && m.AlreadyPresentBodyBytes == nil
	case peerBodiesFormatV2:
		return m.ElapsedNanos > 0 && (m.AlreadyPresentBodyBytes == nil ||
			*m.AlreadyPresentBodyBytes == 0 || *m.AlreadyPresentBodyBytes == m.AcknowledgedBodyBytes)
	default:
		return false
	}
}

func (w *Worker) writePeerObjectBody(ctx context.Context, observation PeerObjectBodyObservation) error {
	now := time.Now().UnixMilli()
	if w.budget == nil || !observation.valid(peerBodiesFormatV2) || observation.ObservedUnixMillis > now {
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
	name := observation.Route + ".v2.json"
	prior, err := readPeerObjectBody(store, name, observation.Route, peerBodiesFormatV2, key.Public().(ed25519.PublicKey))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		// An unreadable file may still contain a newer, valid signature.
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
	record := signedPeerObjectBody{Format: peerBodiesFormatV2, PeerObjectBodyObservation: observation}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	record.Signature = ed25519.Sign(key, append([]byte(record.Format+"\x00"), raw...))
	raw, err = json.Marshal(record)
	if err != nil {
		return err
	}
	return store.Write(name, raw)
}

func readPeerObjectBody(store *statefile.Store, name, route, format string, key ed25519.PublicKey) (*PeerObjectBodyObservation, error) {
	raw, err := store.Read(name)
	if err != nil {
		return nil, err
	}
	var record signedPeerObjectBody
	if storage.Decode(raw, &record, maxPeerBodyObservation) != nil ||
		record.Format != format || record.Route != route || !record.valid(format) {
		return nil, nil
	}
	signature := record.Signature
	record.Signature = nil
	raw, err = json.Marshal(record)
	if err != nil || !ed25519.Verify(key, append([]byte(format+"\x00"), raw...), signature) {
		return nil, nil
	}
	return &record.PeerObjectBodyObservation, nil
}

type PeerObjectTransferStatus struct {
	Format string                     `json:"format"`
	Route  string                     `json:"route"`
	Sample *PeerObjectBodyObservation `json:"sample,omitempty"`
}

type peerObjectRouteScope struct {
	route string
	raw   []byte
	cfg   control.Config
}

func (w *Worker) peerObjectBodyScope(ctx context.Context, domain, other, direction string) (peerObjectRouteScope, error) {
	var scope peerObjectRouteScope
	if !storage.ID(domain) || !storage.ID(other) {
		return scope, ErrDenied
	}
	if err := w.check(ctx); err != nil {
		return scope, err
	}
	raw, err := w.cache.Raw(ctx)
	if err != nil {
		return scope, err
	}
	cfg, err := w.cache.Verify(raw)
	if err != nil {
		return scope, err
	}
	if err = cfg.Active(time.Now()); err != nil {
		return scope, err
	}
	d, ok := cfg.DomainByID(domain)
	if !ok {
		return scope, ErrDenied
	}
	from, to := w.node, other
	if direction == "pull" {
		from, to = other, w.node
	}
	if !d.Placement.HasEdge(from, to, direction) {
		return scope, ErrDenied
	}
	route := peerObjectBodyRoute(d.Trust, from, to)
	if direction == "pull" {
		route = peerPullObjectBodyRoute(d.Trust, from, to)
	}
	return peerObjectRouteScope{route: route, raw: raw, cfg: cfg}, nil
}

func (w *Worker) peerObjectBodyScopeCurrent(ctx context.Context, scope peerObjectRouteScope) bool {
	latest, err := w.cache.Raw(ctx)
	return err == nil && bytes.Equal(latest, scope.raw) && scope.cfg.Active(time.Now()) == nil && w.check(ctx) == nil
}

// PeerObjectTransferStatus reads one currently allowed push route locally.
// The sample describes an acknowledged object and is independent of publication.
func (w *Worker) PeerObjectTransferStatus(ctx context.Context, domain, receiver string) (PeerObjectTransferStatus, error) {
	scope, err := w.peerObjectBodyScope(ctx, domain, receiver, "push")
	if err != nil {
		return PeerObjectTransferStatus{}, err
	}
	route := scope.route
	out := PeerObjectTransferStatus{Format: "outpost-peer-object-transfer-status-1", Route: route}
	if !w.observePeerObjectBodies {
		return out, nil
	}
	store, err := statefile.OpenAt(w.root, peerBodiesDirectory, maxPeerBodyObservation, false)
	if err != nil {
		return out, nil
	}
	defer store.Close()
	key := w.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	sample, _ := readPeerObjectBody(store, route+".v2.json", route, peerBodiesFormatV2, key)
	legacy, _ := readPeerObjectBody(store, route+".json", route, peerBodiesFormatV1, key)
	if !w.peerObjectBodyScopeCurrent(ctx, scope) {
		return out, nil
	}
	// Check both signed samples against one clock reading after disk I/O.
	out.Sample = visiblePeerObjectBody(sample, legacy, time.Now().UnixMilli())
	return out, nil
}

func visiblePeerObjectBody(sample, legacy *PeerObjectBodyObservation, now int64) *PeerObjectBodyObservation {
	if sample != nil && sample.ObservedUnixMillis > now {
		sample = nil
	}
	if legacy != nil && legacy.ObservedUnixMillis <= now && (sample == nil || legacy.ObservedUnixMillis > sample.ObservedUnixMillis) {
		return legacy
	}
	return sample
}
