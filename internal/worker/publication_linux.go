package worker

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strconv"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/telemetry"
)

const (
	publicationDirectory    = "telemetry/local-publication"
	publicationFormat       = "outpost-local-publication-1"
	maxPublicationBytes     = 2048
	publicationExternalPage = 5
)

// This is an observation of a durable local transition, never a receipt
// granting a source release, retention change or proof of a later restore.
type publicationSample struct {
	Node          string `json:"node"`
	Domain        string `json:"domain"`
	Repository    string `json:"repository"`
	Epoch         uint64 `json:"epoch"`
	Generation    string `json:"generation"`
	Sequence      uint64 `json:"sequence"`
	PublishedUnix int64  `json:"publishedUnix"`
}
type signedPublication struct {
	Format string `json:"format"`
	publicationSample
	Signature []byte `json:"signature,omitempty"`
}

func (a publicationSample) valid() bool {
	return storage.ID(a.Node) && storage.ID(a.Domain) && storage.ID(a.Repository) && a.Epoch > 0 &&
		storage.ID(a.Generation) && a.Sequence > 0 && a.PublishedUnix > 0
}

func publicationName(node, domain, repository string, epoch uint64) string {
	return storage.Hash([]byte(node+"/"+domain+"/"+repository+"/"+strconv.FormatUint(epoch, 10))) + ".json"
}

func decodePublication(raw []byte, name string, pub ed25519.PublicKey) (publicationSample, error) {
	var p signedPublication
	if len(pub) != ed25519.PublicKeySize || storage.Decode(raw, &p, maxPublicationBytes) != nil ||
		p.Format != publicationFormat || !p.valid() ||
		name != publicationName(p.Node, p.Domain, p.Repository, p.Epoch) {
		return publicationSample{}, ErrDenied
	}
	signature := p.Signature
	p.Signature = nil
	unsigned, err := json.Marshal(p)
	if err != nil || !ed25519.Verify(pub, append([]byte(publicationFormat+"\x00"), unsigned...), signature) {
		return publicationSample{}, ErrDenied
	}
	return p.publicationSample, nil
}

// The separate writer retains one high-water mark per holder and trust
// scope. Delayed older publications and repeated completion after repair
// cannot make the observed readiness time of an existing copy look newer.
func (w *Worker) writePublication(ctx context.Context, a publicationSample) error {
	key := w.externalHTTPKey()
	if !w.observeLocalPublication || w.root == nil || w.budget == nil || key == nil || a.Node != w.node ||
		!a.valid() || a.PublishedUnix > time.Now().Unix() {
		return ErrDenied
	}
	if err := w.check(ctx); err != nil {
		return err
	}
	store, err := statefile.OpenAt(w.root, publicationDirectory, maxPublicationBytes, true)
	if err != nil {
		return err
	}
	defer store.Close()
	store.Admit = func(name string, size int) (func(bool) error, error) {
		if e := w.check(ctx); e != nil {
			return nil, e
		}
		return w.budget.Reserve(ctx, publicationDirectory+"/"+name, size)
	}
	name := publicationName(a.Node, a.Domain, a.Repository, a.Epoch)
	return store.WithLock(ctx, func() error {
		prior, err := store.Read(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil {
			if prev, e := decodePublication(prior, name, key.Public().(ed25519.PublicKey)); e == nil {
				if prev.Sequence == a.Sequence && prev.Generation != a.Generation {
					return ErrDenied
				}
				if prev.Sequence >= a.Sequence {
					return nil
				}
				if prev.Generation == a.Generation || prev.PublishedUnix > a.PublishedUnix {
					return ErrDenied
				}
			}
		}
		p := signedPublication{Format: publicationFormat, publicationSample: a}
		unsigned, err := json.Marshal(p)
		if err != nil {
			return err
		}
		p.Signature = ed25519.Sign(key, append([]byte(publicationFormat+"\x00"), unsigned...))
		raw, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return store.Write(name, raw)
	})
}

func publicationValues(a publicationSample, node string, trust generation.Trust, latest management.Generation, observed int64) (*int64, *int64) {
	if !a.valid() || a.Node != node || a.Domain != trust.Domain || a.Repository != trust.Repository || a.Epoch != trust.Epoch ||
		latest.Target != node || latest.Status != "COMPLETE" || latest.MetadataState != "" || latest.CreatedUnix <= 0 ||
		latest.Generation != a.Generation || latest.Sequence != a.Sequence ||
		a.PublishedUnix < latest.CreatedUnix || a.PublishedUnix > observed {
		return nil, nil
	}
	lag := a.PublishedUnix - latest.CreatedUnix
	return &a.PublishedUnix, &lag
}

// Only export a signed sample that still matches the highest complete
// sequence in this exact inventory. Missing evidence is never a zero lag.
func (w *Worker) localPublicationMetrics(ctx context.Context, domain string, snapshot management.Snapshot) []telemetry.Metric {
	out := []telemetry.Metric{{Name: "latest_complete_publication_timestamp_seconds"}, {Name: "latest_complete_replication_lag_seconds"}}
	if !w.observeLocalPublication || w.root == nil || !storage.ID(domain) || w.check(ctx) != nil {
		return out
	}
	latest, ok := latestObservedComplete(snapshot, w.node)
	if !ok {
		return out
	}
	key := w.externalHTTPKey()
	if key == nil {
		return out
	}
	raw, e := w.cache.Raw(ctx)
	if e != nil {
		return out
	}
	cfg, e := w.cache.Verify(raw)
	now := time.Now()
	if e != nil || cfg.Node != w.node || cfg.Revision != snapshot.ConfigurationRevision || cfg.Active(now) != nil ||
		!cfg.DomainActive(domain, now) || snapshot.ObservedUnix > now.Unix() {
		return out
	}
	d, ok := cfg.DomainByID(domain)
	if !ok || !slices.Contains(d.Placement.Holders, w.node) {
		return out
	}
	store, e := statefile.OpenAt(w.root, publicationDirectory, maxPublicationBytes, false)
	if e != nil {
		return out
	}
	defer store.Close()
	name := publicationName(w.node, domain, d.Trust.Repository, d.Trust.Epoch)
	data, e := store.Read(name)
	if e != nil {
		return out
	}
	a, e := decodePublication(data, name, key.Public().(ed25519.PublicKey))
	if e != nil {
		return out
	}
	out[0].Value, out[1].Value = publicationValues(a, w.node, d.Trust, latest, snapshot.ObservedUnix)
	return out
}
