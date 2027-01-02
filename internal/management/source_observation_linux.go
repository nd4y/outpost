package management

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

// SourceObservationView is a signed source's last observation of the installed
// schedule. It does not update the owner's order, the installation receipt or
// the set of verified backups.
type SourceObservationView struct {
	Format              string                   `json:"format"`
	Tenant              string                   `json:"tenant"`
	Node                string                   `json:"node"`
	Domain              string                   `json:"domain"`
	Source              string                   `json:"source"`
	Profile             string                   `json:"profile"`
	ConfigurationDigest string                   `json:"configurationDigest"`
	Revision            uint64                   `json:"revision"`
	OrderDigest         string                   `json:"orderDigest,omitempty"`
	State               string                   `json:"state"`
	Observation         *sourceorder.Observation `json:"observation,omitempty"`
}

// One atomically replaced file per order, bounded by maxSourceAssignments.
// The installation record and registry journal never change on a heartbeat.
func sourceObservationFile(orderDigest string) string {
	return "source-observation-" + orderDigest + ".json"
}

func advancesObservation(prev, next sourceorder.Observation) bool {
	if next.ObservedUnix <= prev.ObservedUnix || next.LocalRevision < prev.LocalRevision ||
		next.UpdatedUnix < prev.UpdatedUnix || next.LastSequence < prev.LastSequence ||
		next.LastCompletedUnix < prev.LastCompletedUnix {
		return false
	}
	return next.LastSequence != prev.LastSequence ||
		next.LastGeneration == prev.LastGeneration && next.LastCompletedUnix == prev.LastCompletedUnix
}

func (r *Registry) sourceObservation(ctx context.Context, access sourceScheduleAccess, document []byte, maxAge time.Duration) (SourceObservationView, error) {
	var out SourceObservationView
	if access.fromSource != (document != nil) || maxAge < time.Second || maxAge > 24*time.Hour {
		return out, ErrDenied
	}
	err := r.store.WithLock(ctx, func() error {
		if err := r.check(ctx); err != nil {
			return err
		}
		s, err := r.load()
		if err != nil {
			return err
		}
		b, err := r.sourceBinding(ctx, s, access)
		if err != nil {
			return err
		}
		a := b.current(s)
		v := b.status
		freshClock := func() (int64, error) {
			if err := r.check(ctx); err != nil {
				return 0, err
			}
			now := time.Now().Unix()
			if now < s.ObservedUnix || now >= v.ExpiresUnix {
				return 0, ErrDenied
			}
			return now, nil
		}
		now, err := freshClock()
		if err != nil {
			return err
		}
		out = SourceObservationView{Format: "outpost-source-observation-view-1", Tenant: v.Tenant, Node: v.Node, Domain: v.Domain,
			Source: v.Source, Profile: v.Profile, ConfigurationDigest: v.ConfigurationDigest, Revision: v.Revision, State: "NONE"}
		if a.Sequence != 0 {
			order, err := json.Marshal(a.Order)
			if err != nil {
				return err
			}
			out.OrderDigest = storage.Hash(order)
		}
		if a.Receipt == nil {
			if document != nil {
				return ErrConflict
			}
			return nil
		}
		name := sourceObservationFile(out.OrderDigest)
		stored, err := r.store.Read(name)
		if err == nil {
			old, err := sourceorder.VerifyObservation(stored, b.source.PublicKey, a.Order, *a.Receipt, now)
			if err != nil {
				return ErrUnavailable
			}
			out.Observation = &old
		} else if !errors.Is(err, os.ErrNotExist) {
			return ErrUnavailable
		}
		if document != nil && !bytes.Equal(document, stored) {
			var claim sourceorder.Observation
			if storage.Decode(document, &claim, sourceorder.MaxDocument) != nil || claim.Format != sourceorder.ObservationFormat {
				return ErrInvalid
			}
			if claim.Revision != a.Order.Revision || claim.OperationID != a.Order.OperationID || claim.OrderDigest != out.OrderDigest {
				return ErrConflict
			}
			next, err := sourceorder.VerifyObservation(document, b.source.PublicKey, a.Order, *a.Receipt, now)
			if err != nil {
				return ErrDenied
			}
			if out.Observation != nil && !advancesObservation(*out.Observation, next) {
				return ErrConflict
			}
			if _, err = freshClock(); err != nil {
				return err
			}
			if err = r.store.Write(name, document); err != nil {
				return err
			}
			out.Observation = &next
		}
		now, err = freshClock()
		if err != nil {
			return err
		}
		if o := out.Observation; o != nil {
			if now < o.ObservedUnix {
				return ErrDenied
			}
			out.State = "CURRENT"
			if now-o.ObservedUnix > min(int64(maxAge/time.Second), 120) {
				out.State = "STALE"
			}
		}
		return nil
	})
	if err != nil {
		return SourceObservationView{}, err
	}
	return out, nil
}
