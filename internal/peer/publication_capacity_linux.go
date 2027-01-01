package peer

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"syscall"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// admitPublication runs after normal branch and replay checks. On a capacity
// refusal a fresh estimate can add detail, but can never turn it into success
// or replace the original cause. refs is the verified closure of raw.
func (l Limits) admitPublication(ctx context.Context, r *generation.Replica, id string, raw []byte, refs []generation.Object, beginErr error) error {
	if l.CheckPublication == nil || beginErr != nil && !publicationCapacityFailure(beginErr) {
		return beginErr
	}
	err := l.checkRemaining(ctx, r, id, raw, refs, "")
	if beginErr == nil {
		return err
	}
	var short *diskbudget.PeakError
	if errors.As(err, &short) && short != nil && short.Shortfall() {
		return errors.Join(beginErr, short)
	}
	return beginErr
}

func publicationCapacityFailure(err error) bool {
	return !errors.Is(err, ErrDenied) && !IsConflict(err) && !errors.Is(err, generation.ErrProtected) &&
		(errors.Is(err, ErrCapacity) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT))
}

// Repair is admitted only after the current incident and catalog have been
// checked. Never disclose a repair shortfall as an ordinary catalog estimate.
func (l Limits) admitRepairPublication(ctx context.Context, r *generation.Replica, id, token string, raw []byte, refs []generation.Object) error {
	if l.CheckPublication == nil {
		return nil
	}
	err := l.checkRemaining(ctx, r, id, raw, refs, token)
	var short *diskbudget.PeakError
	if errors.As(err, &short) {
		return ErrCapacity
	}
	return err
}

func (l Limits) checkRemaining(ctx context.Context, r *generation.Replica, id string, raw []byte, refs []generation.Object, repairToken string) error {
	if generation.Hash(raw) != id {
		return ErrProtocol
	}
	writes, err := r.EstimatePeerPublication(ctx, raw, refs, repairToken)
	if err != nil {
		return err
	}
	var need diskbudget.Peak
	for _, size := range writes.ObjectSizes {
		need.Data += diskbudget.WriteCharge(size)
	}
	for _, size := range writes.MetadataSizes {
		need.Spool += diskbudget.WriteCharge(size)
	}
	if need == (diskbudget.Peak{}) {
		return nil
	}
	err = l.CheckPublication(ctx, need)
	var short *diskbudget.PeakError
	if errors.As(err, &short) && (short == nil || short.Required != need || !short.Shortfall()) {
		return ErrCapacity
	}
	return err
}

// Only an ordinary PUSH catalog may carry this optional numeric detail.
// Old peers send and accept a generic 507.
const maxCatalogCapacity = 1024

func failCatalogCapacity(w http.ResponseWriter, err error) {
	var short *diskbudget.PeakError
	if publicationCapacityFailure(err) && errors.As(err, &short) && short != nil && short.Shortfall() {
		if raw, e := json.Marshal(short); e == nil && len(raw) <= maxCatalogCapacity {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInsufficientStorage)
			_, _ = w.Write(raw)
			return
		}
	}
	fail(w, err)
}

func readCatalogCapacity(res *http.Response) error {
	if res.Uncompressed || res.ContentLength > maxCatalogCapacity || len(res.Header.Values("Content-Type")) != 1 ||
		res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 {
		return ErrCapacity
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxCatalogCapacity+1))
	var short diskbudget.PeakError
	if err != nil || res.ContentLength >= 0 && int64(len(raw)) != res.ContentLength ||
		storage.Decode(raw, &short, maxCatalogCapacity) != nil || !short.Shortfall() {
		return ErrCapacity
	}
	return &short
}
