package generation

import (
	"bytes"
	"context"
	"os"
	"sync"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/localfs"
)

// RecoverFromViewsAtProgress reads only the selected closure, in declaration
// order within each group. Admission of a reader is pinned to one checkpoint
// for this invocation. Every object is checked even after a successful probe.
// A negative read here says nothing about permanent loss.
func RecoverFromViewsAtProgress(ctx context.Context, expected string, raw []byte, trust Trust, owner filekit.Owner, selection RecoverySelection, local []LossView, readers []ExternalLossReader, parent *os.Root, name string, progress func(checked, total int) error) (RecoveryReceipt, error) {
	if err := ctx.Err(); err != nil {
		return RecoveryReceipt{}, err
	}
	if _, ok := externalViews(local, readers); !ok || parent == nil || !validID(expected) || len(raw) == 0 || len(raw) > MaxCatalog || Hash(raw) != expected || owner.Domain != trust.Domain {
		return RecoveryReceipt{}, ErrInvalid
	}
	var opened []*heldLossView
	for _, view := range local {
		if err := ctx.Err(); err != nil {
			return RecoveryReceipt{}, err
		}
		if view.Directory == "" {
			continue
		}
		held, err := openLossView(view.Directory, expected, raw)
		if err != nil {
			continue
		}
		defer held.close()
		inside, err := localfs.Contains(ctx, held.root, parent)
		if err != nil {
			return RecoveryReceipt{}, err
		}
		if inside {
			return RecoveryReceipt{}, ErrInvalid
		}
		opened = append(opened, held)
	}
	// Consult remote catalogs lazily. Readers cannot direct us to other
	// generations or additional objects. Never retry a rejected catalog here.
	matches := make([]func() bool, 0, len(readers))
	for _, reader := range readers {
		matches = append(matches, sync.OnceValue(func() bool {
			b, err := reader.Catalog(ctx, expected, trust)
			return err == nil && bytes.Equal(b, raw)
		}))
	}
	fetch := func(active context.Context, ref Object) ([]byte, error) {
		valid := func(data []byte, err error) bool { return err == nil && len(data) == ref.Bytes && Hash(data) == ref.ID }
		for _, held := range opened {
			if err := active.Err(); err != nil {
				return nil, err
			}
			b, err := read(held.objects, ref.ID, ref.Bytes)
			if valid(b, err) {
				return b, active.Err()
			}
		}
		for i, reader := range readers {
			if err := active.Err(); err != nil {
				return nil, err
			}
			if !matches[i]() {
				continue
			}
			if err := active.Err(); err != nil {
				return nil, err
			}
			b, err := reader.ReadBlob(active, ref)
			if valid(b, err) {
				return b, active.Err()
			}
		}
		if err := active.Err(); err != nil {
			return nil, err
		}
		return nil, ErrIncomplete
	}
	return RecoverCatalogAtProgress(ctx, expected, raw, trust, owner, selection, fetch, parent, name, progress)
}
