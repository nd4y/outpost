package main

import (
	"context"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

func restoreFromScope(ctx context.Context, file, digest, expected, dest string, trust generation.Trust, owner filekit.Owner, selection generation.RecoverySelection, observer restoreObservation) (generation.RecoveryReceipt, error) {
	var result generation.RecoveryReceipt
	if !lossAbsolutePath(file) || !lossAbsolutePath(dest) || !storage.ID(expected) || !storage.ID(digest) || owner.Domain != trust.Domain {
		return result, errUsage
	}
	raw, err := worker.ReadPrivate(file, maxReplicaLossInput)
	if err != nil {
		return result, errReplicaLossInput
	}
	scope, inputs, err := decodeExternalLossInput(raw, digest)
	if err != nil {
		return result, err
	}
	parent, name, err := openNewDestination(dest)
	if err != nil {
		return result, err
	}
	defer parent.Close()
	if err = lossOutputOutsideViews(ctx, dest, parent, scope.Holders); err != nil {
		return result, err
	}
	catalog, err := worker.ReadPrivate(scope.Catalog, generation.MaxCatalog)
	if err != nil || storage.Hash(catalog) != expected {
		return result, errReplicaLossInput
	}
	local := make([]generation.LossView, 0, len(scope.Holders))
	for _, holder := range scope.Holders {
		local = append(local, generation.LossView{Holder: holder.Holder, Directory: holder.Directory})
	}
	err = withExternalReaders(ctx, trust, inputs, func(readers []generation.ExternalLossReader, live context.Context) error {
		progress := observer.observer(live)
		restored, e := generation.RecoverFromViewsAtProgress(ctx, expected, catalog, trust, owner, selection, local, readers, parent, name, progress)
		if e != nil {
			return externalRecoveryError(e)
		}
		result = restored
		return nil
	})
	return result, err
}
