package generation

import (
	"context"
	"encoding/json"
	"os"

	"github.com/nd4y/outpost/internal/filekit"
)

const RecoveryListFormat = "outpost-recovery-list-1"

// RecoveryList is a private owner view of a selected generation. It makes
// no claim about the presence or readability of file contents.
type RecoveryList struct {
	Format           string                  `json:"format"`
	Generation       string                  `json:"generation"`
	Epoch            uint64                  `json:"epoch"`
	Sequence         uint64                  `json:"sequence"`
	SnapshotUnix     int64                   `json:"snapshotUnix"`
	ParentCheckpoint string                  `json:"parentCheckpoint,omitempty"`
	Entries          []filekit.RecoveryEntry `json:"entries"`
}

// ListMaterialized reads a retained replica through a caller-owned root.
// It requires neither the worker index nor a running service.
func ListMaterialized(ctx context.Context, root *os.Root, expected string, trust Trust, owner filekit.Owner, selection RecoverySelection) (RecoveryList, error) {
	if err := ctx.Err(); err != nil {
		return RecoveryList{}, err
	}
	if root == nil || !validID(expected) || owner.Domain != trust.Domain {
		return RecoveryList{}, ErrInvalid
	}
	raw, err := read(root, "catalogs/"+expected, MaxCatalog)
	if err != nil {
		return RecoveryList{}, err
	}
	return ListCatalog(ctx, expected, raw, trust, owner, selection, func(ctx context.Context, o Object) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return read(root, "objects/"+o.ID, o.Bytes)
	})
}

// ListCatalog authenticates a pinned catalog and selected descriptors before
// returning names. The fetcher receives only envelope and descriptor requests.
func ListCatalog(ctx context.Context, expected string, raw []byte, trust Trust, owner filekit.Owner, selection RecoverySelection, fetch func(context.Context, Object) ([]byte, error)) (RecoveryList, error) {
	if err := ctx.Err(); err != nil {
		return RecoveryList{}, err
	}
	if len(raw) > MaxCatalog {
		return RecoveryList{}, ErrInvalid
	}
	c, kits, readObject, err := recoveryMaterial(ctx, expected, raw, trust, owner, selection, fetch)
	if err != nil {
		return RecoveryList{}, err
	}

	// Bind every selected envelope to the catalog before directory filtering
	// can hide it. ListRecovery then authenticates the complete envelopes and
	// verifies their identities against the decrypted descriptors.
	files := make(map[string]string, len(c.Kits))
	for _, k := range c.Kits {
		if _, exists := files[k.Version]; exists {
			return RecoveryList{}, ErrInvalid
		}
		files[k.Version] = k.File
	}
	for _, k := range kits {
		if err := ctx.Err(); err != nil {
			return RecoveryList{}, err
		}
		var envelope filekit.Envelope
		if err := json.Unmarshal(k.Root, &envelope); err != nil || envelope.Version != k.Version || envelope.File != files[k.Version] {
			return RecoveryList{}, ErrInvalid
		}
	}
	entries, err := filekit.ListRecovery(ctx, owner, kits, readObject, selection.Directory)
	if err != nil {
		return RecoveryList{}, err
	}
	return RecoveryList{
		Format: RecoveryListFormat, Generation: expected, Epoch: c.Epoch, Sequence: c.Sequence,
		SnapshotUnix: c.SnapshotUnix, ParentCheckpoint: c.Parent, Entries: entries,
	}, nil
}
