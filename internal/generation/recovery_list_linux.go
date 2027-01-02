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

// RecoveryView holds authenticated envelopes and an object reader restricted to
// this selection. The caller must keep the retained view or external reader open
// until List or ExportKitAt returns. Payload has not been read at selection time.
type RecoveryView struct {
	header    RecoveryList
	owner     filekit.Owner
	kits      []filekit.RecoveryKit
	read      filekit.ObjectReader
	directory string
	version   string
}

// SelectMaterialized reads a retained replica through a caller-owned root.
// It requires neither the worker index nor a running service.
func SelectMaterialized(ctx context.Context, root *os.Root, expected string, trust Trust, owner filekit.Owner, selection RecoverySelection) (RecoveryView, error) {
	if err := ctx.Err(); err != nil {
		return RecoveryView{}, err
	}
	if root == nil || !validID(expected) || owner.Domain != trust.Domain {
		return RecoveryView{}, ErrInvalid
	}
	raw, err := read(root, "catalogs/"+expected, MaxCatalog)
	if err != nil {
		return RecoveryView{}, err
	}
	return SelectCatalog(ctx, expected, raw, trust, owner, selection, func(ctx context.Context, o Object) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return read(root, "objects/"+o.ID, o.Bytes)
	})
}

// SelectCatalog authenticates a pinned catalog and binds each selected root to
// its exact file and version. List and ExportKitAt then verify the descriptors.
func SelectCatalog(ctx context.Context, expected string, raw []byte, trust Trust, owner filekit.Owner, selection RecoverySelection, fetch func(context.Context, Object) ([]byte, error)) (RecoveryView, error) {
	if err := ctx.Err(); err != nil {
		return RecoveryView{}, err
	}
	if len(raw) > MaxCatalog {
		return RecoveryView{}, ErrInvalid
	}
	c, kits, readObject, err := recoveryMaterial(ctx, expected, raw, trust, owner, selection, fetch)
	if err != nil {
		return RecoveryView{}, err
	}

	// Bind every selected envelope to the catalog before directory filtering
	// can hide it. Both operations authenticate the complete envelopes and
	// verify their identities against the decrypted descriptors.
	files := make(map[string]string, len(c.Kits))
	for _, k := range c.Kits {
		if _, exists := files[k.Version]; exists {
			return RecoveryView{}, ErrInvalid
		}
		files[k.Version] = k.File
	}
	for _, k := range kits {
		if err := ctx.Err(); err != nil {
			return RecoveryView{}, err
		}
		var envelope filekit.Envelope
		if err := json.Unmarshal(k.Root, &envelope); err != nil || envelope.Version != k.Version || envelope.File != files[k.Version] {
			return RecoveryView{}, ErrInvalid
		}
	}
	owner.SigningKey = nil
	view := RecoveryView{
		header: RecoveryList{Format: RecoveryListFormat, Generation: expected, Epoch: c.Epoch,
			Sequence: c.Sequence, SnapshotUnix: c.SnapshotUnix, ParentCheckpoint: c.Parent},
		owner: owner, kits: kits, read: readObject, directory: selection.Directory,
	}
	if len(selection.Versions) == 1 && selection.Directory == "" {
		view.version = selection.Versions[0]
	}
	return view, nil
}

// ExportKitAt requires an explicit single version even in a one-file catalog.
// Never turn an empty or directory selection into an export of the first file.
func (v RecoveryView) ExportKitAt(ctx context.Context, parent *os.Root, name string, options filekit.ExportOptions) error {
	if v.read == nil || !validID(v.version) || len(v.kits) != 1 || v.kits[0].Version != v.version {
		return ErrInvalid
	}
	return filekit.ExportRecoveryKitAt(ctx, v.owner, v.kits[0], v.read, parent, name, options)
}

// List authenticates metadata without fetching any file payload.
func (v RecoveryView) List(ctx context.Context) (RecoveryList, error) {
	if v.read == nil {
		return RecoveryList{}, ErrInvalid
	}
	entries, err := filekit.ListRecovery(ctx, v.owner, v.kits, v.read, v.directory)
	if err != nil {
		return RecoveryList{}, err
	}
	v.header.Entries = entries
	return v.header, nil
}
