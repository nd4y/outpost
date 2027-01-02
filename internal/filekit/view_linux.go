package filekit

import (
	"context"
	"encoding/json"
	"sort"
)

// SealedKit contains only opaque metadata and the complete physical closure.
// The callback must finish reading objects before WithSealedKits returns.
type SealedKit struct {
	File, Version string
	Format        string
	Root          []byte
	Objects       []Object
}

// WithSealedKits holds one shared maintenance lock across all selected versions
// and their copying. No decryption key or plaintext metadata leaves this API.
// The selection must fit the same metadata budget as aggregate recovery.
func (s *Store) WithSealedKits(ctx context.Context, versions []string, consume func([]SealedKit, func(Object) ([]byte, error)) error) error {
	return s.withSealedKits(ctx, versions, MaxDescriptor, nil, consume)
}

// WithSnapshotKits applies WithSealedKits to one source snapshot. It requires
// one version per file and a single recoverable namespace before calling consume.
func (s *Store) WithSnapshotKits(ctx context.Context, versions []string, consume func([]SealedKit, func(Object) ([]byte, error)) error) error {
	return s.withSealedKits(ctx, versions, MaxDescriptor, newRecoveryNames(), consume)
}

func (s *Store) withSealedKits(ctx context.Context, versions []string, budget descriptorBudget, snapshot *recoveryNames, consume func([]SealedKit, func(Object) ([]byte, error)) error) error {
	if len(versions) == 0 || len(versions) > MaxRecoveryKits || consume == nil {
		return ErrInvalid
	}
	unlock, err := s.lock(ctx, false)
	if err != nil {
		return err
	}
	defer unlock()
	seen := map[string]bool{}
	files := map[string]bool{}
	var kits []SealedKit
	for _, version := range versions {
		if err = ctx.Err(); err != nil {
			return err
		}
		if seen[version] {
			return ErrInvalid
		}
		seen[version] = true
		e, d, err := s.loadVersionWithBudget(ctx, version, &budget)
		if err != nil {
			return err
		}
		if snapshot != nil {
			if files[d.File] {
				return ErrInvalid
			}
			files[d.File] = true
			if err = snapshot.add(d); err != nil {
				return err
			}
		}
		refs, err := dependencies(e, d)
		if err != nil {
			return err
		}
		root, err := json.Marshal(e)
		if err != nil {
			return err
		}
		kit := SealedKit{File: e.File, Version: version, Format: e.Format, Root: root}
		for _, ref := range refs {
			kit.Objects = append(kit.Objects, ref)
		}
		sort.Slice(kit.Objects, func(i, j int) bool { return kit.Objects[i].ID < kit.Objects[j].ID })
		kits = append(kits, kit)
	}
	return consume(kits, func(ref Object) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return s.readObjectContext(ctx, ref)
	})
}
