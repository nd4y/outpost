package filekit

import "context"

// RecoveryEntry contains only the authenticated metadata needed to select a
// version. Names are relative to the dataset and may include hard-link aliases.
type RecoveryEntry struct {
	File    string   `json:"file"`
	Version string   `json:"version"`
	Names   []string `json:"names"`
	Kind    string   `json:"kind"`
	Size    int64    `json:"size"`
}

// ListRecovery applies the same name selection and collision checks as a
// restore. It reads descriptor parts only and does not verify payload availability.
func ListRecovery(ctx context.Context, owner Owner, kits []RecoveryKit, read ObjectReader, directory string) ([]RecoveryEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if directory != "" && !safeName(directory) {
		return nil, ErrInvalid
	}
	var versions []string
	ds, err := loadSelectedRecoveryDescriptors(ctx, owner, kits, read, directory, &versions)
	if err != nil {
		return nil, err
	}
	if _, _, err := validateSet(ds); err != nil {
		return nil, err
	}
	entries := make([]RecoveryEntry, len(ds))
	for i, d := range ds {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		kind := d.Kind
		if kind == "" {
			kind = "file"
		}
		entries[i] = RecoveryEntry{
			File: d.File, Version: versions[i], Names: d.Names, Kind: kind, Size: d.Size,
		}
	}
	return entries, nil
}
