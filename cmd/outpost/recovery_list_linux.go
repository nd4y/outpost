package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"

	"golang.org/x/sys/unix"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/storage"
)

// Only the private report contains decrypted names. A listing is not a
// verification receipt: file data may have been lost since publication.
type recoveryListSummary struct {
	Generation   string `json:"generation"`
	Listed       int    `json:"listed"`
	MetadataOnly bool   `json:"metadataOnly"`
}

type recoveryKitSummary struct {
	Generation string `json:"generation"`
	Version    string `json:"version"`
	Exported   bool   `json:"exported"`
}

// A nil export requests a private metadata listing. For an export the caller
// must explicitly name exactly one version. Both operations share the same
// pinned source, private output and no-replacement rules.
func writeOwnerSelection(ctx context.Context, store, profileFile, expected, output string, trust generation.Trust, owner filekit.Owner, selection generation.RecoverySelection, export *filekit.ExportOptions) (any, error) {
	if !storage.ID(expected) || owner.Domain != trust.Domain || (store == "") == (profileFile == "") {
		return nil, errUsage
	}
	if export != nil && (len(selection.Versions) != 1 || selection.Directory != "" || !storage.ID(selection.Versions[0])) {
		return nil, errUsage
	}
	parent, name, err := openNewDestination(output)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	dir, err := privateSelectionDir(parent)
	if err != nil {
		return nil, err
	}
	defer dir.Close()

	var view generation.RecoveryView
	if store != "" {
		root, err := localfs.OpenRoot(store)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		if err = localfs.Disjoint(ctx, root, parent); err != nil {
			return nil, err
		}
		view, err = generation.SelectMaterialized(ctx, root, expected, trust, owner, selection)
		if err != nil {
			return nil, err
		}
	} else {
		profile, err := loadExternalReader(profileFile, trust)
		if err != nil {
			return nil, err
		}
		// Cold storage needs explicit planning and a separate retrieval window.
		if profile.Archive != nil {
			return nil, errUsage
		}
		backend, err := profile.open(ctx)
		if err != nil {
			return nil, err
		}
		defer backend.Close()
		raw, err := backend.Catalog(ctx, expected, trust)
		if err != nil {
			return nil, externalRecoveryError(err)
		}
		view, err = generation.SelectCatalog(ctx, expected, raw, trust, owner, selection, backend.ReadBlob)
		if err != nil {
			return nil, externalRecoveryError(err)
		}
	}

	if export != nil {
		if err = view.ExportKitAt(ctx, parent, name, *export); err != nil {
			if profileFile != "" {
				return nil, externalRecoveryError(err)
			}
			return nil, err
		}
		return recoveryKitSummary{Generation: expected, Version: selection.Versions[0], Exported: true}, nil
	}
	list, err := view.List(ctx)
	if err != nil {
		if profileFile != "" {
			return nil, externalRecoveryError(err)
		}
		return nil, err
	}
	if err := publishRecoveryList(ctx, parent, dir, name, list); err != nil {
		return nil, err
	}
	return recoveryListSummary{Generation: expected, Listed: len(list.Entries), MetadataOnly: true}, nil
}

// Verify the directory descriptor used for the final rename.
func privateSelectionDir(parent *os.Root) (*os.File, error) {
	dir, err := parent.Open(".")
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		dir.Close()
		return nil, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		dir.Close()
		return nil, os.ErrPermission
	}
	return dir, nil
}

// Publish a single complete private file without replacing an earlier selection.
func publishRecoveryList(ctx context.Context, parent *os.Root, dir *os.File, name string, list generation.RecoveryList) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	stage := ".outpost-list-" + hex.EncodeToString(nonce[:])
	out, err := localfs.OpenFile(parent, stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer parent.Remove(stage)
	err = json.NewEncoder(out).Encode(list)
	if err == nil {
		err = out.Sync()
	}
	closeErr := out.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	fd := int(dir.Fd())
	if err = unix.Renameat2(fd, stage, fd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return dir.Sync()
}
