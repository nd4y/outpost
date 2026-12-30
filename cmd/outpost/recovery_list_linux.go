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

func listRecovery(ctx context.Context, store, profileFile, expected, output string, trust generation.Trust, owner filekit.Owner, selection generation.RecoverySelection) (recoveryListSummary, error) {
	var summary recoveryListSummary
	if !storage.ID(expected) || owner.Domain != trust.Domain || (store == "") == (profileFile == "") {
		return summary, errUsage
	}
	parent, name, err := openNewDestination(output)
	if err != nil {
		return summary, err
	}
	defer parent.Close()
	dir, err := parent.Open(".")
	if err != nil {
		return summary, err
	}
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return summary, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		return summary, os.ErrPermission
	}

	var list generation.RecoveryList
	if store != "" {
		root, err := localfs.OpenRoot(store)
		if err != nil {
			return summary, err
		}
		defer root.Close()
		if err = localfs.Disjoint(ctx, root, parent); err != nil {
			return summary, err
		}
		list, err = generation.ListMaterialized(ctx, root, expected, trust, owner, selection)
		if err != nil {
			return summary, err
		}
	} else {
		profile, err := loadExternalReader(profileFile, trust)
		if err != nil {
			return summary, err
		}
		// Cold storage needs explicit planning and a separate retrieval window.
		if profile.Archive != nil {
			return summary, errUsage
		}
		backend, err := profile.open(ctx)
		if err != nil {
			return summary, err
		}
		defer backend.Close()
		raw, err := backend.Catalog(ctx, expected, trust)
		if err != nil {
			return summary, externalRecoveryError(err)
		}
		list, err = generation.ListCatalog(ctx, expected, raw, trust, owner, selection, backend.ReadBlob)
		if err != nil {
			return summary, externalRecoveryError(err)
		}
	}

	if err := publishRecoveryList(ctx, parent, dir, name, list); err != nil {
		return summary, err
	}
	return recoveryListSummary{Generation: expected, Listed: len(list.Entries), MetadataOnly: true}, nil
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
