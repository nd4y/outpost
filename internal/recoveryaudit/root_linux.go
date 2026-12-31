package recoveryaudit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/statefile"
)

// openRecoveryAudit pins an existing private directory before the caller can
// take a statefile lock or write a record. External recoveries have no local
// store. The caller owns the returned descriptor.
func openRecoveryAudit(ctx context.Context, dir, store, output string) (*statefile.Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	audit, err := localfs.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer audit.Close()
	info, err := audit.Stat(".")
	if err != nil {
		return nil, err
	}
	if info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, os.ErrPermission
	}
	if store != "" {
		source, err := localfs.OpenRoot(store)
		if err != nil {
			return nil, err
		}
		defer source.Close()
		if err := localfs.Disjoint(ctx, audit, source); err != nil {
			return nil, err
		}
	}
	if err := checkRecoveryAuditOutput(ctx, audit, output); err != nil {
		return nil, err
	}
	return statefile.OpenAt(audit, ".", 4096, false)
}

func checkRecoveryAuditOutput(ctx context.Context, audit *os.Root, output string) error {
	dest, err := localfs.OpenRoot(output)
	if err == nil {
		defer dest.Close()
		return localfs.Disjoint(ctx, audit, dest)
	}
	if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
		return err
	}

	// A file or new leaf cannot contain the audit directory. Only reject a
	// parent at or below audit, so siblings under a common parent are valid.
	parent, err := localfs.OpenRoot(filepath.Dir(output))
	if err != nil {
		return err
	}
	defer parent.Close()
	inside, err := localfs.Contains(ctx, audit, parent)
	if err != nil {
		return err
	}
	if inside {
		return localfs.ErrBoundary
	}
	info, err := localfs.Stat(parent, filepath.Base(output))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return localfs.ErrBoundary
	}
	return nil
}
