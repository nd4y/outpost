package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

func bootstrapPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

func bootstrapWorker(ctx context.Context, store, template, policy, node, approved, output string, apply bool) (any, error) {
	p, err := worker.PlanBootstrap(ctx, store, template, policy, node)
	if err != nil {
		return nil, err
	}
	digest, revision := p.Digest(), p.Revision()
	if apply {
		if err = applyWorkerBootstrap(ctx, p, store, approved, output); err != nil {
			return nil, err
		}
	}
	return map[string]any{
		"node": node, "planSHA256": digest, "configurationRevision": revision,
		"initialized": apply, "configurationAccepted": apply,
	}, nil
}

func applyWorkerBootstrap(ctx context.Context, p *worker.Installation, store, approved, output string) error {
	// Check the destination before enrolling the volume. Hold the parent for
	// exclusive creation, including when a second caller races the same plan.
	parent, name, err := openNewDestination(output)
	if err != nil {
		return err
	}
	defer parent.Close()
	volume, err := localfs.OpenRoot(store)
	if err != nil {
		return err
	}
	defer volume.Close()
	inside, err := localfs.Contains(ctx, volume, parent)
	if err != nil {
		return err
	}
	if inside {
		return errUsage
	}
	b, err := p.Enroll(ctx, approved)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if err = writeNewAt(parent, name, raw); err != nil {
		return err
	}
	written, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	// The installed worker will open the original path, not our held directory.
	// Check both identity and contents before activation and before reporting it.
	visible := func() error {
		root, err := localfs.OpenRoot(filepath.Dir(output))
		if err != nil {
			return err
		}
		defer root.Close()
		found, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if !os.SameFile(written, found) {
			return storage.ErrConflict
		}
		data, err := worker.ReadPrivateAt(root, name, 65536)
		if err != nil {
			return err
		}
		if !bytes.Equal(data, raw) {
			return storage.ErrConflict
		}
		return nil
	}
	if err = visible(); err != nil {
		return err
	}
	if err = p.Activate(ctx, b); err != nil {
		return err
	}
	return visible()
}
