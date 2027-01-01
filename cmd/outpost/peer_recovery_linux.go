package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

var errPeerReleasePending = errors.New("peer restore lease release unconfirmed")

type peerListResult struct {
	Format              string `json:"format"`
	Generation          string `json:"generation"`
	PolicySHA256        string `json:"policySHA256"`
	Listed              int    `json:"listed"`
	MetadataOnly        bool   `json:"metadataOnly"`
	ObjectBytesReceived int64  `json:"objectBytesReceived"`
	CleanupPending      bool   `json:"cleanupPending"`
}

type peerRestoreResult struct {
	Format              string                     `json:"format"`
	Generation          string                     `json:"generation"`
	Version             string                     `json:"version"`
	PolicySHA256        string                     `json:"policySHA256"`
	VerifiedUnix        int64                      `json:"verifiedUnix"`
	ObjectBytesReceived int64                      `json:"objectBytesReceived"`
	CleanupPending      bool                       `json:"cleanupPending"`
	Recovery            generation.RecoveryReceipt `json:"recovery"`
}

func loadPeerRecovery(bootstrap, input, expected string) (worker.Bootstrap, worker.PeerRecoveryRequest, error) {
	var b worker.Bootstrap
	var req worker.PeerRecoveryRequest
	if !filepath.IsAbs(bootstrap) || !filepath.IsAbs(input) || !storage.ID(expected) {
		return b, req, errUsage
	}
	raw, err := worker.ReadPrivate(input, 128<<10)
	if err != nil {
		return b, req, err
	}
	if storage.Decode(bytes.TrimSpace(raw), &req, 128<<10) != nil || req.Format != worker.PeerRecoveryFormat ||
		req.Generation != expected || !storage.ID(req.Tenant) || !storage.ID(req.Domain) || !storage.ID(req.Peer) ||
		!storage.ID(req.Operation) || !storage.ID(req.PolicySHA256) || len(req.Enrollment) == 0 {
		return b, req, errUsage
	}
	b, err = worker.LoadBootstrap(bootstrap)
	if err != nil {
		return b, req, err
	}
	if b.Listen != "" || b.ControlEndpoint != "" || b.ControlIdentity != "" || len(b.Credentials) != 0 ||
		b.StorageCAFile != "" || len(b.ExternalLinkBudgets) != 0 || len(b.ExternalRequestBudgets) != 0 {
		return b, req, worker.ErrDenied
	}
	return b, req, nil
}

// The signed PULL and the private restore audit are different operations.
// The latter is admitted once, before reading owner material or contacting the holder.
func readPeerSelection(ctx context.Context, command string, b worker.Bootstrap, req worker.PeerRecoveryRequest, key, version, output string, observer restoreObservation) (any, error) {
	var result peerRestoreResult
	listing := command == "list-peer" && version == ""
	if !listing && (command != "restore-peer" || !storage.ID(version)) {
		return nil, errUsage
	}
	parent, name, err := openNewDestination(output)
	if err != nil {
		return result, err
	}
	defer parent.Close()
	var dir *os.File
	if listing {
		dir, err = privateSelectionDir(parent)
		if err != nil {
			return nil, err
		}
		defer dir.Close()
	}
	state, err := localfs.OpenRoot(b.Directory)
	if err != nil {
		return result, err
	}
	defer state.Close()
	inside, err := localfs.Contains(ctx, state, parent)
	if err != nil || inside {
		return result, worker.ErrDenied
	}
	keyDir, err := localfs.OpenRoot(filepath.Dir(key))
	if err != nil {
		return result, err
	}
	defer keyDir.Close()
	if inside, err = localfs.Contains(ctx, state, keyDir); err != nil || inside {
		return result, worker.ErrDenied
	}
	owner, err := filekit.ReadOwner(key)
	if err != nil {
		return result, err
	}
	if owner.Domain != req.Domain || len(owner.SigningKey) != 0 {
		return result, worker.ErrDenied
	}
	w, closeReader, err := b.Open(false)
	if err != nil {
		return result, err
	}
	defer closeReader()
	var listed int
	read, err := w.ReadPeerRecovery(ctx, req, func(live context.Context, trust generation.Trust, raw []byte, fetch func(context.Context, generation.Object) ([]byte, error)) error {
		if listing {
			view, err := generation.SelectCatalog(live, req.Generation, raw, trust, owner, generation.RecoverySelection{}, fetch)
			if err != nil {
				return err
			}
			list, err := view.List(live)
			if err != nil {
				return err
			}
			listed = len(list.Entries)
			return publishRecoveryList(live, parent, dir, name, list)
		}
		selection := generation.RecoverySelection{Versions: []string{version}}
		receipt, err := generation.RecoverCatalogAtProgress(live, req.Generation, raw, trust, owner, selection, fetch, parent, name, observer.observer(live))
		if err != nil {
			return err
		}
		if !receipt.CheckpointMatch || receipt.Generation != req.Generation || receipt.Epoch != trust.Epoch {
			return storage.ErrIntegrity
		}
		result = peerRestoreResult{Format: "outpost-peer-restore/v1", Generation: req.Generation, Version: version,
			PolicySHA256: req.PolicySHA256, VerifiedUnix: time.Now().Unix(), Recovery: receipt}
		return nil
	})
	if err != nil {
		if read.CleanupPending {
			return peerRestoreResult{}, errors.Join(errPeerReleasePending, err)
		}
		return peerRestoreResult{}, err
	}
	if listing {
		return peerListResult{Format: "outpost-peer-list/v1", Generation: req.Generation, PolicySHA256: req.PolicySHA256, Listed: listed, MetadataOnly: true,
			ObjectBytesReceived: read.ObjectBytesReceived, CleanupPending: read.CleanupPending}, nil
	}
	result.CleanupPending = read.CleanupPending
	result.ObjectBytesReceived = read.ObjectBytesReceived
	return result, nil
}

func releasePeerRestore(ctx context.Context, b worker.Bootstrap, req worker.PeerRecoveryRequest) (any, error) {
	w, closeReader, err := b.Open(false)
	if err != nil {
		return nil, err
	}
	defer closeReader()
	if err = w.ReleasePeerRecovery(ctx, req); err != nil {
		return nil, errors.Join(errPeerReleasePending, err)
	}
	return map[string]string{"format": "outpost-peer-release/v1", "generation": req.Generation, "operationId": req.Operation, "state": "RELEASED"}, nil
}
