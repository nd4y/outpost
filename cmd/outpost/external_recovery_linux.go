package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
	"github.com/nd4y/outpost/internal/worker"
)

const externalRecoveryFormat = "outpost-external-recovery-1"

type externalRecoveryProfile struct {
	Format         string          `json:"format"`
	Target         string          `json:"target"`
	Profile        storage.Profile `json:"profile"`
	CredentialFile string          `json:"credentialFile"`
	CAFile         string          `json:"caFile,omitempty"`
	Archive        *archiveReader  `json:"archive,omitempty"`
}

func readExternalReader(profileFile string) (externalRecoveryProfile, error) {
	var profile externalRecoveryProfile
	raw, err := worker.ReadPrivate(profileFile, 65536)
	if err != nil {
		return profile, err
	}
	return decodeExternalReader(raw)
}

func decodeExternalReader(raw []byte) (externalRecoveryProfile, error) {
	var profile externalRecoveryProfile
	if worker.DecodeInput(raw, &profile, 65536) != nil || profile.Format != externalRecoveryFormat ||
		profile.Profile.Validate() != nil || profile.Profile.ID() != profile.Target || !filepath.IsAbs(profile.CredentialFile) ||
		(profile.CAFile != "" && !filepath.IsAbs(profile.CAFile)) || profile.Archive != nil && !profile.Archive.valid(profile.Profile) {
		return profile, errUsage
	}
	return profile, nil
}

func loadExternalReader(profileFile string, trust generation.Trust) (externalRecoveryProfile, error) {
	profile, err := readExternalReader(profileFile)
	if err != nil {
		return profile, err
	}
	if profile.Profile.Namespace != storage.Hash([]byte(trust.Domain+"/"+trust.Repository)) {
		return profile, storage.ErrDenied
	}
	return profile, nil
}

func (p externalRecoveryProfile) open(ctx context.Context) (*storage.Backend, error) {
	reader := worker.Bootstrap{StorageCAFile: p.CAFile, Credentials: map[string]string{p.Target: p.CredentialFile}}
	return reader.Resolve(ctx, p.Profile)
}

func openExternalReader(ctx context.Context, profileFile string, trust generation.Trust) (*storage.Backend, error) {
	profile, err := loadExternalReader(profileFile, trust)
	if err != nil {
		return nil, err
	}
	return profile.open(ctx)
}

func restoreExternal(ctx context.Context, profileFile, expected, dest string, trust generation.Trust, owner filekit.Owner, selection generation.RecoverySelection, archiveInput archivePlanInput, observer restoreObservation) (generation.RecoveryReceipt, error) {
	var result generation.RecoveryReceipt
	if !storage.ID(expected) || owner.Domain != trust.Domain {
		return result, errUsage
	}
	parent, name, err := openNewDestination(dest)
	if err != nil {
		return result, err
	}
	defer parent.Close()
	profile, err := loadExternalReader(profileFile, trust)
	if err != nil {
		return result, err
	}
	var plan upload.Plan
	if profile.Archive != nil {
		plan, err = readArchivePlan(archiveInput, expected, profile, trust, owner)
		if err != nil {
			return result, err
		}
	} else if archiveInput.file != "" || archiveInput.digest != "" {
		return result, errUsage
	}
	backend, err := profile.open(ctx)
	if err != nil {
		return result, err
	}
	defer backend.Close()
	var catalog []byte
	fetch := backend.ReadBlob
	if profile.Archive != nil {
		blobs := archiveBlobs(plan)
		closure, err := archiveClosure(ctx, backend, plan, trust, owner, selection, blobs, profile.Archive.Policy)
		if err != nil {
			return result, externalRecoveryError(err)
		}
		progress, err := backend.RetrieveArchive(ctx, profile.Archive.Policy, closure.parts, closure.hot, 0)
		if err != nil {
			return result, externalRecoveryError(err)
		}
		if !progress.Ready {
			return result, storage.ErrUnavailable
		}
		catalog = closure.catalog
		// Recover from the same physical descriptions that passed the window
		// check. The catalog/part/content verification still runs on readback.
		fetch = func(ctx context.Context, ref generation.Object) ([]byte, error) {
			blob := blobs[ref.ID]
			if blob.Object != ref {
				return nil, storage.ErrIntegrity
			}
			return backend.ReadDescribed(ctx, blob)
		}
	} else {
		catalog, err = backend.Catalog(ctx, expected, trust)
		if err != nil {
			return result, externalRecoveryError(err)
		}
	}
	progress, cancel := observer.externalObserver(ctx, backend.CredentialExpiry())
	defer cancel()
	result, err = generation.RecoverCatalogAtProgress(ctx, expected, catalog, trust, owner, selection, fetch, parent, name, progress)
	return result, externalRecoveryError(err)
}

func auditExternal(ctx context.Context, profileFile, trustFile, expected, output string) (storage.GenerationAudit, error) {
	var report storage.GenerationAudit
	if !storage.ID(expected) {
		return report, errUsage
	}
	var parent *os.Root
	var name string
	if output != "" {
		var err error
		parent, name, err = openNewDestination(output)
		if err != nil {
			return report, err
		}
		defer parent.Close()
	}
	raw, err := worker.ReadPrivate(trustFile, 65536)
	if err != nil {
		return report, err
	}
	var trust generation.Trust
	if worker.DecodeInput(raw, &trust, 65536) != nil {
		return report, errUsage
	}
	backend, err := openExternalReader(ctx, profileFile, trust)
	if err != nil {
		return report, err
	}
	defer backend.Close()
	report, auditErr := backend.AuditGeneration(ctx, expected, trust)
	if parent != nil && report.Format != "" {
		encoded, err := json.Marshal(report)
		if err != nil {
			return report, err
		}
		if err = writeNewAt(parent, name, encoded); err != nil {
			return report, err
		}
	}
	return report, externalRecoveryError(auditErr)
}

func externalRecoveryError(err error) error {
	if storage.Missing(err) || errors.Is(err, generation.ErrInvalid) || errors.Is(err, generation.ErrRollback) {
		return errors.Join(generation.ErrIncomplete, err)
	}
	return err
}
