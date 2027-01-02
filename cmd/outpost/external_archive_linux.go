package main

import (
	"context"
	"crypto/ed25519"
	"slices"
	"strings"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
	"github.com/nd4y/outpost/internal/worker"
)

type archiveReader struct {
	Planner ed25519.PublicKey     `json:"planner"`
	Policy  storage.ArchivePolicy `json:"policy"`
}

func (a archiveReader) valid(profile storage.Profile) bool {
	return profile.Kind == "s3" && profile.CredentialScope == "namespace" &&
		len(a.Planner) == ed25519.PublicKeySize && a.Policy.Validate() == nil
}

type archivePlanInput struct {
	file   string
	digest string
}

type archiveResult struct {
	Generation       string                  `json:"generation"`
	Version          string                  `json:"version,omitempty"`
	PlanSHA256       string                  `json:"planSHA256"`
	Progress         storage.ArchiveProgress `json:"progress"`
	ProfileAdmission string                  `json:"profileAdmission"`
	OrdinaryRTO      string                  `json:"ordinaryRTO"`
}

func externalArchive(ctx context.Context, profileFile, trustFile, keyFile, planFile, planHash, expected, version string, maxRequests int) (archiveResult, error) {
	var result archiveResult
	if !storage.ID(expected) || !storage.ID(planHash) || version != "" && !storage.ID(version) || maxRequests < 0 {
		return result, errUsage
	}
	raw, err := worker.ReadPrivate(trustFile, 65536)
	if err != nil {
		return result, err
	}
	var trust generation.Trust
	if worker.DecodeInput(raw, &trust, 65536) != nil {
		return result, errUsage
	}
	profile, err := loadExternalReader(profileFile, trust)
	if err != nil {
		return result, err
	}
	if profile.Archive == nil {
		return result, storage.ErrUnsupported
	}
	if maxRequests > profile.Archive.Policy.MaxParts {
		return result, errUsage
	}
	owner, err := filekit.ReadOwner(keyFile)
	if err != nil {
		return result, err
	}
	owner.SigningKey = nil
	plan, err := readArchivePlan(archivePlanInput{file: planFile, digest: planHash}, expected, profile, trust, owner)
	if err != nil {
		return result, err
	}
	backend, err := profile.open(ctx)
	if err != nil {
		return result, err
	}
	defer backend.Close()

	var selection generation.RecoverySelection
	if version != "" {
		selection.Versions = []string{version}
	}
	blobs := archiveBlobs(plan)
	closure, err := archiveClosure(ctx, backend, plan, trust, owner, selection, blobs, profile.Archive.Policy)
	if err != nil {
		return result, externalRecoveryError(err)
	}
	progress, err := backend.RetrieveArchive(ctx, profile.Archive.Policy, closure.parts, closure.hot, maxRequests)
	if err != nil {
		return result, externalRecoveryError(err)
	}
	// A temporary retrieval window says nothing about operational admission.
	return archiveResult{
		Generation: expected, Version: version, PlanSHA256: planHash, Progress: progress,
		ProfileAdmission: "NOT_ADMITTED", OrdinaryRTO: "NOT_APPLICABLE",
	}, nil
}

func readArchivePlan(input archivePlanInput, expected string, profile externalRecoveryProfile, trust generation.Trust, owner filekit.Owner) (upload.Plan, error) {
	if input.file == "" || !storage.ID(input.digest) {
		return upload.Plan{}, errUsage
	}
	raw, err := worker.ReadPrivate(input.file, upload.MaxPlan)
	if err != nil {
		return upload.Plan{}, err
	}
	if storage.Hash(raw) != input.digest {
		return upload.Plan{}, storage.ErrDenied
	}
	plan, err := upload.Verify(raw, upload.Authority{Generation: trust, Planner: profile.Archive.Planner})
	// A derived plan's delegation does not sign its physical part list.
	if err != nil || plan.Format != upload.Format || plan.Generation != expected ||
		plan.Profile != profile.Profile || owner.Domain != trust.Domain {
		return upload.Plan{}, storage.ErrDenied
	}
	return plan, nil
}

func archiveBlobs(plan upload.Plan) map[string]storage.Blob {
	blobs := make(map[string]storage.Blob, len(plan.Blobs))
	for _, blob := range plan.Blobs {
		blobs[blob.Object.ID] = blob
	}
	return blobs
}

type archiveSelection struct {
	catalog []byte
	parts   []generation.Object
	hot     map[string]bool
}

func archiveClosure(ctx context.Context, backend *storage.Backend, plan upload.Plan, trust generation.Trust, owner filekit.Owner, selection generation.RecoverySelection, blobs map[string]storage.Blob, policy storage.ArchivePolicy) (archiveSelection, error) {
	var result archiveSelection
	parts := make(map[string]generation.Object)
	hot := make(map[string]bool)
	var total int64
	admit := func(ctx context.Context, blob storage.Blob, metadata bool) error {
		for _, part := range blob.Parts {
			if err := ctx.Err(); err != nil {
				return err
			}
			if old, exists := parts[part.ID]; exists {
				if old != part {
					return storage.ErrIntegrity
				}
			} else {
				if len(parts) >= policy.MaxParts || int64(part.Bytes) > policy.MaxBytes-total {
					return storage.ErrCapacity
				}
				total += int64(part.Bytes)
				parts[part.ID] = part
			}
			if metadata {
				hot[part.ID] = true
			}
		}
		return ctx.Err()
	}
	// Catalog publication uses this deterministic segmentation. Admit the
	// signed catalog's parts before touching its stored marker or descriptor.
	catalogRef := generation.Object{ID: plan.Generation, Bytes: len(plan.Catalog)}
	catalogBlob, err := storage.Describe(catalogRef, plan.Catalog, plan.Profile.MaxObjectBytes)
	if err != nil {
		return result, err
	}
	if err := admit(ctx, catalogBlob, true); err != nil {
		return result, err
	}
	raw, err := backend.CatalogDescribed(ctx, catalogBlob, trust)
	if err != nil {
		return result, err
	}
	catalog, err := generation.VerifyCatalog(raw, trust)
	if err != nil {
		return result, err
	}
	checked := make(map[string]bool)
	verifyDescriptor := func(ctx context.Context, ref generation.Object, metadata bool) (storage.Blob, error) {
		blob := blobs[ref.ID]
		if blob.Object != ref {
			return blob, storage.ErrIntegrity
		}
		// Accounting uses the signed map, ahead of the provider descriptor
		// and any metadata parts. Shared parts consume allowance only once.
		if err := admit(ctx, blob, metadata); err != nil {
			return blob, err
		}
		if !checked[ref.ID] {
			stored, err := backend.Descriptor(ctx, ref)
			if err != nil {
				return blob, err
			}
			if !slices.Equal(stored.Parts, blob.Parts) {
				return blob, storage.ErrIntegrity
			}
			checked[ref.ID] = true
		}
		return blob, ctx.Err()
	}
	// Reads during planning are confined to authenticated kit metadata. Payload
	// is left unread until after the delayed access window is available.
	versions, err := generation.PlanRecoveryCatalogVersions(ctx, plan.Generation, raw, trust, owner, selection, func(ctx context.Context, ref generation.Object) ([]byte, error) {
		blob, err := verifyDescriptor(ctx, ref, true)
		if err != nil {
			return nil, err
		}
		return backend.ReadDescribed(ctx, blob)
	})
	if err != nil {
		return result, err
	}
	selected := make(map[string]bool, len(versions))
	for _, version := range versions {
		selected[version] = true
	}
	for _, kit := range catalog.Kits {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		if !selected[kit.Version] {
			continue
		}
		delete(selected, kit.Version)
		for _, ref := range kit.Objects {
			if _, err := verifyDescriptor(ctx, ref, false); err != nil {
				return result, err
			}
		}
	}
	if len(selected) != 0 {
		return result, storage.ErrIntegrity
	}
	ordered := make([]generation.Object, 0, len(parts))
	for _, part := range parts {
		ordered = append(ordered, part)
	}
	slices.SortFunc(ordered, func(a, b generation.Object) int { return strings.Compare(a.ID, b.ID) })
	return archiveSelection{catalog: raw, parts: ordered, hot: hot}, ctx.Err()
}
