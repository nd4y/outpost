package management

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

const RetainedVolumePreviewFormat = "outpost-management-preview-with-retained-peer-volume-1"

type RetainedVolumeRequest struct {
	Mutation SignedMutation      `json:"mutation"`
	Route    control.Replication `json:"route"`
	Catalogs [][]byte            `json:"catalogs"`
}

// This is the union of encrypted dependencies in one observed inventory.
// It cannot predict later publications, retries or reuse at the destination.
type DeclaredRetainedVolume struct {
	Route             control.Replication `json:"route"`
	Generations       []string            `json:"generations"`
	UniqueObjectBytes int64               `json:"uniqueObjectBytes"`
	UniqueObjects     int                 `json:"uniqueObjects"`
	CatalogBytes      int                 `json:"catalogBytes"`
	ReportSequence    uint64              `json:"reportSequence"`
	ObservedUnix      int64               `json:"observedUnix"`
}

type RetainedVolumePreview struct {
	Format         string                 `json:"format"`
	Preview        Preview                `json:"preview"`
	UploadVolumes  []DeclaredUploadVolume `json:"uploadVolumes"`
	RetainedVolume DeclaredRetainedVolume `json:"retainedVolume"`
}

// The standard Go decoder also accepts arrays of numbers for []byte,
// treats null as a zero value and accepts case-folded field names. Check
// the transport shape independently of catalog and policy signatures.
func checkRetainedVolumeFields(raw []byte, input RetainedVolumeRequest) error {
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 3 {
		return ErrInvalid
	}
	mutation, mok := fields["mutation"].(map[string]any)
	route, rok := fields["route"].(map[string]any)
	catalogs, cok := fields["catalogs"].([]any)
	if !mok || !rok || !cok || !validRetainedCatalogSizes(input.Catalogs) || len(catalogs) != len(input.Catalogs) {
		return ErrInvalid
	}
	for _, field := range []string{"operationId", "reason", "document", "expectedRevision"} {
		if mutation[field] == nil {
			return ErrInvalid
		}
	}
	if digest, present := mutation["previewDigest"]; present {
		if digest == nil || !storage.ID(input.Mutation.PreviewDigest) {
			return ErrInvalid
		}
		delete(mutation, "previewDigest")
	}
	if len(mutation) != 4 {
		return ErrInvalid
	}
	// Base64 values must have canonical padding and contain no line breaks.
	if !matchesEncodedBytes(mutation["document"], input.Mutation.Document) {
		return ErrInvalid
	}
	for i, rawCatalog := range catalogs {
		if !matchesEncodedBytes(rawCatalog, input.Catalogs[i]) {
			return ErrInvalid
		}
	}
	for _, field := range []string{"domain", "from", "to", "mode", "epoch", "peerRevision"} {
		if route[field] == nil {
			return ErrInvalid
		}
	}
	if repair, present := route["repair"]; present {
		if _, ok := repair.(bool); !ok {
			return ErrInvalid
		}
		delete(route, "repair")
	}
	if len(route) != 6 {
		return ErrInvalid
	}
	return nil
}

func matchesEncodedBytes(value any, data []byte) bool {
	s, ok := value.(string)
	if !ok || len(data) == 0 || len(s) != base64.StdEncoding.EncodedLen(len(data)) {
		return false
	}
	// The typed decoder already decoded every byte. Only padding bits
	// can still differ at this length. Check just the final quantum.
	n := len(data) % 3
	return n == 0 || s[len(s)-4:] == base64.StdEncoding.EncodeToString(data[len(data)-n:])
}

func validRetainedCatalogSizes(catalogs [][]byte) bool {
	if len(catalogs) == 0 || len(catalogs) > generation.MaxGenerations {
		return false
	}
	remaining := generation.MaxCatalog
	for _, raw := range catalogs {
		if len(raw) == 0 || len(raw) > remaining {
			return false
		}
		remaining -= len(raw)
	}
	return true
}

// Use the same signed rule, endpoint enrollments, pending changes, freshness
// window and registry snapshot as an individual derived job. The first
// catalog identifies that job. Every other catalog must match the same report.
func (r *Registry) admitRetainedVolume(ctx context.Context, state registryState, tenant string, cfg control.Config, request *RetainedVolumeRequest, now time.Time, maxAge time.Duration) (peerVolumeAdmission, error) {
	if !validRetainedCatalogSizes(request.Catalogs) {
		return peerVolumeAdmission{}, ErrInvalid
	}
	route := request.Route
	domain, ok := cfg.DomainByID(route.Domain)
	if !ok || !safe(route.Epoch) || !safe(route.PeerRevision) || !slices.Contains(cfg.Replication, route) {
		return peerVolumeAdmission{}, ErrDenied
	}
	first := request.Catalogs[0]
	job := route.Job(domain.Trust, storage.Hash(first))
	admitted, err := r.admitPeerVolume(ctx, state, tenant, cfg, &PeerVolumeRequest{PeerOperation: job.Operation, Catalog: first}, now, maxAge)
	if err != nil {
		return peerVolumeAdmission{}, err
	}
	if admitted.inventory == nil || admitted.volume.From != route.From || admitted.volume.To != route.To || admitted.volume.Mode != route.Mode || admitted.volume.Domain != route.Domain {
		return peerVolumeAdmission{}, ErrDenied
	}
	return admitted, nil
}

// Verify catalogs and build the object union outside the registry lock.
// Retention may have removed intervening versions. Check a predecessor only
// when it remains in the same inventory, and never infer absent versions.
func (r *Registry) retainedVolume(ctx context.Context, cfg control.Config, admitted peerVolumeAdmission, request *RetainedVolumeRequest) (DeclaredRetainedVolume, error) {
	report := admitted.inventory
	if report == nil || len(report.Generations) != len(request.Catalogs) {
		return DeclaredRetainedVolume{}, ErrUnavailable
	}
	inventory := make(map[string]Generation, len(report.Generations))
	sequences := make(map[uint64]string, len(report.Generations))
	for _, item := range report.Generations {
		if item.Target != request.Route.From || item.Status != "COMPLETE" || item.MetadataState != "" || sequences[item.Sequence] != "" {
			return DeclaredRetainedVolume{}, ErrUnavailable
		}
		inventory[item.Generation] = item
		sequences[item.Sequence] = item.Generation
	}
	explicit := make(map[string]bool, len(cfg.Jobs))
	for _, job := range cfg.Jobs {
		explicit[job.Operation] = true
	}
	out := DeclaredRetainedVolume{Route: request.Route, ReportSequence: report.Sequence, ObservedUnix: report.ObservedUnix}
	seen := make(map[string]int)
	provided := make(map[string]bool, len(inventory))
	for _, raw := range request.Catalogs {
		if err := ctx.Err(); err != nil {
			return DeclaredRetainedVolume{}, err
		}
		id := storage.Hash(raw)
		item, ok := inventory[id]
		if !ok || provided[id] || explicit[request.Route.Job(admitted.trust, id).Operation] {
			return DeclaredRetainedVolume{}, ErrDenied
		}
		provided[id] = true
		objects, err := generation.Dependencies(raw, admitted.trust)
		if err != nil || uint64(len(objects)) != item.Objects {
			return DeclaredRetainedVolume{}, ErrDenied
		}
		var header struct {
			Sequence     uint64 `json:"sequence"`
			SnapshotUnix int64  `json:"snapshotUnix"`
			Parent       string `json:"parentCheckpoint"`
		}
		if json.Unmarshal(raw, &header) != nil || header.Sequence != item.Sequence || header.SnapshotUnix != item.CreatedUnix {
			return DeclaredRetainedVolume{}, ErrDenied
		}
		if parent, ok := inventory[header.Parent]; ok && parent.Sequence != item.Sequence-1 {
			return DeclaredRetainedVolume{}, ErrDenied
		}
		if previous, ok := sequences[item.Sequence-1]; ok && header.Parent != previous {
			return DeclaredRetainedVolume{}, ErrDenied
		}
		for _, object := range objects {
			if err := ctx.Err(); err != nil {
				return DeclaredRetainedVolume{}, err
			}
			if size, exists := seen[object.ID]; exists {
				if size != object.Bytes {
					return DeclaredRetainedVolume{}, ErrDenied
				}
				continue
			}
			if object.Bytes <= 0 || int64(object.Bytes) > MaxSafeInteger-out.UniqueObjectBytes {
				return DeclaredRetainedVolume{}, ErrInvalid
			}
			seen[object.ID] = object.Bytes
			out.UniqueObjectBytes += int64(object.Bytes)
		}
		out.Generations = append(out.Generations, id)
		out.CatalogBytes += len(raw)
	}
	if len(provided) != len(inventory) {
		return DeclaredRetainedVolume{}, ErrUnavailable
	}
	out.UniqueObjects = len(seen)
	slices.Sort(out.Generations)
	if err := r.checkRetentionRevision(ctx, admitted.revision); err != nil {
		return DeclaredRetainedVolume{}, err
	}
	if time.Now().Unix() >= admitted.expiresUnix {
		return DeclaredRetainedVolume{}, ErrDenied
	}
	return out, nil
}
