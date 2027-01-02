package management

import (
	"context"
	"encoding/json"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

const PeerVolumePreviewFormat = "outpost-management-preview-with-peer-volume-1"

type PeerVolumeRequest struct {
	Mutation      SignedMutation `json:"mutation"`
	PeerOperation string         `json:"peerOperation"`
	Catalog       []byte         `json:"catalog"`
}

// DeclaredPeerVolume sizes one exact catalog before destination reuse.
type DeclaredPeerVolume struct {
	Operation         string `json:"operationId"`
	Domain            string `json:"domain"`
	Generation        string `json:"generation"`
	From              string `json:"from"`
	To                string `json:"to"`
	Mode              string `json:"mode"`
	UniqueObjectBytes int64  `json:"uniqueObjectBytes"`
	UniqueObjects     int    `json:"uniqueObjects"`
	CatalogBytes      int    `json:"catalogBytes"`
}

type PeerVolumePreview struct {
	Format        string                 `json:"format"`
	Preview       Preview                `json:"preview"`
	UploadVolumes []DeclaredUploadVolume `json:"uploadVolumes"`
	PeerVolume    DeclaredPeerVolume     `json:"peerVolume"`
}

type configPreviewDetails struct {
	uploadVolumes    []DeclaredUploadVolume
	peer             *PeerVolumeRequest
	peerVolume       DeclaredPeerVolume
	retained         *RetainedVolumeRequest
	retainedVolume   DeclaredRetainedVolume
	routeDomain      string
	routePermissions []Change
}

type peerVolumeAdmission struct {
	volume      DeclaredPeerVolume
	trust       generation.Trust
	revision    uint64
	expiresUnix int64
	retained    *Generation
	inventory   *Report
}

// A caller may name either a signed job or the exact job the worker would
// derive from a signed replication rule and this catalog. Never let a rule
// shadow an explicit assignment, including an upload or a repair.
func peerVolumeJob(cfg control.Config, request *PeerVolumeRequest) (control.Job, bool, error) {
	var job control.Job
	for _, candidate := range cfg.Jobs {
		if candidate.Operation == request.PeerOperation {
			job = candidate
			break
		}
	}
	derived := false
	if len(cfg.Replication) > 0 {
		id := storage.Hash(request.Catalog)
		for _, rule := range cfg.Replication {
			d, ok := cfg.DomainByID(rule.Domain)
			if !ok {
				return control.Job{}, false, ErrDenied
			}
			candidate := rule.Job(d.Trust, id)
			if candidate.Operation != request.PeerOperation {
				continue
			}
			if job.Operation != "" {
				return control.Job{}, false, ErrDenied
			}
			job, derived = candidate, true
		}
	}
	if (job.Kind != "push" && job.Kind != "pull") || job.Repair != "" ||
		(cfg.Node != job.Executor && cfg.Node != job.Peer) {
		return control.Job{}, false, ErrDenied
	}
	return job, derived, nil
}

func (r *Registry) admitPeerVolume(ctx context.Context, state registryState, tenant string, cfg control.Config, request *PeerVolumeRequest, now time.Time, maxAge time.Duration) (peerVolumeAdmission, error) {
	if !storage.ID(request.PeerOperation) || len(request.Catalog) == 0 || len(request.Catalog) > generation.MaxCatalog {
		return peerVolumeAdmission{}, ErrInvalid
	}
	job, derived, err := peerVolumeJob(cfg, request)
	if err != nil {
		return peerVolumeAdmission{}, err
	}
	domain, ok := cfg.DomainByID(job.Domain)
	if !ok || !cfg.DomainActive(job.Domain, now) {
		return peerVolumeAdmission{}, ErrDenied
	}
	from, to := job.Executor, job.Peer
	if job.Kind == "pull" {
		from, to = to, from
	}
	expires := cfg.DomainDeadlineUnix(job.Domain)
	// The signed candidate already binds job and edge. Recheck both
	// endpoint enrollments for the exact repository epoch and tenant.
	for _, node := range []string{from, to} {
		enrollment, err := VerifyEnrollment(state.Enrollments[node], r.owner)
		admission, admitted := enrollment.Domain(job.Domain)
		if err != nil || !admitted || enrollment.Node != node || enrollment.Tenant != tenant || !enrollment.Active(now) ||
			admission.Repository != domain.Trust.Repository || admission.Epoch != domain.Trust.Epoch {
			return peerVolumeAdmission{}, ErrDenied
		}
		expires = min(expires, enrollment.ExpiresUnix)
		pending, err := r.pendingEnrollment(ctx, state, node)
		if err != nil {
			return peerVolumeAdmission{}, err
		}
		if pending {
			return peerVolumeAdmission{}, ErrConflict
		}
	}
	out := peerVolumeAdmission{
		volume: DeclaredPeerVolume{Operation: job.Operation, Domain: job.Domain, Generation: job.Generation,
			From: from, To: to, Mode: job.Kind},
		trust: domain.Trust, revision: state.Revision, expiresUnix: expires,
	}
	if derived {
		if err := r.bindRetainedPeerVolume(ctx, state, tenant, domain, &out, now, maxAge); err != nil {
			return peerVolumeAdmission{}, err
		}
	}
	return out, nil
}

// The signed route alone does not say which generations are retained. Read
// the source's current report under the same registry lock as the candidate.
func (r *Registry) bindRetainedPeerVolume(ctx context.Context, state registryState, tenant string, candidate control.Domain, out *peerVolumeAdmission, now time.Time, maxAge time.Duration) error {
	v := out.volume
	for op, change := range state.ConfigOperations {
		if (change.Node == v.From || change.Node == v.To) && change.Receipt.State == "ADMITTED" && !resolved(state, op) {
			return ErrConflict
		}
	}
	fence := state.Domains[v.Domain]
	if fence.Tenant != tenant || fence.Repository != out.trust.Repository || fence.Epoch != out.trust.Epoch {
		return ErrDenied
	}
	enrollment, source, d, ok := r.retentionHolder(ctx, state, v.From, v.Domain, fence, now)
	if !ok || !source.DomainActive(v.Domain, now) || configDigest(d.Trust) != configDigest(out.trust) {
		return ErrDenied
	}
	if maxAge < time.Second || maxAge > 24*time.Hour {
		return ErrUnavailable
	}
	for _, seconds := range []int64{candidate.PeerReadbackMaxAgeSeconds, d.PeerReadbackMaxAgeSeconds} {
		if seconds > 0 {
			maxAge = min(maxAge, time.Duration(seconds)*time.Second)
		}
	}
	report, _, cutoff, ok := r.retainedHolderReport(state, enrollment, source, d, now, maxAge)
	if !ok || report.ObservedUnix < cutoff {
		return ErrUnavailable
	}
	for _, item := range report.Generations {
		if item.Generation == v.Generation && item.Target == v.From && item.Status == "COMPLETE" && item.MetadataState == "" {
			// Reports are fresh through the cutoff second. Convert to the
			// exclusive bound checked again after catalog verification.
			out.expiresUnix = min(out.expiresUnix, source.DomainDeadlineUnix(v.Domain), report.ObservedUnix+int64(maxAge/time.Second)+1)
			out.retained = &item
			out.inventory = &report
			return nil
		}
	}
	return ErrUnavailable
}

func (r *Registry) peerVolume(ctx context.Context, admitted peerVolumeAdmission, catalog []byte) (DeclaredPeerVolume, error) {
	if err := ctx.Err(); err != nil {
		return DeclaredPeerVolume{}, err
	}
	if storage.Hash(catalog) != admitted.volume.Generation {
		return DeclaredPeerVolume{}, ErrDenied
	}
	objects, err := generation.Dependencies(catalog, admitted.trust)
	if err != nil {
		return DeclaredPeerVolume{}, ErrDenied
	}
	if item := admitted.retained; item != nil {
		// Dependencies authenticated the exact bytes. Bind the report's
		// inventory metadata to that same signed catalog, too.
		var header struct {
			Sequence     uint64 `json:"sequence"`
			SnapshotUnix int64  `json:"snapshotUnix"`
		}
		if json.Unmarshal(catalog, &header) != nil || header.Sequence != item.Sequence ||
			header.SnapshotUnix != item.CreatedUnix || uint64(len(objects)) != item.Objects {
			return DeclaredPeerVolume{}, ErrDenied
		}
	}
	out := admitted.volume
	for _, object := range objects {
		if err := ctx.Err(); err != nil {
			return DeclaredPeerVolume{}, err
		}
		size := int64(object.Bytes)
		if size <= 0 || size > MaxSafeInteger-out.UniqueObjectBytes {
			return DeclaredPeerVolume{}, ErrInvalid
		}
		out.UniqueObjectBytes += size
	}
	out.UniqueObjects, out.CatalogBytes = len(objects), len(catalog)
	if err := r.checkRetentionRevision(ctx, admitted.revision); err != nil {
		return DeclaredPeerVolume{}, err
	}
	if time.Now().Unix() >= admitted.expiresUnix {
		return DeclaredPeerVolume{}, ErrDenied
	}
	return out, nil
}
