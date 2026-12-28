package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

const ExternalPinsFormat = "outpost-external-pins-1"

// ExternalPinReport describes only this worker's retained publication evidence.
// Even OBSERVED is neither a live inventory nor authorization to remove data.
// UNKNOWN can still carry individually verified pins.
type ExternalPinReport struct {
	Format      string   `json:"format"`
	Node        string   `json:"node"`
	Domain      string   `json:"domain"`
	Repository  string   `json:"repository"`
	Epoch       uint64   `json:"epoch"`
	Target      string   `json:"target"`
	Revision    uint64   `json:"configurationRevision"`
	State       string   `json:"state"`
	Generations []string `json:"generations"`
}

// Read atomically replaced records without creating lock files or updating
// the cache's observed clock. Compare the signed configuration itself, since
// ordinary clock advances can rewrite the surrounding cache during a scan.
func (w *Worker) externalPinConfig(ctx context.Context) (control.Config, string, error) {
	if err := w.check(ctx); err != nil {
		return control.Config{}, "", err
	}
	raw, err := ReadPrivateAt(w.root, "control/cache.json", control.MaxConfig+(2<<20))
	if err != nil {
		return control.Config{}, "", ErrDenied
	}
	cfg, digest, err := control.InspectCacheSnapshot(raw, w.node, w.owner)
	if err != nil {
		return control.Config{}, "", err
	}
	if err = cfg.Active(time.Now()); err != nil {
		return control.Config{}, "", err
	}
	return cfg, digest, ctx.Err()
}

// ExternalPins projects historical uploads, including operations no longer
// scheduled and generations no longer present on the local replica. A revoked
// route cannot be queried. A failed observation never releases a pin.
func (w *Worker) ExternalPins(ctx context.Context, domain, target string) (ExternalPinReport, error) {
	var zero ExternalPinReport
	if !storage.ID(domain) || !storage.ID(target) {
		return zero, ErrDenied
	}
	cfg, digest, err := w.externalPinConfig(ctx)
	if err != nil {
		return zero, err
	}
	d, admitted := cfg.DomainByID(domain)
	t, allowed := cfg.TargetByID(target)
	if !admitted || !allowed || !d.Placement.PermitsCloud(w.node, target) {
		return zero, ErrDenied
	}
	status, err := w.load()
	if err != nil {
		return zero, ErrDenied
	}
	if status.Revision != cfg.Revision {
		return zero, control.ErrInactive
	}
	out := ExternalPinReport{
		Format: ExternalPinsFormat, Node: w.node, Domain: domain, Repository: d.Trust.Repository,
		Epoch: d.Trust.Epoch, Target: target, Revision: cfg.Revision, State: "UNKNOWN", Generations: []string{},
	}
	uncertain := false
	for _, j := range cfg.Jobs {
		if j.Kind == "upload" && j.Domain == domain && j.Target == target && status.Jobs[j.Operation].Binding != binding(j) {
			uncertain = true
		}
	}
	authority := upload.Authority{Generation: d.Trust, Planner: d.Planner}
	seen := make(map[string]bool)
	for _, item := range status.Jobs {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		j := item.Job
		if j.Domain != domain || j.Target != target {
			continue
		}
		if !w.hasExternalPin(ctx, authority, t.Profile, item) {
			uncertain = true
			continue
		}
		if !seen[j.Generation] {
			out.Generations = append(out.Generations, j.Generation)
			seen[j.Generation] = true
		}
	}
	if !uncertain && len(out.Generations) != 0 {
		out.State = "OBSERVED"
	}
	sort.Strings(out.Generations)
	_, current, err := w.externalPinConfig(ctx)
	if err != nil {
		return zero, err
	}
	if current != digest {
		return zero, control.ErrInactive
	}
	return out, nil
}

func (w *Worker) hasExternalPin(ctx context.Context, authority upload.Authority, profile storage.Profile, item JobState) bool {
	j := item.Job
	if j.Kind != "upload" || j.Executor != w.node || j.Peer != "" || j.PeerRevision != 0 || j.Repair != "" ||
		item.Phase != "COMPLETE" || item.Attempts == 0 || item.ErrorCode != "" || item.NextMillis != 0 ||
		len(item.Receipt) == 0 || item.UpdatedUnix > time.Now().Unix() {
		return false
	}
	dir := w.relative(filepath.Join(DomainDirectory(w.dir, authority.Generation), "uploads", j.Operation))
	queued, plan, err := upload.ObserveRetainedAt(ctx, w.root, dir, w.node, authority, externalQueueLimits, j.Operation)
	if err != nil || plan.Profile != profile || plan.Generation != j.Generation || queued.Receipt.ObservedUnix > item.UpdatedUnix {
		return false
	}
	receipt, err := json.Marshal(queued.Receipt)
	if err != nil || !bytes.Equal(receipt, item.Receipt) {
		return false
	}
	// The worker stores an explicit job without its plan. For autonomous
	// work it instead bound the delegation before deriving the queue plan.
	if j.Delegation == "" {
		if j.MissingRepair != nil {
			return false
		}
		j.Plan = queued.Plan
	} else if plan.Format != upload.DerivedFormat || storage.Hash(plan.Delegation) != j.Delegation ||
		(j.MissingRepair == nil) != (plan.MissingRepair == nil) || j.MissingRepair != nil && *j.MissingRepair != *plan.MissingRepair {
		return false
	}
	return binding(j) == item.Binding
}
