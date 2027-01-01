package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

const externalScheduleDirectory = "telemetry/external-schedule"
const ExternalAuditStatusFormat = "outpost-worker-external-audit-status-1"

type ExternalAuditStatus struct {
	Format            string                     `json:"format"`
	Node              string                     `json:"node"`
	Operation         string                     `json:"operation"`
	Window            string                     `json:"window"`
	Target            string                     `json:"target"`
	Generation        string                     `json:"generation"`
	Ready             bool                       `json:"ready"`
	State             string                     `json:"state"`
	FinishedUnix      int64                      `json:"finishedUnix,omitempty"`
	PolicyExpiresUnix int64                      `json:"policyExpiresUnix,omitempty"`
	Receipt           *upload.TargetAuditReceipt `json:"receipt,omitempty"`
	Repair            *upload.MissingRepair      `json:"repair,omitempty"`
}

func scheduledExternalProfile(operation string, interval int64) ExternalAuditProfile {
	return ExternalAuditProfile{
		Format: ExternalAuditProfileFormat, Window: storage.Hash([]byte("external-schedule/" + operation + "/" + strconv.FormatInt(interval, 10))),
		MaxAgeSeconds: interval - 1,
	}
}

func readScheduledExternalAudit(store *statefile.Store, scope ExternalAuditStatus) (ExternalAuditStatus, error) {
	var record ExternalAuditStatus
	raw, err := store.Read(scope.Window + ".json")
	if err != nil {
		return record, err
	}
	if storage.Decode(raw, &record, 4096) != nil || record.Format != scope.Format || record.Node != scope.Node ||
		record.Window != scope.Window || record.Operation != scope.Operation || record.Target != scope.Target ||
		record.Generation != scope.Generation || record.FinishedUnix < 0 {
		return record, ErrDenied
	}
	if r := record.Repair; r != nil && (record.State != "MISSING" || !record.Ready ||
		r.ObservedUnix != record.FinishedUnix || !r.Valid(1, 1<<40)) {
		return record, ErrDenied
	}
	if record.PolicyExpiresUnix != 0 && (record.FinishedUnix == 0 || record.PolicyExpiresUnix > 1<<40 ||
		record.PolicyExpiresUnix <= record.FinishedUnix) {
		return record, ErrDenied
	}
	switch record.State {
	case "PENDING":
		if record.Receipt == nil && record.FinishedUnix == 0 {
			return record, nil
		}
	case "VERIFIED_CIPHERTEXT":
		r := record.Receipt
		if record.Ready && r != nil && r.Format == upload.TargetAuditWindowFormat && r.Window == record.Window && r.Target == record.Target &&
			r.Generation == record.Generation && storage.ID(r.Plan) && r.ObservedUnix > 0 && r.ObservedUnix <= r.FinishedUnix &&
			r.FinishedUnix == record.FinishedUnix {
			return record, nil
		}
	case "MISSING", "INVALID_CONTENT", "UNAVAILABLE":
		if record.Receipt == nil && record.FinishedUnix > 0 {
			return record, nil
		}
	}
	return record, ErrDenied
}

func (w *Worker) externalAuditScope(job control.Job, interval int64) ExternalAuditStatus {
	p := scheduledExternalProfile(job.Operation, interval)
	return ExternalAuditStatus{
		Format: ExternalAuditStatusFormat, Node: w.node, Operation: job.Operation,
		Window: p.Window, Target: job.Target, Generation: job.Generation, State: "PENDING",
	}
}

// ScheduledExternalAuditStatus reads the bounded latest outcome for the
// requested retained operation in the current policy, without target I/O.
func (w *Worker) ScheduledExternalAuditStatus(ctx context.Context, operation string) (ExternalAuditStatus, error) {
	var result ExternalAuditStatus
	if !storage.ID(operation) {
		return result, ErrDenied
	}
	if err := w.check(ctx); err != nil {
		return result, err
	}
	cached, err := w.cache.Raw(ctx)
	if err != nil {
		return result, err
	}
	c, err := w.cache.Verify(cached)
	if err != nil {
		return result, err
	}
	if err = c.Active(time.Now()); err != nil {
		return result, err
	}
	status, err := w.Status(ctx)
	if err != nil {
		return result, err
	}
	record, ok := status.Jobs[operation]
	d, admitted := c.DomainByID(record.Job.Domain)
	if !ok || !admitted || record.Job.Kind != "upload" || record.Job.Executor != w.node || record.Phase != "COMPLETE" ||
		d.ExternalAuditIntervalSeconds == 0 || !d.Placement.PermitsCloud(w.node, record.Job.Target) {
		return result, ErrDenied
	}
	if !c.DomainActive(record.Job.Domain, time.Now()) {
		return result, control.ErrInactive
	}
	store, err := statefile.OpenAt(w.root, externalScheduleDirectory, 4096, false)
	if err != nil {
		return result, err
	}
	defer store.Close()
	result, err = readScheduledExternalAudit(store, w.externalAuditScope(record.Job, d.ExternalAuditIntervalSeconds))
	if err == nil && !c.DomainActive(record.Job.Domain, time.Now()) {
		return ExternalAuditStatus{}, control.ErrInactive
	}
	if err == nil && result.Receipt != nil {
		now := time.Now().Unix()
		if result.Receipt.ObservedUnix > now || now-result.Receipt.ObservedUnix >= d.ExternalAuditIntervalSeconds ||
			(result.PolicyExpiresUnix > 0 && now >= result.PolicyExpiresUnix) {
			result.State = "STALE"
		}
	}
	return result, err
}

type externalAuditCandidate struct {
	job        control.Job
	interval   int64
	record     ExternalAuditStatus
	new        bool
	repairable bool
}

func recentRecordedComplete(entries []generation.RecordedGeneration, limit int) []string {
	recent := make([]string, 0, limit)
	for i := len(entries) - 1; i >= 0 && len(recent) < limit; i-- {
		if entries[i].Complete {
			recent = append(recent, entries[i].Generation)
		}
	}
	return recent
}

type externalAuditCopy struct{ target, generation string }

func scheduledExternalCopies(status Status, d control.Domain, recent []string, node string) map[externalAuditCopy]JobState {
	generations := map[string]bool{}
	for _, id := range recent {
		generations[id] = true
	}
	copies := map[externalAuditCopy]JobState{}
	for _, item := range status.Jobs {
		j := item.Job
		if item.Phase != "COMPLETE" || j.Kind != "upload" || j.MissingRepair != nil || j.Domain != d.Trust.Domain ||
			!generations[j.Generation] || j.Executor != node || !d.Placement.PermitsCloud(node, j.Target) {
			continue
		}
		key := externalAuditCopy{j.Target, j.Generation}
		old := copies[key]
		if item.UpdatedUnix > old.UpdatedUnix || (item.UpdatedUnix == old.UpdatedUnix && j.Operation > old.Job.Operation) {
			copies[key] = item
		}
	}
	return copies
}

func (w *Worker) scheduleExternalAudit(v *view, status Status, running map[string]bool, results chan<- result) {
	now := time.Now()
	if v.ctx.Err() != nil || w.resolve == nil || now.Before(v.nextExternalAuditScan) {
		return
	}
	v.nextExternalAuditScan = now.Add(time.Second)
	var store *statefile.Store
	var selected *externalAuditCandidate
	for _, d := range v.cfg.Domains {
		interval := d.ExternalAuditIntervalSeconds
		local := v.domains[d.Trust.Domain]
		if interval == 0 || local == nil || v.paused(d.Trust.Domain, "") || status.Controls.paused(d.Trust.Domain, "") ||
			!v.cfg.DomainActive(d.Trust.Domain, time.Now()) {
			continue
		}
		active, expire := domainContext(v.ctx, v.cfg, d.Trust.Domain)
		entries, conflict, err := local.replica.RecordedWithConflict(active)
		expire()
		if err != nil {
			continue
		}
		recent := recentRecordedComplete(entries, max(1, d.ExternalAuditGenerations))
		if len(recent) == 0 {
			continue
		}
		copies := scheduledExternalCopies(status, d, recent, w.node)
		for _, copy := range copies {
			if !v.cfg.DomainActive(d.Trust.Domain, time.Now()) {
				break
			}
			j := copy.Job
			repairable := repairInWindow(d, recent, conflict, j.Generation)
			if v.requestGates[j.Target] == nil || running["external-audit/"+j.Operation] || v.paused(j.Domain, j.Operation) || status.Controls.paused(j.Domain, j.Operation) {
				continue
			}
			if store == nil {
				if err = w.check(v.ctx); err != nil {
					return
				}
				store, err = statefile.OpenAt(w.root, externalScheduleDirectory, 4096, true)
				if err != nil {
					return
				}
				store.Admit = w.admission(externalScheduleDirectory)
			}
			scope := w.externalAuditScope(j, interval)
			record, err := readScheduledExternalAudit(store, scope)
			initialize := errors.Is(err, os.ErrNotExist)
			if initialize {
				record = scope
			} else if err != nil {
				continue
			}
			if record.FinishedUnix > 0 && now.Unix()-record.FinishedUnix < interval {
				if repairable && record.Repair != nil && record.FinishedUnix <= now.Unix() {
					w.admitExternalRepair(v, status, j, *record.Repair)
				}
				continue
			}
			if selected == nil || record.FinishedUnix < selected.record.FinishedUnix ||
				(record.FinishedUnix == selected.record.FinishedUnix && j.Operation < selected.job.Operation) {
				selected = &externalAuditCandidate{job: j, interval: interval, record: record, new: initialize, repairable: repairable}
			}
		}
	}
	if selected == nil || !v.cfg.DomainActive(selected.job.Domain, time.Now()) {
		if store != nil {
			store.Close()
		}
		return
	}
	key := "external-audit/" + selected.job.Operation
	running[key] = true
	go func() {
		w.runScheduledExternalAudit(v, store, *selected)
		_ = store.Close()
		results <- result{externalAudit: key}
	}()
}

func (w *Worker) externalRepairJob(v *view, original control.Job, repair upload.MissingRepair) (control.Job, bool) {
	if !v.cfg.DomainActive(original.Domain, time.Now()) {
		return control.Job{}, false
	}
	raw, grant, ok := v.cfg.UploadDelegation(original.Delegation)
	if !ok || original.Domain != grant.Trust.Domain || original.Target != grant.Profile.ID() ||
		original.Operation != upload.DelegatedOperation(raw, original.Generation) {
		return control.Job{}, false
	}
	job := control.UploadRepairJob(raw, grant, original.Generation, w.node, repair)
	return job, v.autonomy.Permits(job)
}

func (w *Worker) admitExternalRepair(v *view, status Status, original control.Job, repair upload.MissingRepair) {
	job, ok := w.externalRepairJob(v, original, repair)
	if !ok || v.paused(job.Domain, job.Operation) || status.Controls.paused(job.Domain, job.Operation) {
		return
	}
	if supersededExternalRepair(status, job) {
		return
	}
	if _, exists := status.Jobs[job.Operation]; !exists && w.point("external-repair-before-admission") != nil {
		return
	}
	ctx, expire := domainContext(v.ctx, v.cfg, job.Domain)
	defer expire()
	old, exists := status.Jobs[job.Operation]
	if exists && old.Phase != "WITHDRAWN" {
		return
	}
	if ready, err := v.repairReady(ctx, job); err != nil || !ready {
		return
	}
	if err := w.withCurrentRepair(ctx, v, job, func(active context.Context) error { return w.admitDerived(active, v, []control.Job{job}) }); err == nil {
		_ = w.point("external-repair-after-admission")
	}
}

func (w *Worker) writeScheduledAudit(ctx context.Context, store *statefile.Store, record ExternalAuditStatus) error {
	if err := w.check(ctx); err != nil {
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return store.WithLock(ctx, func() error { return store.Write(record.Window+".json", raw) })
}

func (w *Worker) commitScheduledAudit(ctx context.Context, store *statefile.Store, revision uint64, domain string, record ExternalAuditStatus) error {
	// Fence the result write against policy replacement, including missing and
	// integrity results. No network request is made while holding this lock.
	return w.cache.WithCurrent(ctx, time.Now(), func(current control.Config, _ []byte) error {
		if current.Revision != revision || !current.DomainActive(domain, time.Now()) {
			return control.ErrInactive
		}
		active, expire := domainContext(ctx, current, domain)
		defer expire()
		status, err := w.Status(active)
		if err != nil {
			return err
		}
		if status.Controls.paused(domain, record.Operation) {
			return ErrDenied
		}
		return w.writeScheduledAudit(active, store, record)
	})
}

func (w *Worker) runScheduledExternalAudit(v *view, store *statefile.Store, selected externalAuditCandidate) {
	if !v.cfg.DomainActive(selected.job.Domain, time.Now()) {
		return
	}
	active, expire := domainContext(v.ctx, v.cfg, selected.job.Domain)
	defer expire()
	record := selected.record
	window := scheduledExternalProfile(record.Operation, selected.interval)
	relative := externalAuditDirectory(record.Operation, record.Window)
	if selected.new {
		if _, err := w.root.Stat(relative); !errors.Is(err, os.ErrNotExist) {
			return // an existing window without a schedule record is unresolved
		}
		if err := w.writeScheduledAudit(active, store, record); err != nil {
			return
		}
	}
	_, directoryError := w.root.Stat(relative)
	initialize := !record.Ready && errors.Is(directoryError, os.ErrNotExist)
	ctx, cancel := context.WithTimeout(active, v.cfg.Limits.OperationTimeout())
	defer cancel()
	proof, err := w.auditRetainedUpload(ctx, record.Operation, window, initialize, v.requestGates[record.Target], v.cfg.Revision)
	if _, e := w.root.Stat(relative + "/scope.json"); e == nil {
		record.Ready = true
	}
	record.Receipt = nil
	record.Repair = nil
	record.PolicyExpiresUnix = 0
	record.FinishedUnix = time.Now().Unix()
	switch {
	case err == nil:
		record.State = "VERIFIED_CIPHERTEXT"
		record.FinishedUnix = proof.FinishedUnix
		record.Receipt = &proof
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.Is(err, control.ErrInactive):
		if selected.record.FinishedUnix > 0 {
			return // interrupted reread cannot replace the last recorded outcome
		}
		record.State = "PENDING"
		record.FinishedUnix = 0
	case storage.Missing(err):
		record.State = "MISSING"
		var absent *storage.MissingPart
		if selected.repairable && record.Ready && errors.As(err, &absent) {
			repair := upload.MissingRepair{Part: absent.Part.ID, ObservedUnix: record.FinishedUnix}
			if job, allowed := w.externalRepairJob(v, selected.job, repair); allowed {
				if ready, checkErr := v.repairReady(ctx, job); checkErr == nil && ready {
					record.Repair = &repair
				}
			}
		}
	case errors.Is(err, storage.ErrIntegrity), errors.Is(err, storage.ErrConflict):
		record.State = "INVALID_CONTENT"
	default:
		record.State = "UNAVAILABLE"
	}
	if deadline := v.cfg.DomainDeadlineUnix(selected.job.Domain); record.FinishedUnix > 0 && record.FinishedUnix < deadline {
		record.PolicyExpiresUnix = deadline
	}
	bounded, stop := context.WithTimeout(context.WithoutCancel(v.ctx), 5*time.Second)
	defer stop()
	_ = w.commitScheduledAudit(bounded, store, v.cfg.Revision, selected.job.Domain, record)
}
