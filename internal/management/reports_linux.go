package management

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

type reportRecord struct {
	Enrollment []byte `json:"enrollment"`
	Document   []byte `json:"document"`
}
type ReportView struct {
	PeerDiscoveryState    string               `json:"peerDiscoveryState,omitempty"`
	PeerDiscovery         []PeerDiscoveryView  `json:"peerDiscovery,omitempty"`
	ExternalState         string               `json:"externalState,omitempty"`
	ExternalCopies        []ExternalCopy       `json:"externalCopies,omitempty"`
	Format                string               `json:"format"`
	Node                  string               `json:"node"`
	Tenant                string               `json:"tenant"`
	Domain                string               `json:"domain"`
	Sequence              uint64               `json:"sequence"`
	ConfigurationRevision uint64               `json:"configurationRevision"`
	ObservedUnix          int64                `json:"observedUnix"`
	InventoryState        string               `json:"inventoryState,omitempty"`
	State                 string               `json:"state"`
	DocumentDigest        string               `json:"documentDigest"`
	Generations           []Generation         `json:"generations"`
	Jobs                  []Job                `json:"jobs"`
	Commands              []CommandObservation `json:"commands,omitempty"`
	Space                 Space                `json:"space"`
}

func reportKey(node, domain string) string {
	return storage.Hash([]byte("management-report\x00" + node + "\x00" + domain))
}
func reportFile(key string, slot int) string { return fmt.Sprintf("report-%s-%d.json", key, slot) }
func (r *Registry) readReport(s registryState, node, domain string) (Report, reportPointer, error) {
	var report Report
	k := reportKey(node, domain)
	p, ok := s.Reports[k]
	if !ok {
		return report, p, ErrUnavailable
	}
	raw, e := r.store.Read(reportFile(k, p.Slot))
	if e != nil {
		return report, p, e
	}
	var record reportRecord
	if canonical(raw, &record, maxRegistry) != nil || storage.Hash(record.Document) != p.Digest {
		return report, p, ErrInvalid
	}
	enrollment, e := VerifyEnrollment(record.Enrollment, r.owner)
	if e != nil {
		return report, p, e
	}
	report, e = VerifyReport(record.Document, enrollment, time.Now())
	if e != nil {
		return report, p, e
	}
	if report.Node != node || report.Domain != domain || report.Sequence != p.Sequence || report.ObservedUnix != p.ObservedUnix || report.EnrollmentRevision != p.EnrollmentRevision {
		return report, p, ErrInvalid
	}
	return report, p, nil
}
func reportReceipt(raw []byte, observed int64) Receipt {
	digest := storage.Hash(raw)
	return Receipt{Format: "outpost-management-receipt-1", Operation: storage.Hash([]byte("report-receipt\x00" + digest)), RequestDigest: digest, State: "COMPLETE", ObservedUnix: observed, ResultDigest: digest}
}

func reportDomainCurrent(s registryState, tenant string, domain DomainAdmission) bool {
	fence := s.Domains[domain.Domain]
	return fence.Tenant == tenant && fence.Repository == domain.Repository && fence.Epoch == domain.Epoch
}

// PublishReport retains two bounded slots per node/domain. The signed registry
// switches the pointer only after the new slot is durable. A failed update can
// neither erase the previous observation nor manufacture a fresh timestamp.
func (r *Registry) PublishReport(ctx context.Context, actor, tenant, node string, raw []byte) (Receipt, error) {
	var out Receipt
	if !storage.ID(actor) || actor != node || !storage.ID(tenant) {
		return out, ErrDenied
	}
	e := r.store.WithLock(ctx, func() error {
		if e := r.check(ctx); e != nil {
			return e
		}
		s, e := r.load()
		if e != nil {
			return e
		}
		enrollmentRaw, ok := s.Enrollments[node]
		if !ok {
			return ErrDenied
		}
		enrollment, e := VerifyEnrollment(enrollmentRaw, r.owner)
		if e != nil {
			return e
		}
		if enrollment.Tenant != tenant || !enrollment.Active(time.Now()) {
			return ErrDenied
		}
		next, e := VerifyReport(raw, enrollment, time.Now())
		if e != nil {
			return e
		}
		admission, _ := enrollment.Domain(next.Domain)
		fence := s.Domains[next.Domain]
		if admission.Epoch != fence.Epoch || admission.Repository != fence.Repository {
			return ErrDenied
		}
		key := reportKey(node, next.Domain)
		slot := 0
		if previous, exists := s.Reports[key]; exists {
			if _, _, e := r.readReport(s, node, next.Domain); e != nil {
				return e
			}
			if next.Sequence < previous.Sequence || next.ObservedUnix < previous.ObservedUnix {
				return ErrConflict
			}
			if next.Sequence == previous.Sequence {
				if storage.Hash(raw) != previous.Digest {
					return ErrConflict
				}
				out = reportReceipt(raw, previous.ObservedUnix)
				return nil
			}
			slot = 1 - previous.Slot
		} else if len(s.Reports) >= 16384 {
			return ErrCapacity
		}
		// A pending report may outlive its policy. Check a matching revision
		// before touching either slot, after returning any original receipt.
		if (next.PeerDiscoveryState != "" || next.Format == ExternalHistoryReportFormat) && s.Configurations[node].Revision == next.ConfigurationRevision {
			cfg, _, e := r.configuration(ctx, s, node)
			if e != nil {
				return e
			}
			if next.PeerDiscoveryState != "" {
				if _, ok := peerDiscoveryRules(cfg, next); !ok {
					return ErrInvalid
				}
			}
			if next.Format == ExternalHistoryReportFormat && !next.allowedHistoryTargets(cfg) {
				return ErrInvalid
			}
		}
		record, _ := json.Marshal(reportRecord{enrollmentRaw, raw})
		if e := r.store.Write(reportFile(key, slot), record); e != nil {
			return e
		}
		if e := r.point("management-report-slot-durable"); e != nil {
			return e
		}
		s.Reports[key] = reportPointer{Digest: storage.Hash(raw), Sequence: next.Sequence, ObservedUnix: next.ObservedUnix, EnrollmentRevision: next.EnrollmentRevision, Slot: slot}
		if e := r.save(s); e != nil {
			return e
		}
		if e := r.point("management-report-pointer-durable"); e != nil {
			return e
		}
		out = reportReceipt(raw, next.ObservedUnix)
		return nil
	})
	return out, e
}
func (r *Registry) Report(ctx context.Context, p Principal, tenant, node, domain string, maxAge time.Duration) (ReportView, error) {
	return r.report(ctx, p, tenant, node, domain, maxAge, nil, false)
}

func (r *Registry) report(ctx context.Context, p Principal, tenant, node, domain string, maxAge time.Duration, restores *[]VerifiedRestore, includeEarliest bool) (ReportView, error) {
	var out ReportView
	if p.Validate() != nil || !p.Allows(tenant, domain) || !storage.ID(node) || !storage.ID(domain) || !oneOfRole(p, "owner", "operator", "viewer", "recovery") || maxAge < time.Second || maxAge > 24*time.Hour {
		return out, ErrDenied
	}
	e := r.store.WithLock(ctx, func() error {
		if e := r.check(ctx); e != nil {
			return e
		}
		s, e := r.load()
		if e != nil {
			return e
		}
		enrollment, e := VerifyEnrollment(s.Enrollments[node], r.owner)
		if e != nil || enrollment.Tenant != tenant {
			return ErrUnavailable
		}
		admission, ok := enrollment.Domain(domain)
		if !ok {
			return ErrUnavailable
		}
		report, pointer, e := r.readReport(s, node, domain)
		if e != nil {
			return e
		}
		if report.Tenant != tenant {
			return ErrInvalid
		}
		state := "CURRENT"
		if time.Now().Unix()-report.ObservedUnix > int64(maxAge/time.Second) || !enrollment.Active(time.Now()) ||
			report.EnrollmentRevision != enrollment.Revision || !reportDomainCurrent(s, tenant, admission) {
			state = "STALE"
		}
		out = ReportView{Format: "outpost-management-report-view-1", Node: node, Tenant: tenant, Domain: domain, Sequence: report.Sequence, ConfigurationRevision: report.ConfigurationRevision, ObservedUnix: report.ObservedUnix, InventoryState: report.InventoryState, ExternalState: report.ExternalState, ExternalCopies: report.ExternalCopies, State: state, DocumentDigest: pointer.Digest, Generations: report.Generations, Jobs: report.Jobs, Commands: report.Commands, Space: report.Space}
		if report.Format == ExternalHistoryReportFormat {
			out.Format = externalHistoryViewFormat
			if state == "CURRENT" && !r.externalHistoryCurrent(ctx, s, report, time.Now()) {
				out.State = "STALE"
			}
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if report.Format == PeerCapacityReportFormat {
			out.Format = "outpost-management-report-view-9"
			// A pending observation may outlive its policy. Keep it as
			// history without treating a different revision as current.
			if s.Configurations[node].Revision != report.ConfigurationRevision {
				out.State = "STALE"
			}
		}
		if report.Format == RestoreControlReportFormat {
			out.Format = "outpost-management-report-view-8"
		}
		if report.Format == PeerDiscoveryReportFormat {
			out.Format = "outpost-management-report-view-7"
		}
		if report.PeerDiscoveryState != "" {
			out.PeerDiscoveryState = "UNAVAILABLE"
			if rows := r.peerDiscoveryView(ctx, s, report); len(rows) != 0 {
				out.PeerDiscoveryState, out.PeerDiscovery = "OBSERVED", rows
			}
			if e := ctx.Err(); e != nil {
				return e
			}
		}
		if report.Format == ExternalAuditReportFormat {
			out.Format = "outpost-management-report-view-6"
		}
		if report.Format == ExternalReportFormat {
			out.Format = "outpost-management-report-view-5"
		}
		if report.Format == CatalogReportFormat {
			out.Format = "outpost-management-report-view-4"
		}
		if report.Format == RecoveryReportFormat {
			out.Format = "outpost-management-report-view-3"
		}
		if report.Format == CommandReportFormat {
			out.Format = "outpost-management-report-view-2"
		}
		if restores != nil {
			*restores = r.verifiedRestores(ctx, s, report, includeEarliest)
			return ctx.Err()
		}
		return nil
	})
	return out, e
}
func oneOfRole(p Principal, roles ...string) bool {
	for _, role := range roles {
		if p.Role(role) {
			return true
		}
	}
	return false
}
