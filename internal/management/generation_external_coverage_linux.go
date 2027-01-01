package management

import "cmp"

// Each target contributes at most one observation for the selected generation.
// The caller authenticates the report and checks its freshness, the trusted
// observer and both active policies against the same registry revision.
type externalCoverage map[string]GenerationCoverageItem

type coverageAuditWindow struct {
	notBefore, deadline, interval int64
	generations                   int
}

// The signed report can shorten, but never extend, the observer's own audit
// policy. A later policy on another node cannot renew a cached check.
func (w coverageAuditWindow) current(a *ExternalAuditObservation, now int64) bool {
	return w.interval > 0 && a.ObservedUnix >= w.notBefore && now < a.ExpiresUnix &&
		a.ExpiresUnix <= min(w.deadline, a.ObservedUnix+w.interval)
}

func (ext externalCoverage) observe(report Report, digest, selected string, now int64, window coverageAuditWindow, allowed func(target string) bool) {
	if report.InventoryState != "OBSERVED" || report.ExternalState != "OBSERVED" || report.ObservedUnix > now {
		return
	}
	// A receipt outside the current audit window remains historical, even if
	// its scheduled result has not expired. Evaluate each generation separately.
	inWindow := report.Format != ExternalHistoryReportFormat || report.recentAuditGenerations(window.generations)[selected]
	completed := make(map[string]int64)
	for _, job := range report.Jobs {
		if job.Domain == report.Domain && job.Generation == selected && job.Kind == "UPLOAD" && job.Phase == "COMPLETE" {
			completed[job.Operation] = job.UpdatedUnix
		}
	}
	for _, copy := range report.ExternalCopies {
		if copy.Generation != selected || copy.State != "OBSERVED_COMPLETE" ||
			copy.VerifiedUnix <= 0 || copy.VerifiedUnix > completed[copy.Operation] || !allowed(copy.Target) {
			continue
		}
		// Re-reporting a receipt never renews its original readback.
		item := GenerationCoverageItem{
			Target: copy.Target, Class: "external", State: "HISTORICAL", Verification: "NONE",
			Observer: report.Node, ReportDigest: digest, ObservedUnix: report.ObservedUnix, VerifiedUnix: copy.VerifiedUnix,
		}
		if a := copy.Audit; a != nil && inWindow && report.supportsExternalAudit() && a.valid(report.ObservedUnix) &&
			a.ObservedUnix >= copy.VerifiedUnix && window.current(a, now) {
			item.VerifiedUnix, item.ExpiresUnix = a.ObservedUnix, a.ExpiresUnix
			switch a.State {
			case "VERIFIED_CIPHERTEXT":
				item.State, item.Verification = "COMPLETE", "CIPHERTEXT"
			case "INVALID_CONTENT":
				item.State = "CORRUPT"
			case "MISSING", "UNAVAILABLE":
				item.State = a.State
			}
		}
		ext.merge(item)
	}
}

func (ext externalCoverage) merge(item GenerationCoverageItem) {
	prev, ok := ext[item.Target]
	switch {
	case !ok:
	case prev.State == "CONFLICT":
		return
	case prev.State == item.State:
		// Prefer the latest actual check. Break ties by observer, then by
		// report, so iterating the same evidence in any order is equivalent.
		if cmp.Or(cmp.Compare(prev.VerifiedUnix, item.VerifiedUnix), cmp.Compare(item.Observer, prev.Observer),
			cmp.Compare(prev.ObservedUnix, item.ObservedUnix), cmp.Compare(item.ReportDigest, prev.ReportDigest)) >= 0 {
			return
		}
	case item.State == "HISTORICAL":
		return
	case prev.State != "HISTORICAL":
		// Incompatible unexpired audits cannot be resolved by a newer report.
		item = GenerationCoverageItem{Target: item.Target, Class: "external", State: "CONFLICT", Verification: "NONE"}
	}
	ext[item.Target] = item
}
