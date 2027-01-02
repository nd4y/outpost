package management

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

func TestGenerationExternalCoverage(t *testing.T) {
	const now int64 = 1700000000
	domain, selected, target := id("domain"), id("generation"), id("target")
	type evidence struct {
		report Report
		digest string
	}
	signed := func(state string, checked, expires int64) evidence {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		e := Enrollment{Format: EnrollmentFormat, Tenant: id("tenant"), Node: identity(pub), PublicKey: pub,
			Class: "trusted", Revision: 1, NotBefore: now - 300, ExpiresUnix: now + 300,
			Domains: []DomainAdmission{{domain, id("repository"), 1}}}
		job := Job{Operation: id("upload"), Domain: domain, Generation: selected, Kind: "UPLOAD", Phase: "COMPLETE", UpdatedUnix: now - 80}
		copy := ExternalCopy{Operation: job.Operation, Generation: selected, Target: target, State: "OBSERVED_COMPLETE",
			Verification: "cached-target-readback", VerifiedUnix: now - 90, ReceiptDigest: id("original-receipt")}
		format := ExternalReportFormat
		switch state {
		case "RUNNING":
			job.Phase = state
		case "":
		default:
			format = ExternalAuditReportFormat
			copy.Audit = &ExternalAuditObservation{State: state, ObservedUnix: checked, FinishedUnix: checked, ExpiresUnix: expires}
		}
		report := Report{Format: format, Node: e.Node, Tenant: e.Tenant, Domain: domain, EnrollmentRevision: 1,
			Sequence: 1, ConfigurationRevision: 2, ObservedUnix: now - 1, InventoryState: "OBSERVED",
			Generations: []Generation{}, Jobs: []Job{job}, Space: Space{State: "UNKNOWN"},
			ExternalState: "OBSERVED", ExternalCopies: []ExternalCopy{copy}}
		at := time.Unix(now, 0)
		raw, err := SignReport(report, e, key, at)
		must(t, err)
		verified, err := VerifyReport(raw, e, at)
		must(t, err)
		return evidence{verified, storage.Hash(raw)}
	}
	window := coverageAuditWindow{notBefore: now - 300, deadline: now + 300, interval: 180}
	allowed := func(tgt string) bool { return tgt == target }
	check := func(want GenerationCoverageItem, inputs ...evidence) {
		t.Helper()
		for range 2 {
			ext := externalCoverage{}
			for _, in := range inputs {
				ext.observe(in.report, in.digest, selected, now, window, allowed)
			}
			if len(ext) != 1 || ext[target] != want {
				t.Fatalf("wrong external coverage or provenance for %s", want.State)
			}
			slices.Reverse(inputs)
		}
	}
	item := func(in evidence, state string, verified, expires int64) GenerationCoverageItem {
		v := "NONE"
		if state == "COMPLETE" {
			v = "CIPHERTEXT"
		}
		return GenerationCoverageItem{Target: target, Class: "external", State: state, Verification: v,
			Observer: in.report.Node, ReportDigest: in.digest, ObservedUnix: now - 1, VerifiedUnix: verified, ExpiresUnix: expires}
	}
	receipt := signed("", 0, 0)
	expired := signed("VERIFIED_CIPHERTEXT", now-5, now)
	check(item(receipt, "HISTORICAL", now-90, 0), receipt)
	check(item(expired, "HISTORICAL", now-90, 0), expired)
	current := signed("VERIFIED_CIPHERTEXT", now-10, now+1)
	for _, invalid := range []coverageAuditWindow{
		{notBefore: now - 300, deadline: now + 60},
		{notBefore: now - 300, deadline: now + 60, interval: 10},
		{notBefore: now - 300, deadline: now, interval: 60},
		{notBefore: now - 9, deadline: now + 60, interval: 60},
	} {
		history := externalCoverage{}
		history.observe(current.report, current.digest, selected, now, invalid, allowed)
		if history[target] != item(current, "HISTORICAL", now-90, 0) {
			t.Fatalf("report overrode policy: %+v", history[target])
		}
	}
	earlier := signed("VERIFIED_CIPHERTEXT", now-20, now+30)
	check(item(current, "COMPLETE", now-10, now+1), earlier, current, expired, receipt, current)
	tied := signed("VERIFIED_CIPHERTEXT", now-10, now+1)
	first := current
	if tied.report.Node < current.report.Node {
		first = tied
	}
	check(item(first, "COMPLETE", now-10, now+1), current, tied)
	conflict := GenerationCoverageItem{Target: target, Class: "external", State: "CONFLICT", Verification: "NONE"}
	for audit, want := range map[string]string{"MISSING": "MISSING", "INVALID_CONTENT": "CORRUPT", "UNAVAILABLE": "UNAVAILABLE"} {
		failed := signed(audit, now-15, now+20)
		check(item(failed, want, now-15, now+20), failed, receipt)
		check(conflict, failed, current, earlier, receipt)
	}
	ext := externalCoverage{}
	running := signed("RUNNING", 0, 0)
	ext.observe(running.report, running.digest, selected, now, window, allowed)
	ext.observe(current.report, current.digest, id("other"), now, window, allowed)
	ext.observe(current.report, current.digest, selected, now, window, func(string) bool { return false })
	ext.observe(current.report, current.digest, selected, now-2, window, allowed)
	if len(ext) != 0 {
		t.Fatal("incomplete, unrelated, unauthorized or future evidence affected coverage")
	}
}
