package management

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestRestoreControlReportPhasesAndSignature(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	report := completeObservationReport(f, 1, 1, now.Unix())
	report.Format, report.ExternalState = RestoreControlReportFormat, "OBSERVED"
	sample := runningRestoreBlockSample(report.ObservedUnix)
	sample.RestoreControl = "AVAILABLE"
	report.Commands = []CommandObservation{sample}
	raw, err := SignReport(report, f.e, f.node, now)
	must(t, err)
	verified, err := VerifyReport(raw, f.e, now)
	must(t, err)
	if !reflect.DeepEqual(verified.Commands, report.Commands) {
		t.Fatal("lost restore attempt progress or control")
	}
	changed := bytes.Replace(raw, []byte(`"restoreControl":"AVAILABLE"`), []byte(`"restoreControl":"LOCKED"`), 1)
	if _, err := VerifyReport(changed, f.e, now); !errors.Is(err, ErrDenied) {
		t.Fatal("control was not covered by the signature", err)
	}

	sample.VerifiedObjects, sample.TotalObjects = 0, 0
	for _, phase := range []string{"QUEUED", "RUNNING", "RETRY_WAIT", "FAILED"} {
		for _, state := range []string{"AVAILABLE", "PAUSING", "PAUSED", "LOCKED", "UNKNOWN", ""} {
			c := sample
			c.Phase, c.RestoreControl = phase, state
			if phase == "RETRY_WAIT" {
				c.NextAttemptMillis = report.ObservedUnix * 1000
			}
			if phase == "FAILED" {
				c.FinishedUnix, c.ErrorCode = report.ObservedUnix, "IO_ERROR"
			}
			report.Commands[0] = c
			valid := phase != "FAILED" && (state == "AVAILABLE" || state == "LOCKED" ||
				state == "PAUSING" && phase == "RUNNING" || state == "PAUSED" && phase != "RUNNING")
			if _, err := SignReport(report, f.e, f.node, now); (err == nil) != valid {
				t.Fatalf("phase %s control %q, signing error %v", phase, state, err)
			}
		}
	}
	for name, edit := range map[string]func(*Report){
		"absent cleanup": func(r *Report) { r.Commands[0].CleanupPending = false },
		"never started":  func(r *Report) { r.Commands[0].Attempts, r.Commands[0].CleanupPending = 0, false },
		"running retry":  func(r *Report) { r.Commands[0].NextAttemptMillis = 1 },
		"empty retry":    func(r *Report) { r.Commands[0].Phase = "RETRY_WAIT" },
		"locked before first attempt": func(r *Report) {
			c := &r.Commands[0]
			c.Phase, c.RestoreControl, c.Attempts, c.CleanupPending = "QUEUED", "LOCKED", 0, false
		},
		"no commands":            func(r *Report) { r.Commands = nil },
		"no revision":            func(r *Report) { r.ConfigurationRevision = 0 },
		"missing external state": func(r *Report) { r.ExternalState = "" },
		"another kind":           func(r *Report) { r.Commands[0].Kind, r.Commands[0].CleanupPending = "scrub", false },
		"detached discovery":     func(r *Report) { r.PeerDiscovery = []PeerDiscoveryObservation{{RuleID: id("rule"), Phase: "PENDING"}} },
		"empty discovery":        func(r *Report) { r.PeerDiscoveryState = "OBSERVED" },
		"too many audits":        func(r *Report) { r.Jobs, r.ExternalCopies = peerDiscoveryAudits(r.ObservedUnix, 129) },
	} {
		bad := report
		bad.Commands = []CommandObservation{sample}
		edit(&bad)
		if _, err := SignReport(bad, f.e, f.node, now); !errors.Is(err, ErrInvalid) {
			t.Fatal("invalid controlled restore report accepted", name, err)
		}
	}
	for _, format := range []string{RecoveryReportFormat, CatalogReportFormat, ExternalReportFormat, ExternalAuditReportFormat, PeerDiscoveryReportFormat} {
		old := report
		old.Format = format
		old.Commands = []CommandObservation{sample}
		if format == RecoveryReportFormat || format == CatalogReportFormat {
			old.ExternalState = ""
		}
		if format == ExternalAuditReportFormat {
			old.Jobs, old.ExternalCopies = peerDiscoveryAudits(old.ObservedUnix, 1)
		}
		if format == PeerDiscoveryReportFormat {
			old.PeerDiscoveryState = "UNAVAILABLE"
		}
		if _, err := SignReport(old, f.e, f.node, now); !errors.Is(err, ErrInvalid) {
			t.Fatal("legacy format accepted restore control", format, err)
		}
		old.Commands[0].RestoreControl = ""
		doc, err := SignReport(old, f.e, f.node, now)
		must(t, err)
		if bytes.Contains(doc, []byte("restoreControl")) {
			t.Fatal("legacy format gained an empty control", format)
		}
	}
}

func TestRestoreControlReportPendingReplayAndFallback(t *testing.T) {
	h := newHTTPFixture(t)
	r, opts, client := reporterFixture(t, h)
	defer func() {
		if r != nil {
			r.Close()
		}
	}()
	ctx := t.Context()
	s := reporterSnapshot(t, h.f, time.Now().Unix())
	s.ExternalState = "OBSERVED"
	s.Commands = []CommandObservation{runningRestoreBlockSample(s.ObservedUnix), runningRestoreBlockSample(s.ObservedUnix)}
	s.Commands[1].Operation, s.Commands[1].EnvelopeDigest = id("another-restore"), id("another-envelope")
	for i, step := range []struct{ discovery, control, format string }{
		{"UNAVAILABLE", "", PeerDiscoveryReportFormat},
		{"UNAVAILABLE", "PAUSING", RestoreControlReportFormat},
		{"", "LOCKED", RestoreControlReportFormat},
		{"", "", ExternalReportFormat},
	} {
		s.PeerDiscoveryState, s.Commands[1].RestoreControl = step.discovery, step.control
		raw, err := r.Enqueue(ctx, s)
		must(t, err)
		report, err := VerifyReport(raw, h.f.e, time.Now())
		must(t, err)
		if report.Format != step.format || report.Sequence != uint64(i+1) || report.PeerDiscoveryState != step.discovery ||
			!reflect.DeepEqual(report.Commands, s.Commands) {
			t.Fatal("incorrect report selection", i)
		}
		must(t, r.Close())
		r, err = OpenReporter(opts)
		must(t, err)
		if _, err := r.Enqueue(ctx, s); !errors.Is(err, ErrConflict) {
			t.Fatal("pending report replaced", err)
		}
		pending, err := r.Pending(ctx)
		must(t, err)
		if !bytes.Equal(raw, pending) {
			t.Fatal("pending bytes changed on reopen")
		}
		receipt, err := r.Deliver(ctx, client)
		must(t, err)
		if receipt != reportReceipt(raw, report.ObservedUnix) {
			t.Fatal("wrong delivery receipt")
		}
	}
}

func TestRestoreControlReportOptionalDiscovery(t *testing.T) {
	f := newFixture(t)
	cfg, _ := discoveryPolicyFixture(t, f)
	ctx := t.Context()
	r := discoveryReportFixture(f, cfg, 1, time.Now().Unix())
	r.Format = RestoreControlReportFormat
	r.Commands = []CommandObservation{runningRestoreBlockSample(r.ObservedUnix)}
	r.Commands[0].RestoreControl = "AVAILABLE"
	read := func() ReportView {
		t.Helper()
		view, err := f.r.Report(ctx, f.p, r.Tenant, r.Node, r.Domain, time.Minute)
		must(t, err)
		if view.Format != "outpost-management-report-view-8" || view.Sequence != r.Sequence || !reflect.DeepEqual(view.Commands, r.Commands) {
			t.Fatal("changed the control or its observation")
		}
		return view
	}
	raw := acceptCompleteObservationReport(t, f, r)
	if v := read(); v.PeerDiscoveryState != "OBSERVED" || len(v.PeerDiscovery) != 2 {
		t.Fatal("missing authorized discovery")
	}
	bad := r
	bad.Sequence++
	bad.PeerDiscovery = bad.PeerDiscovery[:1]
	doc, err := SignReport(bad, f.e, f.node, time.Now())
	must(t, err)
	if _, err := f.r.PublishReport(ctx, r.Node, r.Tenant, r.Node, doc); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted a partial set of discovery rules", err)
	}
	cfg.Revision++
	cfg.Replication = cfg.Replication[2:]
	applyDiscoveryPolicy(t, f, cfg)
	f.reopen(t)
	ack, err := f.r.PublishReport(ctx, r.Node, r.Tenant, r.Node, raw)
	must(t, err)
	if ack != reportReceipt(raw, r.ObservedUnix) {
		t.Fatal("lost original acknowledgement")
	}
	if v := read(); v.PeerDiscoveryState != "UNAVAILABLE" || v.PeerDiscovery != nil {
		t.Fatal("rebound discovery across a policy change")
	}
	r.Sequence++
	r.ConfigurationRevision = cfg.Revision
	r.PeerDiscoveryState, r.PeerDiscovery = "", nil
	acceptCompleteObservationReport(t, f, r)
	if v := read(); v.PeerDiscoveryState != "" || v.PeerDiscovery != nil {
		t.Fatal("invented a discovery section")
	}
}
