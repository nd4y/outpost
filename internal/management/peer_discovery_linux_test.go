package management

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/teststore"
)

func TestPeerDiscoveryObservationPhases(t *testing.T) {
	const observed = 500
	pending := PeerDiscoveryObservation{RuleID: id("pending"), Phase: "PENDING"}
	if !pending.Valid(observed) {
		t.Fatal("pending row rejected")
	}
	for phase, codes := range map[string][]string{
		"DISCOVERED": {""},
		"RETRY_WAIT": {"CANCELED", "DEADLINE", "POLICY_EXPIRED", "RETRY_REQUIRED"},
		"BLOCKED":    {"CAPACITY_BLOCKED", "POLICY_BLOCKED", "CONFLICT", "DATA_INCOMPLETE", "UPGRADE_REQUIRED"},
	} {
		for _, code := range codes {
			row := PeerDiscoveryObservation{RuleID: id("rule"), Phase: phase, ErrorCode: code, CheckedUnix: observed, Generations: 256}
			if !row.Valid(observed) || row.Valid(observed-1) {
				t.Fatal("check time or upper count bound", phase, code)
			}
			row.CheckedUnix, row.Generations = 1, 0
			if !row.Valid(observed) {
				t.Fatal("zero generations after a completed check", phase, code)
			}
		}
	}
	for _, edit := range []func(*PeerDiscoveryObservation){
		func(o *PeerDiscoveryObservation) { o.RuleID = "bad" },
		func(o *PeerDiscoveryObservation) { o.Generations = 1 },
		func(o *PeerDiscoveryObservation) { o.CheckedUnix = 1 },
		func(o *PeerDiscoveryObservation) { o.ErrorCode = "CONFLICT" },
		func(o *PeerDiscoveryObservation) { o.Phase = "DISCOVERED" },
		func(o *PeerDiscoveryObservation) { o.Phase, o.CheckedUnix = "UNKNOWN", 1 },
		func(o *PeerDiscoveryObservation) { o.Phase, o.CheckedUnix = "BLOCKED", 1 },
		func(o *PeerDiscoveryObservation) { o.Phase, o.CheckedUnix = "RETRY_WAIT", 1 },
		func(o *PeerDiscoveryObservation) { o.Phase, o.CheckedUnix, o.Generations = "DISCOVERED", 1, -1 },
		func(o *PeerDiscoveryObservation) { o.Phase, o.CheckedUnix, o.Generations = "DISCOVERED", 1, 257 },
		func(o *PeerDiscoveryObservation) { o.Phase, o.CheckedUnix, o.ErrorCode = "DISCOVERED", 1, "CONFLICT" },
		func(o *PeerDiscoveryObservation) { o.Phase, o.CheckedUnix, o.ErrorCode = "BLOCKED", 1, "DEADLINE" },
		func(o *PeerDiscoveryObservation) { o.Phase, o.CheckedUnix, o.ErrorCode = "RETRY_WAIT", 1, "CONFLICT" },
		func(o *PeerDiscoveryObservation) { o.Phase, o.CheckedUnix, o.ErrorCode = "BLOCKED", 1, "UNRECOGNIZED" },
	} {
		row := pending
		edit(&row)
		if row.Valid(observed) {
			t.Fatal("accepted invalid discovery", row)
		}
	}
}

func peerDiscoveryAudits(observed int64, n int) ([]Job, []ExternalCopy) {
	jobs := make([]Job, n)
	copies := make([]ExternalCopy, n)
	for i := range jobs {
		op := id(fmt.Sprintf("upload-%d", i))
		jobs[i] = Job{Operation: op, Domain: id("domain"), Generation: id("generation"), Kind: "UPLOAD", Phase: "COMPLETE", UpdatedUnix: observed}
		copies[i] = ExternalCopy{
			Operation: op, Generation: jobs[i].Generation, Target: id(fmt.Sprintf("target-%d", i)),
			State: "OBSERVED_COMPLETE", Verification: "full-target-readback",
			VerifiedUnix: observed - 30, ReceiptDigest: id("receipt"),
			Audit: &ExternalAuditObservation{State: "VERIFIED_CIPHERTEXT", ObservedUnix: observed - 15, FinishedUnix: observed - 10, ExpiresUnix: observed + 3600},
		}
	}
	return jobs, copies
}

func TestPeerDiscoveryReportScopeAndBounds(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	report, err := VerifyReport(f.report(t, 1, now.Unix()), f.e, now)
	must(t, err)
	report.Format = PeerDiscoveryReportFormat
	report.ExternalState = "OBSERVED"
	report.PeerDiscoveryState = "OBSERVED"
	for i := 0; i < 128; i++ {
		report.PeerDiscovery = append(report.PeerDiscovery, PeerDiscoveryObservation{
			RuleID: fmt.Sprintf("%064x", i), Phase: "DISCOVERED", Generations: i, CheckedUnix: report.ObservedUnix - 60,
		})
	}
	for _, n := range []int{0, 128} {
		report.Jobs, report.ExternalCopies = peerDiscoveryAudits(report.ObservedUnix, n)
		raw, err := SignReport(report, f.e, f.node, now)
		must(t, err)
		got, err := VerifyReport(raw, f.e, now)
		must(t, err)
		if !slices.Equal(got.PeerDiscovery, report.PeerDiscovery) || len(got.ExternalCopies) != n {
			t.Fatal("changed route observations or audit count")
		}
		if n > 0 && (got.ExternalCopies[0].Audit == nil || *got.ExternalCopies[0].Audit != *report.ExternalCopies[0].Audit) {
			t.Fatal("external audit changed")
		}
	}
	for _, edit := range []func(*Report){
		func(r *Report) { r.ConfigurationRevision = 0 },
		func(r *Report) { r.ExternalState = "" },
		func(r *Report) { r.Format = ExternalAuditReportFormat },
		func(r *Report) { r.PeerDiscoveryState = "UNAVAILABLE" },
		func(r *Report) { r.PeerDiscoveryState = "UNKNOWN" },
		func(r *Report) { r.PeerDiscoveryState, r.PeerDiscovery = "", nil },
		func(r *Report) { r.PeerDiscovery = nil },
		func(r *Report) {
			r.PeerDiscovery = append(r.PeerDiscovery, PeerDiscoveryObservation{RuleID: fmt.Sprintf("%064x", 128), Phase: "PENDING"})
		},
		func(r *Report) { r.PeerDiscovery[1] = r.PeerDiscovery[0] },
		func(r *Report) { slices.Reverse(r.PeerDiscovery) },
		func(r *Report) { r.PeerDiscovery[0].CheckedUnix = r.ObservedUnix + 1 },
		func(r *Report) { r.Jobs, r.ExternalCopies = peerDiscoveryAudits(r.ObservedUnix, 129) },
	} {
		bad := report
		bad.PeerDiscovery = slices.Clone(report.PeerDiscovery)
		edit(&bad)
		if _, err := SignReport(bad, f.e, f.node, now); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted invalid discovery report", err)
		}
	}
}

// Use the previous wire layout independently of Report and SignReport to
// catch changes to field order, omission, and verification of retained bytes.
func legacyDiscoveryReport(t *testing.T, f *fixture, version int, observed int64) []byte {
	t.Helper()
	old := struct {
		Format                string         `json:"format"`
		Node                  string         `json:"node"`
		Tenant                string         `json:"tenant"`
		Domain                string         `json:"domain"`
		EnrollmentRevision    uint64         `json:"enrollmentRevision"`
		Sequence              uint64         `json:"sequence"`
		ConfigurationRevision uint64         `json:"configurationRevision"`
		ObservedUnix          int64          `json:"observedUnix"`
		Generations           []Generation   `json:"generations"`
		Jobs                  []Job          `json:"jobs"`
		Space                 Space          `json:"space"`
		ExternalState         string         `json:"externalState,omitempty"`
		ExternalCopies        []ExternalCopy `json:"externalCopies,omitempty"`
		Signature             []byte         `json:"signature,omitempty"`
	}{
		Format: fmt.Sprintf("outpost-management-report-%d", version), Node: f.e.Node,
		Tenant: f.e.Tenant, Domain: id("domain"), EnrollmentRevision: f.e.Revision,
		Sequence: uint64(version), ConfigurationRevision: 1, ObservedUnix: observed,
		Generations: []Generation{}, Jobs: []Job{}, Space: Space{State: "UNKNOWN"},
	}
	if version >= 5 {
		old.ExternalState = "OBSERVED"
	}
	if version == 6 {
		old.Jobs, old.ExternalCopies = peerDiscoveryAudits(observed, 1)
	}
	unsigned, err := json.Marshal(old)
	must(t, err)
	old.Signature = ed25519.Sign(f.node, append([]byte(old.Format+"\x00"), unsigned...))
	raw, err := json.Marshal(old)
	must(t, err)
	return raw
}

func TestPeerDiscoveryLegacyPendingReplayAndUpgrade(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	enrollment, err := SignEnrollment(f.e, f.owner)
	must(t, err)
	opts := ReporterOptions{
		Directory: filepath.Join(teststore.Root(t), "discovery-reporter"),
		Owner:     f.options.Owner, Signer: f.node, Target: identity(f.options.Signer.Public().(ed25519.PublicKey)),
		Domain: id("domain"), Enrollment: enrollment, Initialize: true,
	}
	r, err := OpenReporter(opts)
	must(t, err)
	defer func() {
		if r != nil {
			r.Close()
		}
	}()
	opts.Initialize, opts.Enrollment = false, nil
	reopen := func() {
		t.Helper()
		must(t, r.Close())
		r, err = OpenReporter(opts)
		must(t, err)
	}
	schedule := DispatchConfig{Format: DispatchFormat, Revision: 1, IntervalSeconds: 60, RetrySeconds: 3, AttemptSeconds: 5}
	must(t, r.SetDispatch(ctx, schedule))
	observed := time.Now().Unix() - 60
	snapshot := reporterSnapshot(t, f, observed+1)
	snapshot.ExternalState = "OBSERVED"
	snapshot.PeerDiscoveryState = "UNAVAILABLE"
	for version := 1; version <= 6; version++ {
		raw := legacyDiscoveryReport(t, f, version, observed)
		doc, err := VerifyReport(raw, f.e, time.Now())
		must(t, err)
		if doc.PeerDiscoveryState != "" || doc.PeerDiscovery != nil {
			t.Fatal("legacy report acquired a discovery state", version)
		}
		doc.PeerDiscoveryState = "UNAVAILABLE"
		if _, err := SignReport(doc, f.e, f.node, time.Now()); !errors.Is(err, ErrInvalid) {
			t.Fatal("legacy discovery extension", version, err)
		}
		must(t, r.store.WithLock(ctx, func() error {
			s, _, err := r.load()
			if err != nil {
				return err
			}
			s.Sequence, s.ObservedUnix, s.Pending = uint64(version), observed, raw
			return r.save(s)
		}))
		reopen()
		if _, err := r.EnqueuePull(ctx, enrollment, schedule, snapshot); !errors.Is(err, ErrConflict) {
			t.Fatal("overwrote a legacy pending report", version, err)
		}
		pending, err := r.PullPending(ctx, enrollment, schedule)
		must(t, err)
		if !bytes.Equal(pending, raw) {
			t.Fatal("legacy pending bytes changed", version)
		}
		must(t, r.AcknowledgePull(ctx, enrollment, schedule, reportReceipt(raw, observed)))
	}

	// An invalid section cannot consume sequence 7 or be silently dropped.
	snapshot.PeerDiscovery = []PeerDiscoveryObservation{}
	if _, err := r.Enqueue(ctx, snapshot); !errors.Is(err, ErrInvalid) {
		t.Fatal("unavailable discovery with an explicit array", err)
	}
	snapshot.PeerDiscovery = nil
	for sequence := uint64(7); sequence <= 8; sequence++ {
		if sequence == 8 {
			snapshot.PeerDiscoveryState = "OBSERVED"
			snapshot.PeerDiscovery = []PeerDiscoveryObservation{{RuleID: id("peer-rule"), Phase: "RETRY_WAIT", CheckedUnix: observed - 12, ErrorCode: "DEADLINE"}}
			snapshot.Jobs, snapshot.ExternalCopies = peerDiscoveryAudits(snapshot.ObservedUnix, 1)
		}
		raw, err := r.EnqueuePull(ctx, enrollment, schedule, snapshot)
		must(t, err)
		doc, err := VerifyReport(raw, f.e, time.Now())
		must(t, err)
		if doc.Format != "outpost-management-report-7" || doc.Sequence != sequence || doc.PeerDiscoveryState != snapshot.PeerDiscoveryState ||
			!slices.Equal(doc.PeerDiscovery, snapshot.PeerDiscovery) || len(doc.ExternalCopies) != len(snapshot.ExternalCopies) {
			t.Fatal("incorrect v7 snapshot", sequence)
		}
		reopen()
		pending, err := r.Pending(ctx)
		must(t, err)
		if !bytes.Equal(pending, raw) {
			t.Fatal("v7 pending bytes changed", sequence)
		}
		must(t, r.AcknowledgePull(ctx, enrollment, schedule, reportReceipt(raw, snapshot.ObservedUnix)))
	}
}
