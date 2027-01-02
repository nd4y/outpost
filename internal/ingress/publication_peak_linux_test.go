package ingress

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
)

func TestIngressPublicationRechecksJournalPeakBeforeIndex(t *testing.T) {
	ctx := t.Context()
	ca := newCA(t)
	source, holder := ca.node(t), ca.node(t)
	f := setupIDs(t, certID(t, source), certID(t, holder))
	replica := ingressAuditReplica(t, f, holder)
	must(t, os.WriteFile(f.input, []byte("ingress publication capacity changes after verification"), 0600))
	version, err := f.source.Backup(ctx, f.input, filekit.BackupOptions{Names: []string{"file"}})
	must(t, err)
	raw, roots := f.catalog(t, []string{version.Version})
	f.roots(t, roots)
	id := generation.Hash(raw)
	refs, err := generation.Dependencies(raw, f.authority.Trust)
	must(t, err)
	if len(refs) == 0 {
		t.Fatal("fixture requires replica objects")
	}
	writes, err := replica.EstimatePublication(ctx, raw, refs)
	must(t, err)
	if len(writes.ObjectSizes) != len(refs) {
		t.Fatal("fixture requires every object to be staged only in the session")
	}
	state, err := json.Marshal(f.session.state)
	must(t, err)

	journalSizes := generation.PublicationJournalWrites()
	journalSpool := diskbudget.WriteCharge(4096) + diskbudget.WriteCharge(4096) + diskbudget.WriteCharge(journalSizes[2])
	initialMin := diskbudget.Peak{Spool: journalSpool + diskbudget.WriteCharge(len(state)+len(raw)+MaxReceiptDocument)}
	for _, size := range writes.MetadataSizes {
		initialMin.Spool += diskbudget.WriteCharge(size)
	}
	for _, size := range writes.ObjectSizes {
		initialMin.Data += diskbudget.WriteCharge(size)
	}

	var objectWrites, verificationWrites, journalAdmissions int
	replica.Fault = func(point string) error {
		switch point {
		case "object-durable":
			objectWrites++
		case "verification-batch-durable":
			verificationWrites++
		}
		return nil
	}
	replica.Admit = func(name string, _ int) (func(bool) error, error) {
		if strings.HasPrefix(name, "publication-") {
			journalAdmissions++
		}
		return func(bool) error { return nil }, nil
	}
	type observation struct {
		peak                     diskbudget.Peak
		objects, checks, journal int
	}
	var observed []observation
	limited := true
	f.session.admitPublication = func(_ context.Context, peak diskbudget.Peak) error {
		// The publication recheck holds the replica lock. Observe the prior
		// fault and admission callbacks without calling back into the replica.
		observed = append(observed, observation{peak, objectWrites, verificationWrites, journalAdmissions})
		if limited && verificationWrites > 0 {
			return &diskbudget.PeakError{Required: peak}
		}
		return nil
	}
	finish := func() (generation.BatchResult, Receipt, error) {
		return f.session.FinishBatch(ctx, raw, 256, 256<<20)
	}

	refused, receipt, err := finish()
	var short *diskbudget.PeakError
	if !errors.As(err, &short) || refused.Complete || receipt != (Receipt{}) ||
		f.session.state.Complete || f.session.state.Receipt != nil {
		t.Fatalf("expected a refusal after verification with no receipt: %+v, %+v, %v", refused, receipt, err)
	}
	if len(observed) != 2 {
		t.Fatalf("expected catalog admission and a fresh publication check: %+v", observed)
	}
	initial, fresh := observed[0], observed[1]
	if initial.peak.Data != initialMin.Data || initial.peak.Spool < initialMin.Spool ||
		initial.objects != 0 || initial.checks != 0 || initial.journal != 0 {
		t.Fatalf("initial peak did not cover staging-to-replica publication: got %+v, need at least %+v", initial, initialMin)
	}
	if fresh.peak.Data != 0 || fresh.peak.Spool < journalSpool || short.Required != fresh.peak ||
		fresh.objects != len(refs) || fresh.checks == 0 || fresh.journal != 0 || journalAdmissions != 0 ||
		refused.VerifiedObjects != len(refs) {
		t.Fatalf("fresh check did not cover the journal between verification and publication: %+v (need %d spool bytes)", fresh, journalSpool)
	}
	status, err := replica.Status(ctx)
	must(t, err)
	if status.LatestComplete != "" || len(status.Complete) != 0 ||
		len(status.Receiving) != 1 || status.Receiving[0] != id {
		t.Fatalf("refusal changed the COMPLETE index: %+v", status)
	}
	records, err := filepath.Glob(filepath.Join(f.base, "audit-replica", "publication-[0-9]*.json"))
	must(t, err)
	if len(records) != 0 {
		t.Fatal("refusal left a durable publication record")
	}

	limited = false
	completed, receipt, err := finish()
	must(t, err)
	if !completed.Complete || completed.ReadBytes != 0 || receipt.Generation != id ||
		!VerifyReceipt(receipt, f.intent, f.options.Authority, f.options.Intent, f.options.Owner) {
		t.Fatalf("same session did not finish its existing verification: %+v, %+v", completed, receipt)
	}
	retry := observed[len(observed)-1]
	if len(observed) < 3 || retry.peak.Data != 0 || retry.peak.Spool < journalSpool ||
		retry.objects != fresh.objects || retry.checks != fresh.checks || retry.journal != 0 || journalAdmissions < 3 {
		t.Fatalf("successful retry did not recheck the peak and admit the journal: %+v, admissions=%d", observed, journalAdmissions)
	}
	want := generation.PublicationIntent{Actor: f.intent.Source, Peer: f.intent.Source, Target: f.intent.Ingress,
		Operation: f.intent.Operation, Reason: "SOURCE_INGRESS"}
	saved := onlyIngressPublication(t, replica, id, f.intent.Sequence, want)

	limited = true
	checks, admissions := len(observed), journalAdmissions
	settled, replay, err := finish()
	must(t, err)
	if !settled.Complete || replay != receipt || len(observed) != checks || journalAdmissions != admissions {
		t.Fatal("settled retry changed the receipt or repeated journal admission")
	}
	if again := onlyIngressPublication(t, replica, id, f.intent.Sequence, want); !reflect.DeepEqual(again, saved) {
		t.Fatal("settled retry changed the recorded publication")
	}
}
