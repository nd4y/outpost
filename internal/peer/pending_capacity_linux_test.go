package peer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
)

func TestPeerCapacityRequiresOnlyUnsettledReceiptOnCompleteReplay(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	var interrupted atomic.Bool
	var faults atomic.Int32
	interrupted.Store(true)
	f.a.replica.Fault = func(point string) error {
		if point == "publication-index-durable" && interrupted.Load() {
			faults.Add(1)
			return ErrUnavailable
		}
		return nil
	}

	var limited atomic.Bool
	var checks, uploads atomic.Int32
	var latest atomic.Value
	limits := testLimits
	limits.CheckPublication = func(_ context.Context, need diskbudget.Peak) error {
		latest.Store(need)
		checks.Add(1)
		if limited.Load() {
			return &diskbudget.PeakError{Required: need}
		}
		return nil
	}
	observeUploads := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/objects/") {
				uploads.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	}
	server := f.endpointWithLimits(t, f.a, f.policy(f.a, f.b), observeUploads, limits)
	client := f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	client.limits.Attempts = 1
	op := generation.Hash([]byte("capacity of a pending publication receipt"))
	push := func() (Result, error) { return client.Push(ctx, op, id, f.b.replica) }

	initial, err := push()
	if err == nil || faults.Load() != 1 || checks.Load() == 0 || uploads.Load() == 0 ||
		initial.Receipt != (Receipt{}) || initial.TargetReceipt != nil {
		t.Fatalf("expected an admitted transfer interrupted after index commit without ACK: %v", err)
	}
	interrupted.Store(false)
	status, records := publicationAuditRecords(t, f.a.replica)
	if status.LatestComplete != id || len(records) != 0 {
		t.Fatal("interruption must leave a durable COMPLETE index and no final publication record")
	}

	slot := filepath.Join(f.a.dir, "replica", "publication-pending.json")
	pending, err := os.ReadFile(slot)
	must(t, err)
	var admitted generation.PublicationRecord
	must(t, json.Unmarshal(pending, &admitted))
	if admitted.Result != "ADMITTED" || admitted.Revision != status.Revision ||
		admitted.Generation != id || admitted.Sequence != 1 || admitted.AdmittedUnix <= 0 ||
		admitted.PublicationIntent != (generation.PublicationIntent{
			Actor: f.b.id, Peer: f.b.id, Target: f.a.id, Operation: op, Reason: "PEER_PUSH",
		}) {
		t.Fatalf("wrong pending publication: %+v", admitted)
	}

	sizes := generation.PublicationJournalWrites()
	want := diskbudget.Peak{Spool: diskbudget.WriteCharge(4096) + diskbudget.WriteCharge(sizes[2])}
	beforeChecks, beforeUploads := checks.Load(), uploads.Load()
	assertAdmission := func(calls int32) {
		t.Helper()
		if got := latest.Load(); checks.Load() != beforeChecks+calls || got != want {
			t.Fatalf("expected %d checks for only the pending receipt and idle write (%+v), got %d checks and %+v",
				calls, want, checks.Load()-beforeChecks, got)
		}
	}
	assertNoUploads := func(result Result) {
		t.Helper()
		if uploads.Load() != beforeUploads || result.Counters.ObjectBytesSubmitted != 0 {
			t.Fatal("complete-generation replay uploaded object bodies")
		}
	}

	limited.Store(true)
	refused, err := push()
	if !errors.Is(err, ErrCapacity) || refused.Receipt != (Receipt{}) || refused.TargetReceipt != nil {
		t.Fatalf("expected capacity refusal without ACK, got %v", err)
	}
	assertAdmission(1)
	assertNoUploads(refused)
	send := client.binding(op, id, "push")
	receive := send
	receive.Kind, receive.Peer, receive.Executor = "receive", f.b.id, f.a.id
	for _, side := range []struct {
		journal *Journal
		binding Binding
	}{{f.b.journal, send}, {f.a.journal, receive}} {
		job, err := side.journal.Read(ctx, side.binding)
		must(t, err)
		if job.Phase == "COMPLETE" || job.LastReceipt != nil {
			t.Fatalf("%s journal acknowledged a refused replay", side.binding.Kind)
		}
	}
	readSlot, err := os.ReadFile(slot)
	must(t, err)
	stillComplete, records := publicationAuditRecords(t, f.a.replica)
	if !bytes.Equal(readSlot, pending) || stillComplete.Revision != status.Revision ||
		stillComplete.LatestComplete != id || len(records) != 0 {
		t.Fatal("the refusal changed the durable index or settled the publication")
	}

	assertACK := func(result Result) {
		t.Helper()
		if result.Receipt.Operation != op || result.Receipt.Generation != id ||
			result.TargetReceipt == nil || result.TargetReceipt.Operation != op ||
			result.TargetReceipt.Generation != id || result.TargetReceipt.Target != f.a.id {
			t.Fatal("replay did not acknowledge the original binding")
		}
		assertNoUploads(result)
	}
	limited.Store(false)
	recovered, err := push()
	must(t, err)
	assertAdmission(2)
	assertACK(recovered)
	confirmed, records := publicationAuditRecords(t, f.a.replica)
	if confirmed.Revision != status.Revision || len(records) != 1 {
		t.Fatal("reconciliation must finalize exactly one record at the original index revision")
	}
	record := records[0]
	if record.Result != "RECONCILED" || record.ConfirmedUnix < admitted.AdmittedUnix {
		t.Fatalf("publication did not reconcile the original admission: %+v", record)
	}
	original := record
	original.Result, original.ConfirmedUnix = admitted.Result, admitted.ConfirmedUnix
	original.Checksum, original.Signature = admitted.Checksum, admitted.Signature
	if !reflect.DeepEqual(original, admitted) {
		t.Fatalf("reconciliation changed the original publication attributes: %+v", record)
	}

	limited.Store(true)
	settled, err := push()
	must(t, err)
	assertACK(settled)
	assertAdmission(2)
	final, records := publicationAuditRecords(t, f.a.replica)
	if final.Revision != status.Revision || len(records) != 1 || !reflect.DeepEqual(records[0], record) {
		t.Fatal("settled replay changed the existing publication record or index")
	}
}
