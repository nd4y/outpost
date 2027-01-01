package peer

import (
	"errors"
	"os"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
)

func publicationAuditRecords(t *testing.T, replica *generation.Replica) (generation.Status, []generation.PublicationRecord) {
	t.Helper()
	status, err := replica.Status(testContext)
	must(t, err)
	var records []generation.PublicationRecord
	for rev := uint64(1); rev <= status.Revision; rev++ {
		record, err := replica.Publication(testContext, rev)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		must(t, err)
		if record.Revision != rev {
			t.Fatalf("publication requested at revision %d returned revision %d", rev, record.Revision)
		}
		records = append(records, record)
	}
	return status, records
}

func TestPeerPublicationAuditBindsAuthenticatedInitiator(t *testing.T) {
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	pushEndpoint := f.endpoint(t, f.a, f.policy(f.a, f.b), nil)
	push := f.client(t, f.b, f.a, pushEndpoint.URL, f.policy(f.b, f.a))
	pullEndpoint := f.endpoint(t, f.b, f.policy(f.b, f.c), nil)
	pull := f.client(t, f.c, f.b, pullEndpoint.URL, f.policy(f.c, f.b))

	for _, tc := range []struct {
		mode, reason, actor, peer string
		target                    *node
		transfer                  func(operation string) (Result, error)
	}{
		{
			mode: "push", reason: "PEER_PUSH", actor: f.b.id, peer: f.b.id, target: f.a,
			transfer: func(operation string) (Result, error) {
				return push.Push(testContext, operation, id, f.b.replica)
			},
		},
		{
			mode: "pull", reason: "PEER_PULL", actor: f.c.id, peer: f.b.id, target: f.c,
			transfer: func(operation string) (Result, error) {
				return pull.Pull(testContext, operation, id, f.c.replica)
			},
		},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			initial, existing := publicationAuditRecords(t, tc.target.replica)
			if initial.LatestComplete != "" || len(initial.Receiving) != 0 || len(existing) != 0 {
				t.Fatal("publication test requires a fresh destination")
			}
			op := generation.Hash([]byte("publication audit " + tc.mode))
			first, err := tc.transfer(op)
			must(t, err)
			if first.Receipt.Operation != op || first.Receipt.Generation != id || first.Receipt.Target != tc.target.id {
				t.Fatal("transfer did not produce the bound verification receipt")
			}
			status, records := publicationAuditRecords(t, tc.target.replica)
			if status.LatestComplete != id || len(records) != 1 {
				t.Fatal("completed transfer must create one destination publication record")
			}
			record := records[0]
			if record.Actor != tc.actor || record.Peer != tc.peer || record.Target != tc.target.id ||
				record.Reason != tc.reason || record.Operation != op || record.Generation != id ||
				record.Sequence != 1 || record.Revision <= initial.Revision || record.Result != "PUBLISHED" ||
				record.AdmittedUnix <= 0 || record.ConfirmedUnix < record.AdmittedUnix {
				t.Fatalf("wrong publication receipt: %+v", record)
			}

			reverifyOp := generation.Hash([]byte("publication audit reverify " + tc.mode))
			reverified, err := tc.transfer(reverifyOp)
			must(t, err)
			if reverified.Receipt.Operation != reverifyOp || reverified.Receipt.Generation != id {
				t.Fatal("new operation did not verify the completed generation")
			}
			_, after := publicationAuditRecords(t, tc.target.replica)
			if !reflect.DeepEqual(after, records) {
				t.Fatal("reverification rewrote or added a publication record")
			}
		})
	}
}

func TestPeerPublicationAuditWithholdsACK(t *testing.T) {
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	var interrupted atomic.Bool
	interrupted.Store(true)
	var faults atomic.Int32
	f.a.replica.Fault = func(point string) error {
		if point == "publication-index-durable" && interrupted.Load() {
			faults.Add(1)
			return ErrUnavailable
		}
		return nil
	}
	server := f.endpoint(t, f.a, f.policy(f.a, f.b), nil)
	client := f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	client.limits.Attempts = 1
	op := generation.Hash([]byte("publication audit interrupted"))
	failed, err := client.Push(testContext, op, id, f.b.replica)
	if err == nil || faults.Load() != 1 {
		t.Fatalf("expected one interruption after index commit, got %d and %v", faults.Load(), err)
	}
	if failed.Receipt != (Receipt{}) || failed.TargetReceipt != nil {
		t.Fatal("failed publication audit returned an acknowledgment")
	}
	send := client.binding(op, id, "push")
	receive := send
	receive.Kind, receive.Peer, receive.Executor = "receive", f.b.id, f.a.id
	for _, side := range []struct {
		journal *Journal
		binding Binding
	}{{f.b.journal, send}, {f.a.journal, receive}} {
		job, err := side.journal.Read(testContext, side.binding)
		must(t, err)
		if job.Phase == "COMPLETE" || job.LastReceipt != nil {
			t.Fatalf("%s journal acknowledged interrupted publication", side.binding.Kind)
		}
	}
	status, records := publicationAuditRecords(t, f.a.replica)
	if status.LatestComplete != id || len(records) != 0 {
		t.Fatal("interruption must leave a durable index and no final publication receipt")
	}

	interrupted.Store(false)
	retried, err := client.Push(testContext, op, id, f.b.replica)
	must(t, err)
	if retried.Receipt.Operation != op || retried.TargetReceipt == nil ||
		retried.TargetReceipt.Operation != op || retried.Counters.ObjectBytesSubmitted != 0 {
		t.Fatal("retry must acknowledge the original operation without resending immutable objects")
	}
	_, records = publicationAuditRecords(t, f.a.replica)
	if len(records) != 1 {
		t.Fatal("retry must finalize one publication receipt")
	}
	record := records[0]
	if record.Actor != f.b.id || record.Peer != f.b.id || record.Target != f.a.id ||
		record.Reason != "PEER_PUSH" || record.Operation != op || record.Generation != id ||
		record.Revision != status.Revision || record.Sequence != 1 || record.Result != "RECONCILED" ||
		record.AdmittedUnix <= 0 || record.ConfirmedUnix < record.AdmittedUnix {
		t.Fatalf("retry failed to reconcile the original publication: %+v", record)
	}
}
