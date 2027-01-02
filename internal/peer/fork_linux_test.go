package peer

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
)

func TestHistoryAdmissionConflictResponses(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"migration", generation.ErrMigrationRequired},
		{"rollback", generation.ErrRollback},
		{"retired", generation.ErrProtected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			fail(response, errors.Join(tc.err, errors.New("private diagnostic")))
			if response.Code != http.StatusConflict || response.Body.String() != http.StatusText(http.StatusConflict)+"\n" {
				t.Fatal("historical admission did not return an opaque conflict")
			}
		})
	}
}

func TestPeerPushBindingConflictFencesSignedForkAfterReopen(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	head, version := f.seal(t, 1, "")
	must(t, os.WriteFile(f.input, []byte("different successor payload"), 0640))
	next, _ := f.seal(t, 2, head)
	op := generation.Hash([]byte("original operation"))
	var denyMarker atomic.Bool
	f.a.replica.Admit = func(name string, _ int) (func(bool) error, error) {
		if name == "state.json" && denyMarker.Load() {
			return nil, &os.PathError{Op: "write", Path: name, Err: syscall.ENOSPC}
		}
		return func(bool) error { return nil }, nil
	}
	server := f.endpoint(t, f.a, f.policy(f.a, f.b), nil)
	client := f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	baseline, err := client.Push(ctx, op, head, f.b.replica)
	must(t, err)
	if baseline.TargetReceipt == nil {
		t.Fatal("baseline push has no receiver receipt")
	}
	binding := client.binding(op, head, "push")
	binding.Kind, binding.Peer, binding.Executor = "receive", f.b.id, f.a.id
	checkReceipt := func(attempt uint64, expected *Receipt) {
		t.Helper()
		job, err := f.a.journal.Read(ctx, binding)
		must(t, err)
		if job.Attempt != attempt || job.Phase != "COMPLETE" || job.LastReceipt == nil || *job.LastReceipt != *expected {
			t.Fatal("the original operation lost its binding or receipt")
		}
	}
	checkReceipt(1, baseline.TargetReceipt)
	journalDir := filepath.Join(f.a.dir, "journal")
	saved, err := os.ReadFile(filepath.Join(journalDir, "jobs.json"))
	must(t, err)
	raw, err := f.b.replica.Catalog(ctx, head)
	must(t, err)
	original, err := generation.VerifyCatalog(raw, f.trust)
	must(t, err)
	original.Policy++
	fork, err := generation.SignCatalog(original, f.writer)
	must(t, err)
	wrongSigner, err := generation.SignCatalog(original, f.maintenance)
	must(t, err)
	original.Epoch++
	otherEpoch, err := generation.SignCatalog(original, f.writer)
	must(t, err)
	successor, err := f.b.replica.Catalog(ctx, next)
	must(t, err)

	// A normal Push rejects reused operation IDs in the sender's own
	// journal. Use the same mTLS transport to exercise the receiver directly.
	offer := func(c *Client, catalog []byte, want error) {
		t.Helper()
		_, err := c.request(ctx, op, generation.Hash(catalog), "push", http.MethodPut, "catalog", catalog, 1024, nil)
		if !errors.Is(err, want) {
			t.Fatal("unexpected response to reused operation", err)
		}
	}
	ungranted := f.client(t, f.c, f.a, server.URL, f.policy(f.c, f.a))
	offer(ungranted, fork, ErrDenied)
	offer(client, wrongSigner, ErrProtocol)
	offer(client, otherEpoch, ErrConflict)
	offer(client, successor, ErrConflict)
	// PULL presents only an ID at lease time, not evidence of a signed fork.
	if _, err := client.request(ctx, op, generation.Hash(fork), "pull", http.MethodPost, "lease", nil, 1024, nil); !errors.Is(err, ErrConflict) {
		t.Fatal("lease changed the original operation", err)
	}
	status, err := f.a.replica.Status(ctx)
	must(t, err)
	if status.Conflict != nil || status.HighestSequence != 1 || status.LatestComplete != head || len(status.Receiving) != 0 {
		t.Fatal("untrusted evidence or an operation collision changed replica admission")
	}

	// Report a failed marker write rather than just the binding conflict.
	denyMarker.Store(true)
	offer(client, fork, ErrCapacity)
	denyMarker.Store(false)
	status, err = f.a.replica.Status(ctx)
	must(t, err)
	if status.Conflict != nil {
		t.Fatal("a refused index write appeared durable")
	}
	offer(client, fork, ErrConflict)
	ungranted.Close()
	client.Close()
	server.Close()
	must(t, f.a.replica.Close())
	must(t, f.a.journal.Close())
	replica, err := generation.Open(filepath.Join(f.a.dir, "replica"), f.trust, false)
	must(t, err)
	f.a.replica = replica
	journal, err := OpenJournal(journalDir, f.a.id, f.trust, false)
	must(t, err)
	f.a.journal = journal
	current, err := os.ReadFile(filepath.Join(journalDir, "jobs.json"))
	must(t, err)
	if !bytes.Equal(saved, current) {
		t.Fatal("conflicting offers rewrote the receiver journal")
	}
	checkReceipt(1, baseline.TargetReceipt)
	checkFence := func() {
		t.Helper()
		status, err := f.a.replica.Status(ctx)
		must(t, err)
		c := status.Conflict
		if c == nil || c.Sequence != 1 || c.AcceptedID != head || c.RejectedID != generation.Hash(fork) ||
			status.HighestSequence != 1 || status.LatestComplete != head || len(status.Complete) != 1 ||
			status.Complete[0] != head || len(status.Receiving) != 0 {
			t.Fatal("the signed fork was not isolated from accepted history")
		}
	}
	checkFence()
	bridgePolicy := f.policy(f.a, f.b, f.c)
	readerGrant := bridgePolicy.Peers[f.c.id]
	readerGrant.Push = false
	bridgePolicy.Peers[f.c.id] = readerGrant
	server = f.endpoint(t, f.a, bridgePolicy, nil)
	client = f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	result, err := client.Push(ctx, generation.Hash([]byte("new operation")), next, f.b.replica)
	if !errors.Is(err, ErrConflict) || result.TargetReceipt != nil || result.Receipt != (Receipt{}) || result.Counters.ObjectBytesSubmitted != 0 {
		t.Fatal("fresh operation bypassed the durable receiver fence", err)
	}
	checkFence()
	checkReceipt(1, baseline.TargetReceipt)
	must(t, f.a.replica.VerifyComplete(ctx, head))
	restore(t, f, f.a, head, version, f.old)

	// Replaying a confirmed transfer must still audit the complete closure.
	refs, err := generation.Dependencies(raw, f.trust)
	must(t, err)
	var objectBytes int64
	for _, ref := range refs {
		objectBytes += int64(ref.Bytes)
	}
	replayed, err := client.Push(ctx, op, head, f.b.replica)
	must(t, err)
	if replayed.TargetReceipt == nil || !validReceipt(*replayed.TargetReceipt, binding) ||
		replayed.TargetReceipt.Verification != "target-window-read" ||
		!validReceipt(replayed.Receipt, client.binding(op, head, "push")) || replayed.Receipt.Verification != "client-full-readback" ||
		replayed.Counters.ObjectBytesSubmitted != 0 || replayed.Counters.ReadbackBytes != int64(len(raw))+objectBytes ||
		replayed.CachedObjects != 0 || replayed.CleanupPending {
		t.Fatal("exact replay failed to verify the retained generation without re-upload")
	}
	checkReceipt(2, replayed.TargetReceipt)
	checkFence()

	// An independent holder has only PULL authority on the fenced bridge.
	reader := f.client(t, f.c, f.a, server.URL, f.policy(f.c, f.a))
	offer(reader, raw, ErrDenied)
	pullOp := generation.Hash([]byte("retained generation after fork"))
	pulled, err := reader.Pull(ctx, pullOp, head, f.c.replica)
	must(t, err)
	if !validReceipt(pulled.Receipt, reader.binding(pullOp, head, "pull")) || pulled.Receipt.Verification != "local-window-read" ||
		pulled.Counters.ObjectBytesReceived != objectBytes || pulled.CleanupPending {
		t.Fatal("fresh pull did not read and verify the full retained generation")
	}
	must(t, f.c.replica.VerifyComplete(ctx, head))
	independent := *f
	independent.base = testRoot(t)
	restore(t, &independent, f.c, head, version, f.old)
	checkReceipt(2, replayed.TargetReceipt)
	checkFence()
}
