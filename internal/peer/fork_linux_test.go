package peer

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
)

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
	checkReceipt := func() {
		t.Helper()
		job, err := f.a.journal.Read(ctx, binding)
		must(t, err)
		if job.Attempt != 1 || job.Phase != "COMPLETE" || job.LastReceipt == nil || *job.LastReceipt != *baseline.TargetReceipt {
			t.Fatal("the original operation lost its binding or receipt")
		}
	}
	checkReceipt()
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
	checkReceipt()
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
	server = f.endpoint(t, f.a, f.policy(f.a, f.b), nil)
	client = f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	result, err := client.Push(ctx, generation.Hash([]byte("new operation")), next, f.b.replica)
	if !errors.Is(err, ErrConflict) || result.TargetReceipt != nil || result.Receipt != (Receipt{}) || result.Counters.ObjectBytesSubmitted != 0 {
		t.Fatal("fresh operation bypassed the durable receiver fence", err)
	}
	checkFence()
	checkReceipt()
	must(t, f.a.replica.VerifyComplete(ctx, head))
	restore(t, f, f.a, head, version, f.old)
}
