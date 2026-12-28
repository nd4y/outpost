package generation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/statefile"
)

func requireSignedFork(t *testing.T, r *Replica, sequence uint64, accepted, rejected string) Status {
	t.Helper()
	s, err := r.Status(ctx)
	ok(t, err)
	c := s.Conflict
	if c == nil || c.Sequence != sequence || c.AcceptedID != accepted || c.RejectedID != rejected {
		t.Fatalf("wrong signed fork evidence: %+v", c)
	}
	return s
}

func TestSignedForkFencesDomainAfterReopen(t *testing.T) {
	tt, writer, maintenance := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	first, objects := synthetic(t, tt, writer, 3, "accepted")
	head, err := r.Receive(ctx, first, fetch(objects))
	ok(t, err)
	old, _ := synthetic(t, tt, writer, 2, "unknown older catalog")
	if _, err = r.Begin(ctx, old); !errors.Is(err, ErrRollback) {
		t.Fatal("unknown old sequence was not a rollback", err)
	}
	// A valid catalog shape signed by the wrong authority must not let an
	// untrusted caller shut down the domain.
	wrong, _ := synthetic(t, tt, maintenance, 3, "unauthorized")
	if _, err = r.Begin(ctx, wrong); !errors.Is(err, ErrInvalid) {
		t.Fatal("wrong writer accepted", err)
	}
	status, err := r.Status(ctx)
	ok(t, err)
	if status.Conflict != nil {
		t.Fatal("rollback or invalid signature fenced the domain")
	}
	fork, _ := synthetic(t, tt, writer, 3, "rejected")
	if _, err = r.Begin(ctx, fork); !errors.Is(err, ErrConflict) {
		t.Fatal("signed fork admitted", err)
	}
	requireSignedFork(t, r, 3, head, Hash(fork))
	ok(t, r.Close())
	r, err = Open(dir, tt, false)
	ok(t, err)
	defer r.Close()
	requireSignedFork(t, r, 3, head, Hash(fork))

	next, _ := synthetic(t, tt, writer, 4, "fork successor")
	c, err := VerifyCatalog(next, tt)
	ok(t, err)
	c.Parent = Hash(fork)
	next, err = SignCatalog(c, writer)
	ok(t, err)
	if _, err = r.Begin(ctx, next); !errors.Is(err, ErrConflict) {
		t.Fatal("successor of rejected catalog admitted", err)
	}
	if _, err = r.ReceiveBatch(ctx, next, 1, MaxObject, func(Object) ([]byte, error) {
		t.Fatal("fenced receiver requested payload")
		return nil, nil
	}); !errors.Is(err, ErrConflict) {
		t.Fatal("batch bypassed the conflict", err)
	}
	if _, err = r.BeginHistorical(ctx, old); !errors.Is(err, ErrConflict) {
		t.Fatal("new history admitted through the fence", err)
	}
	if again, err := r.Begin(ctx, first); err != nil || again != head {
		t.Fatal("exact complete replay lost", err)
	}
	ok(t, r.VerifyComplete(ctx, head))
	status = requireSignedFork(t, r, 3, head, Hash(fork))
	if status.LatestComplete != head || status.HighestSequence != 3 || len(status.Receiving) != 0 || len(status.Complete) != 1 {
		t.Fatal("fenced history changed", status)
	}
}

func TestSignedForkBlocksIncompleteReception(t *testing.T) {
	tt, writer, _ := trust(t)
	r := openTest(t, filepath.Join(temp(t), "replica"), tt)
	original, data := synthetic(t, tt, writer, 1, "original")
	head, err := r.Receive(ctx, original, fetch(data))
	ok(t, err)
	// One pending generation already has every byte. Another still needs
	// data. Neither may advance once a fork is discovered.
	ready, readyObjects := synthetic(t, tt, writer, 2, "ready")
	readyID, err := r.Begin(ctx, ready)
	ok(t, err)
	for id, body := range readyObjects {
		ok(t, r.Put(ctx, readyID, id, body))
	}
	pending, pendingObjects := synthetic(t, tt, writer, 3, "receiving")
	pendingID, err := r.Begin(ctx, pending)
	ok(t, err)
	fork, _ := synthetic(t, tt, writer, 3, "conflicting reception")
	if _, err = r.Begin(ctx, fork); !errors.Is(err, ErrConflict) {
		t.Fatal("conflict with pending catalog was missed", err)
	}
	if _, err = r.Begin(ctx, pending); !errors.Is(err, ErrConflict) {
		t.Fatal("pending replay was allowed", err)
	}
	for id, body := range pendingObjects {
		if err = r.Put(ctx, pendingID, id, body); !errors.Is(err, ErrConflict) {
			t.Fatal("fenced reception accepted an object", err)
		}
	}
	if err = r.Complete(ctx, readyID); !errors.Is(err, ErrConflict) {
		t.Fatal("previously staged generation was published", err)
	}
	if _, err = r.ReceiveBatch(ctx, ready, 2, MaxObject, fetch(readyObjects)); !errors.Is(err, ErrConflict) {
		t.Fatal("batch resumed a pending publication", err)
	}
	s := requireSignedFork(t, r, 3, pendingID, Hash(fork))
	if s.LatestComplete != head || s.HighestSequence != 3 || len(s.Receiving) != 2 || len(s.Complete) != 1 {
		t.Fatal("fenced pending generation changed the head", s)
	}
	ok(t, r.VerifyComplete(ctx, head))
}

func TestSignedForkBlocksRetirement(t *testing.T) {
	for _, path := range []string{"ordinary", "historical"} {
		t.Run(path, func(t *testing.T) {
			tt, writer, maintenance := trust(t)
			r := openTest(t, filepath.Join(temp(t), "replica"), tt)
			first, data := synthetic(t, tt, writer, 1, "retained")
			old, err := r.Receive(ctx, first, fetch(data))
			ok(t, err)
			latest, data := synthetic(t, tt, writer, 3, "newer")
			head, err := r.Receive(ctx, latest, fetch(data))
			ok(t, err)

			// A known conflicting sequence below the head is not an
			// ordinary rollback, even on the history admission path.
			begin := r.Begin
			if path == "historical" {
				begin = r.BeginHistorical
			}
			fork, _ := synthetic(t, tt, writer, 1, "fork of retained version")
			if _, err = begin(ctx, fork); !errors.Is(err, ErrConflict) {
				t.Fatal("known historical fork missed", err)
			}
			requireSignedFork(t, r, 1, old, Hash(fork))
			// Sign at the current revision, targeting an unpinned, non-head
			// generation. Neither a stale permit nor a pin can explain denial.
			permission := permit(t, r, maintenance, old)
			if removed, err := r.Maintain(ctx, permission); !errors.Is(err, ErrConflict) || removed != 0 {
				t.Fatal("retirement proceeded despite signed fork", removed, err)
			}
			ok(t, r.VerifyComplete(ctx, old))
			ok(t, r.VerifyComplete(ctx, head))
			s := requireSignedFork(t, r, 1, old, Hash(fork))
			if s.LatestComplete != head || s.HighestSequence != 3 || len(s.Complete) != 2 {
				t.Fatal("retirement changed protected history", s)
			}
		})
	}
}

func TestSignedForkSurvivesWorkerIndexRecovery(t *testing.T) {
	tt, writer, _ := trust(t)
	_, node, err := ed25519.GenerateKey(rand.Reader)
	ok(t, err)
	dir := filepath.Join(temp(t), "replica")
	ok(t, os.Mkdir(dir, 0700))
	open := func(initialize bool) *Replica {
		t.Helper()
		r, err := OpenWorkerAt(nil, dir, tt, initialize, node)
		ok(t, err)
		t.Cleanup(func() { r.Close() })
		return r
	}
	r := open(true)
	first, data := synthetic(t, tt, writer, 1, "worker head")
	head, err := r.Receive(ctx, first, fetch(data))
	ok(t, err)
	ok(t, r.EnableIndexCopy(ctx))
	fork, _ := synthetic(t, tt, writer, 1, "worker fork")
	if _, err = r.Begin(ctx, fork); !errors.Is(err, ErrConflict) {
		t.Fatal("worker accepted a fork", err)
	}
	ok(t, r.Close())
	r = open(false)
	requireSignedFork(t, r, 1, head, Hash(fork))
	ok(t, r.Close())

	// Reconstruct from the actual signed copy and anchor after primary loss.
	ok(t, os.Remove(filepath.Join(dir, "state.json")))
	changed, err := RecoverIndexCopyAt(nil, ctx, dir, tt, node, nil)
	ok(t, err)
	if !changed {
		t.Fatal("primary index was not reconstructed")
	}
	r = open(false)
	requireSignedFork(t, r, 1, head, Hash(fork))
	next, _ := synthetic(t, tt, writer, 2, "post-recovery attempt")
	if _, err = r.Begin(ctx, next); !errors.Is(err, ErrConflict) {
		t.Fatal("index reconstruction cleared the fence", err)
	}
	ok(t, r.VerifyComplete(ctx, head))
}

func forkFileBytes(t *testing.T, dir, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	ok(t, err)
	return raw
}

func TestSignedForkDuringBatchFetchRejectsLatePayload(t *testing.T) {
	tt, writer, _ := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	other, err := Open(dir, tt, false)
	ok(t, err)
	defer other.Close()
	first, data := synthetic(t, tt, writer, 1, "retained")
	head, err := r.Receive(ctx, first, fetch(data))
	ok(t, err)
	pending, data := synthetic(t, tt, writer, 2, "pending")
	batch, err := r.ReceiveBatch(ctx, pending, 1, MaxObject, fetch(data))
	ok(t, err)
	if batch.Complete || batch.VerifiedObjects != 1 || batch.TotalObjects != 2 {
		t.Fatal("expected a single durable object", batch)
	}
	before, err := r.Status(ctx)
	ok(t, err)
	checkpoint := filepath.Join("verification", verificationName(Hash(pending), ""))
	prefix := forkFileBytes(t, dir, checkpoint)
	fork, _ := synthetic(t, tt, writer, 2, "concurrent fork")
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var late Object
	var fenced []byte
	batch, err = r.ReceiveBatch(bounded, pending, 1, MaxObject, func(ref Object) ([]byte, error) {
		// The first handle has selected the last missing object and released
		// its lock. Commit the fork on another handle before returning bytes.
		if _, e := other.Begin(bounded, fork); !errors.Is(e, ErrConflict) {
			t.Fatal("fork was not recorded during fetch", e)
		}
		fenced = forkFileBytes(t, dir, "state.json")
		late = ref
		return data[ref.ID], nil
	})
	if !errors.Is(err, ErrConflict) || late.ID == "" || batch.Complete || batch.WrittenBytes != 0 {
		t.Fatal("late bytes advanced the interrupted batch", batch, err)
	}
	check := func() {
		t.Helper()
		s := requireSignedFork(t, r, 2, Hash(pending), Hash(fork))
		if s.Revision != before.Revision+1 || s.LatestComplete != head || len(s.Receiving) != 1 || s.Receiving[0] != Hash(pending) {
			t.Fatal("fork or refusal changed pending state", s)
		}
		if !bytes.Equal(fenced, forkFileBytes(t, dir, "state.json")) || !bytes.Equal(prefix, forkFileBytes(t, dir, checkpoint)) {
			t.Fatal("late payload or retry rewrote the index or checkpoint")
		}
		if _, e := os.Lstat(filepath.Join(dir, "objects", late.ID)); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("late payload was stored despite the fence", e)
		}
	}
	check()
	if _, err = r.ReceiveBatch(ctx, pending, 1, MaxObject, func(Object) ([]byte, error) {
		t.Fatal("retry fetched a fenced object")
		return nil, nil
	}); !errors.Is(err, ErrConflict) {
		t.Fatal("retry bypassed the fence", err)
	}
	check()
	ok(t, r.VerifyComplete(ctx, head))
}

func TestSignedForkLostReplyPreservesWorkerIndex(t *testing.T) {
	tt, writer, _ := trust(t)
	_, node, err := ed25519.GenerateKey(rand.Reader)
	ok(t, err)
	dir := filepath.Join(temp(t), "replica")
	ok(t, os.Mkdir(dir, 0700))
	r, err := OpenWorkerAt(nil, dir, tt, true, node)
	ok(t, err)
	defer r.Close()
	first, data := synthetic(t, tt, writer, 1, "worker head")
	head, err := r.Receive(ctx, first, fetch(data))
	ok(t, err)
	ok(t, r.EnableIndexCopy(ctx))
	before, err := r.Status(ctx)
	ok(t, err)
	fork, _ := synthetic(t, tt, writer, 1, "lost reply")
	r.Fault = func(point string) error {
		if point == "state-durable" {
			return ioFailure
		}
		return nil
	}
	if _, err = r.Begin(ctx, fork); !errors.Is(err, ioFailure) || errors.Is(err, ErrConflict) {
		t.Fatal("did not lose the reply after durable conflict", err)
	}
	ok(t, r.Close())
	files := map[string][]byte{}
	for _, name := range []string{"state.json", indexCopyName, indexAnchorName} {
		files[name] = forkFileBytes(t, dir, name)
	}
	r, err = OpenWorkerAt(nil, dir, tt, false, node)
	ok(t, err)
	defer r.Close()
	s := requireSignedFork(t, r, 1, head, Hash(fork))
	if s.Revision != before.Revision+1 {
		t.Fatal("lost reply did not commit exactly one revision", s)
	}
	other, _ := synthetic(t, tt, writer, 1, "another rejected branch")
	for _, raw := range [][]byte{fork, other} {
		if _, err = r.Begin(ctx, raw); !errors.Is(err, ErrConflict) {
			t.Fatal("retry admitted a conflicting branch", err)
		}
		after := requireSignedFork(t, r, 1, head, Hash(fork))
		if after.Revision != s.Revision || after.LatestComplete != head {
			t.Fatal("repeated refusal changed worker state", after)
		}
		for name, original := range files {
			if !bytes.Equal(original, forkFileBytes(t, dir, name)) {
				t.Fatal("repeated refusal changed", name)
			}
		}
	}
	ok(t, r.VerifyComplete(ctx, head))
}

func TestSignedForkAfterRetirement(t *testing.T) {
	for _, path := range []string{"ordinary", "historical", "unseen"} {
		t.Run(path, func(t *testing.T) {
			tt, writer, maintenance := trust(t)
			dir := filepath.Join(temp(t), "replica")
			r := openTest(t, dir, tt)
			first, data := synthetic(t, tt, writer, 1, "retired")
			old, err := r.Receive(ctx, first, fetch(data))
			ok(t, err)
			second, data := synthetic(t, tt, writer, 2, "retained")
			head, err := r.Receive(ctx, second, fetch(data))
			ok(t, err)
			removed, err := r.Maintain(ctx, permit(t, r, maintenance, old))
			ok(t, err)
			if removed == 0 || !errors.Is(r.VerifyComplete(ctx, old), ErrIncomplete) {
				t.Fatal("prior generation was not retired")
			}
			ok(t, r.Close())
			r, err = Open(dir, tt, false)
			ok(t, err)
			defer r.Close()
			if _, err = r.BeginHistorical(ctx, first); !errors.Is(err, ErrProtected) {
				t.Fatal("retired ID was not protected", err)
			}
			s, err := r.Status(ctx)
			ok(t, err)
			if s.Conflict != nil || s.HighestSequence != 2 || s.LatestComplete != head || len(s.Complete) != 1 {
				t.Fatal("exact retired replay changed the retained head or caused a fork", s)
			}
			if path == "unseen" {
				// Skip a sequence to distinguish a genuine historical gap
				// from a sequence known through a retirement record.
				fourth, objects := synthetic(t, tt, writer, 4, "new head")
				latest, err := r.Receive(ctx, fourth, fetch(objects))
				ok(t, err)
				third, missing := synthetic(t, tt, writer, 3, "unseen history")
				if _, err = r.Begin(ctx, third); !errors.Is(err, ErrRollback) {
					t.Fatal("ordinary admission accepted an unknown older sequence", err)
				}
				id, err := r.BeginHistorical(ctx, third)
				ok(t, err)
				for key, body := range missing {
					ok(t, r.Put(ctx, id, key, body))
				}
				ok(t, r.Complete(ctx, id))
				ok(t, r.VerifyComplete(ctx, id))
				ok(t, r.VerifyComplete(ctx, head))
				s, err = r.Status(ctx)
				ok(t, err)
				if s.Conflict != nil || s.HighestSequence != 4 || s.LatestComplete != latest || len(s.Complete) != 3 {
					t.Fatal("unseen history changed the head or caused a fork", s)
				}
				return
			}

			begin := r.Begin
			if path == "historical" {
				begin = r.BeginHistorical
			}
			fork, _ := synthetic(t, tt, writer, 1, "replacement for retired ID")
			if _, err = begin(ctx, fork); !errors.Is(err, ErrConflict) {
				t.Fatal("retirement lost the signed sequence binding", err)
			}
			ok(t, r.Close())
			r, err = Open(dir, tt, false)
			ok(t, err)
			defer r.Close()
			fenced := requireSignedFork(t, r, 1, old, Hash(fork))
			if fenced.Revision != s.Revision+1 || fenced.LatestComplete != head || fenced.HighestSequence != 2 || len(fenced.Complete) != 1 || len(fenced.Receiving) != 0 {
				t.Fatal("fork of retired history changed the retained generations", fenced)
			}
			next, _ := synthetic(t, tt, writer, 3, "after retired fork")
			if _, err = r.Begin(ctx, next); !errors.Is(err, ErrConflict) {
				t.Fatal("retired fork did not fence the reopened domain", err)
			}
			ok(t, r.VerifyComplete(ctx, head))
		})
	}
}

func TestSignedForkCapacityFailureDoesNotClaimConflict(t *testing.T) {
	tt, writer, _ := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	first, data := synthetic(t, tt, writer, 1, "accepted")
	head, err := r.Receive(ctx, first, fetch(data))
	ok(t, err)
	before := forkFileBytes(t, dir, "state.json")
	fork, _ := synthetic(t, tt, writer, 1, "not yet recorded")
	r.Admit = func(name string, _ int) (func(bool) error, error) {
		if name != "state.json" {
			t.Fatal("unexpected write before recording the fork", name)
		}
		return nil, statefile.ErrCapacity
	}
	if _, err = r.Begin(ctx, fork); !errors.Is(err, statefile.ErrCapacity) || errors.Is(err, ErrConflict) {
		t.Fatal("uncommitted fence must report capacity failure only", err)
	}
	ok(t, r.Close())
	r, err = Open(dir, tt, false)
	ok(t, err)
	defer r.Close()
	s, err := r.Status(ctx)
	ok(t, err)
	if s.Conflict != nil || s.LatestComplete != head || !bytes.Equal(before, forkFileBytes(t, dir, "state.json")) {
		t.Fatal("denied write changed the durable index", s)
	}
	if _, err = r.Begin(ctx, fork); !errors.Is(err, ErrConflict) || errors.Is(err, statefile.ErrCapacity) {
		t.Fatal("retry failed to record the signed fork", err)
	}
	fenced := requireSignedFork(t, r, 1, head, Hash(fork))
	if fenced.Revision != s.Revision+1 {
		t.Fatal("retry did not record exactly one conflict", fenced)
	}
	ok(t, r.VerifyComplete(ctx, head))
}
