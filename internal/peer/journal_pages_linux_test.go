package peer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
)

func historyRoot(t *testing.T, j *Journal) []byte {
	t.Helper()
	b, err := regularRead(j.root, "jobs.json", maxJournal)
	must(t, err)
	return b
}

func TestPeerJournalSplitCommitKeepsLegacyOnInterruption(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	seedServeHistory(t, f, f.b, maxJobs, "RELEASED")
	old := historyRoot(t, f.b.journal)
	next := historyServe(f, f.b, maxJobs)
	for i := range 3 {
		j := f.b.journal
		calls, committed := 0, 0
		j.Admit = func(name string, size int) (func(bool) error, error) {
			if (name == "jobs.json") != (calls == 2) || size < 1 || size > maxJournal {
				t.Fatal("write order or size", calls, name, size)
			}
			calls++
			if calls == i+1 {
				return nil, ErrCapacity
			}
			return func(ok bool) error {
				if !ok {
					t.Fatal("unexpected failed write")
				}
				committed++
				return nil
			}, nil
		}
		if _, err := j.Begin(ctx, next); !errors.Is(err, ErrCapacity) || calls != i+1 || committed != i {
			t.Fatal("interruption", i, err, calls, committed)
		}
		reopenPeerHistory(t, f, f.b)
		j = f.b.journal
		if !bytes.Equal(historyRoot(t, j), old) {
			t.Fatal("changed the legacy state before index publication")
		}
		s, err := j.load()
		must(t, err)
		if len(s.Jobs) != maxJobs || s.Format != Format || s.IndexDigest != "" || len(s.Pages) != 0 {
			t.Fatal("legacy state changed")
		}
		if _, err := j.Read(ctx, next); !errors.Is(err, ErrUnavailable) {
			t.Fatal("admitted without a commit", err)
		}
		changed := historyServe(f, f.b, 0)
		changed.Expected, changed.Generation = next.Generation, next.Generation
		if _, err = j.Begin(ctx, changed); !errors.Is(err, ErrConflict) {
			t.Fatal("lost old binding", err)
		}
	}
	_, err := f.b.journal.Begin(ctx, next)
	must(t, err)
	reopenPeerHistory(t, f, f.b)
	j := f.b.journal
	state, err := j.load()
	must(t, err)
	if state.Format != JournalIndexFormat || len(state.Pages) != 2 || state.Jobs != nil || state.Pages[0].Count+state.Pages[1].Count != maxJobs+1 {
		t.Fatal("missing index")
	}
	prior := historyRoot(t, j)
	j.Admit = func(name string, size int) (func(bool) error, error) {
		if name == "jobs.json" {
			return nil, ErrCapacity
		}
		return func(bool) error { return nil }, nil
	}
	if err = j.Update(ctx, next, "TRANSFERRING", nil, Counters{ReadbackBytes: 12}); !errors.Is(err, ErrCapacity) {
		t.Fatal("failed to interrupt page update", err)
	}
	reopenPeerHistory(t, f, f.b)
	j = f.b.journal
	if !bytes.Equal(historyRoot(t, j), prior) {
		t.Fatal("updated index without final admission")
	}
	saved, err := j.Read(ctx, next)
	must(t, err)
	if saved.Phase != "PENDING" || saved.Attempt != 1 || saved.Counters != (Counters{}) {
		t.Fatal("uncommitted page won on restart")
	}
	must(t, j.Update(ctx, next, "TRANSFERRING", nil, Counters{ReadbackBytes: 12}))
	must(t, j.Update(ctx, next, "RELEASED", nil, Counters{ReadbackBytes: 19}))
	reopenPeerHistory(t, f, f.b)
	saved, err = f.b.journal.Read(ctx, next)
	must(t, err)
	if saved.Phase != "RELEASED" || saved.Counters.ReadbackBytes != 19 {
		t.Fatal("alternate slots did not rotate correctly")
	}
}

func TestPeerJournalAtomicSpoolAndFenceAtSplit(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	seedServeHistory(t, f, f.b, maxJobs, "RELEASED")
	next := historyServe(f, f.b, maxJobs)
	first := historyServe(f, f.b, 0)
	j := f.b.journal
	_, err := j.Read(ctx, first)
	must(t, err)
	before := historyRoot(t, j)
	dir := filepath.Join(f.b.dir, "journal")
	limits := diskbudget.Limits{Capacity: 32 << 20, Reserve: 4 << 20, Spool: 8 << 20, Telemetry: 1 << 20}
	budget, err := diskbudget.Open(ctx, dir, limits, true)
	must(t, err)
	defer budget.Close()
	j.Admit = func(string, int) (func(bool) error, error) {
		t.Fatal("bypassed batch reservation")
		return nil, ErrDenied
	}
	j.AdmitBatch = func(_ context.Context, writes []diskbudget.Write) (func(int, bool) error, error) {
		if len(writes) != 3 || writes[2].Name != "jobs.json" {
			t.Fatal("did not reserve both pages and index together", writes)
		}
		// Both pages would fit, but the root needs another reservation.
		remaining := diskbudget.WriteCharge(writes[0].Size) + diskbudget.WriteCharge(writes[1].Size)
		if remaining < diskbudget.WriteCharge(len(before)) {
			t.Fatal("expected enough space to update legacy journal")
		}
		usage, err := budget.Status(ctx)
		must(t, err)
		padding := limits.Spool - (2 << 20) - usage.Used["spool"] - remaining - (64 << 10)
		fill, err := budget.ReserveBatch(ctx, []diskbudget.Write{{Name: "other-pending", Size: int(padding / 4096 * 4096)}})
		must(t, err)
		defer func() { must(t, fill(0, false)) }()
		pair, err := budget.ReserveBatch(ctx, writes[:2])
		must(t, err)
		must(t, pair(0, false))
		return budget.ReserveJournal(ctx, writes)
	}
	if _, err := j.Begin(ctx, next); !errors.Is(err, ErrCapacity) {
		t.Fatal("missing peak refusal", err)
	}
	for _, id := range []int{0, 1} {
		if _, err := j.root.Lstat(journalPageRef{ID: id}.name()); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("charged a partial split", id, err)
		}
	}
	if !bytes.Equal(historyRoot(t, j), before) {
		t.Fatal("changed full journal on quota refusal")
	}
	reopenPeerHistory(t, f, f.b)
	j = f.b.journal
	must(t, budget.Reconcile(ctx, limits))
	j.Admit = budget.Admission("")
	must(t, j.Update(ctx, first, "TRANSFERRING", nil, Counters{}))
	old := historyRoot(t, j)
	checks, settled := 0, 0
	j.AdmitBatch = func(_ context.Context, writes []diskbudget.Write) (func(int, bool) error, error) {
		return func(n int, uncertain bool) error {
			if n != 1 || uncertain {
				t.Fatalf("incorrect settlement %d %v", n, uncertain)
			}
			settled++
			return nil
		}, nil
	}
	j.CheckWrite = func(context.Context) error {
		checks++
		if checks == 2 {
			return ErrDenied
		}
		return nil
	}
	if _, err := j.Begin(ctx, next); !errors.Is(err, ErrDenied) || checks != 2 || settled != 1 || !bytes.Equal(historyRoot(t, j), old) {
		t.Fatal("lost worker fence", err, checks, settled)
	}
	reopenPeerHistory(t, f, f.b)
	j = f.b.journal
	saved, err := j.Read(ctx, first)
	must(t, err)
	if saved.Phase != "TRANSFERRING" {
		t.Fatal("lost the active binding on refusal")
	}
	must(t, budget.Reconcile(ctx, limits))
	j.AdmitBatch = budget.ReserveJournal
	_, err = j.Begin(ctx, next)
	must(t, err)
	usage, err := budget.Status(ctx)
	must(t, err)
	if len(usage.Pending) != 0 {
		t.Fatal("unsettled peak")
	}
}

func TestPeerJournalIndexAndPageIntegrity(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	seedServeHistory(t, f, f.b, maxJobs, "RELEASED")
	j := f.b.journal
	next := historyServe(f, f.b, maxJobs)
	_, err := j.Begin(ctx, next)
	must(t, err)
	initial := historyRoot(t, j)
	state, err := j.load()
	must(t, err)
	dir := filepath.Join(f.b.dir, "journal")
	check := func(name string, bad []byte) {
		t.Helper()
		path := filepath.Join(dir, name)
		old, err := os.ReadFile(path)
		must(t, err)
		must(t, os.WriteFile(path, bad, 0600))
		if opened, err := OpenJournal(dir, f.b.id, f.trust, false); err == nil {
			opened.Close()
			t.Fatal("accepted damaged journal", name)
		}
		must(t, os.WriteFile(path, old, 0600))
	}
	check(state.Pages[0].name(), []byte("{"))
	other, err := regularRead(j.root, state.Pages[1].name(), maxJournal)
	must(t, err)
	check(state.Pages[0].name(), other)
	for _, change := range []func(*journalState){
		func(s *journalState) { s.IndexDigest = strings.Repeat("a", 64) },
		func(s *journalState) { s.Pages[1].ID = s.Pages[0].ID },
		func(s *journalState) { s.Pages[1].Upper = s.Pages[0].Upper },
		func(s *journalState) { s.Pages[0].Slot = 2 },
		func(s *journalState) { s.Pages[0].Count-- },
		func(s *journalState) { s.Pages[0].Active++ },
		func(s *journalState) { s.Pages[0].Upper = strings.Repeat("0", 64) },
		func(s *journalState) { s.Pages[0].Digest = s.Pages[1].Digest },
		func(s *journalState) { s.Self = f.a.id },
	} {
		var broken journalState
		must(t, json.Unmarshal(initial, &broken))
		change(&broken)
		if broken.IndexDigest == state.IndexDigest {
			broken.IndexDigest = broken.indexDigest()
		}
		raw, err := json.Marshal(broken)
		must(t, err)
		check("jobs.json", raw)
	}
	// A changed active count in another page cannot pass a live checked read.
	inactive := 0
	if jobKey(next) <= state.Pages[0].Upper {
		inactive = 1
	}
	state.Pages[inactive].Active++
	corrupt, err := json.Marshal(state)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(dir, "jobs.json"), corrupt, 0600))
	if _, err = j.Read(ctx, next); !errors.Is(err, ErrProtocol) {
		t.Fatal("unbound active count", err)
	}
	must(t, os.WriteFile(filepath.Join(dir, "jobs.json"), initial, 0600))
	reopenPeerHistory(t, f, f.b)
	if _, err := f.b.journal.Read(ctx, next); err != nil {
		t.Fatal(err)
	}
}

func TestPeerJournalRefusesForeignStagingFiles(t *testing.T) {
	f := newFixture(t)
	seedServeHistory(t, f, f.b, maxJobs, "RELEASED")
	j := f.b.journal
	old := historyRoot(t, j)
	next := historyServe(f, f.b, maxJobs)
	dir := filepath.Join(f.b.dir, "journal")
	path := filepath.Join(dir, journalPageRef{ID: 0}.name())
	marker := []byte("unrelated file")
	other := filepath.Join(f.b.dir, "marker")
	must(t, os.WriteFile(other, marker, 0600))
	for _, symlink := range []bool{false, true} {
		if symlink {
			must(t, os.Symlink(other, path))
		} else {
			must(t, os.WriteFile(path, marker, 0600))
		}
		if _, err := j.Begin(t.Context(), next); err == nil {
			t.Fatal("overwrote a foreign path")
		}
		for _, p := range []string{path, other} {
			b, err := os.ReadFile(p)
			must(t, err)
			if !bytes.Equal(b, marker) {
				t.Fatal("foreign data changed")
			}
		}
		if !bytes.Equal(historyRoot(t, j), old) {
			t.Fatal("changed the legacy journal")
		}
		if _, err := j.root.Lstat(journalPageRef{ID: 1}.name()); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("wrote another page before checking all destinations", err)
		}
		must(t, os.Remove(path))
	}
}

func TestPeerJournalSecondSplitAndPermanentCapacity(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	seedServeHistory(t, f, f.b, maxJobs, "RELEASED")
	j := f.b.journal
	_, err := j.Begin(ctx, historyServe(f, f.b, maxJobs))
	must(t, err)
	s, err := j.load()
	must(t, err)
	// Grow only one existing range to its next split. This keeps the fixture
	// small while exercising the same slot rotation and key selection.
	var key Binding
	lower := s.Pages[0].Upper
	upper := s.Pages[1].Upper
	s.selected = 1
	s.Jobs, err = j.readJournalPage(s.Pages, 1)
	must(t, err)
	for i := maxJobs + 1; len(s.Jobs) <= maxJobs && i < 10*maxJobs; i++ {
		b := historyServe(f, f.b, i)
		if jobKey(b) > lower {
			key = b
			s.Jobs[jobKey(b)] = Job{Binding: b, Attempt: 1, Phase: "RELEASED", UpdatedUnix: 1}
		}
	}
	if len(s.Jobs) != maxJobs+1 {
		t.Fatal("could not seed second split")
	}
	full := s
	full.Pages = make([]journalPageRef, maxJournalPages)
	for i := range full.Pages {
		full.Pages[i] = journalPageRef{ID: i, Upper: fmt.Sprintf("%064x", i+1), Count: 512, Digest: generation.Hash([]byte(fmt.Sprint(i)))}
	}
	full.selected = maxJournalPages - 1
	full.Pages[full.selected].Upper = upper
	full.Pages[full.selected].Count = maxJobs
	if !validJournalIndex(full.Pages) {
		t.Fatal("invalid capacity fixture")
	}
	if err = j.commit(ctx, full); !errors.Is(err, ErrCapacity) {
		t.Fatal("permanent history exhaustion signaled as a retry", err)
	}
	must(t, j.commit(ctx, s))
	reopenPeerHistory(t, f, f.b)
	j = f.b.journal
	index, err := j.load()
	must(t, err)
	if len(index.Pages) != 3 || index.Pages[0].Upper != lower || index.Pages[2].Upper != upper || index.Pages[1].ID != 2 || index.Pages[2].ID != 0 {
		t.Fatal("changed an unrelated range on second split")
	}
	for _, b := range []Binding{historyServe(f, f.b, 0), historyServe(f, f.b, 1), historyServe(f, f.b, maxJobs), key} {
		job, err := j.Read(ctx, b)
		must(t, err)
		if job.Binding != b || job.Attempt != 1 {
			t.Fatal("operation lost after second split")
		}
	}
}
