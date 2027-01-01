package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/teststore"
)

func newJournalBudget(t *testing.T, prefix string) (*Worker, string) {
	t.Helper()
	root := teststore.Root(t)
	dir := filepath.Join(root, prefix)
	must(t, os.MkdirAll(dir, 0700))
	limits := diskbudget.Limits{Capacity: 64 << 20, Reserve: 2 << 20, Spool: 8 << 20, Telemetry: 1 << 20}
	budget, err := diskbudget.Open(t.Context(), root, limits, true)
	must(t, err)
	t.Cleanup(func() { must(t, budget.Close()) })
	return &Worker{budget: budget}, dir
}

func TestWorkerPeerJournalBatchBindsPrefixAndSettlesFailedWrite(t *testing.T) {
	for _, name := range []string{"peer", "recovery-tenant"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			prefix := "domains/domain/repository/1/" + name
			w, dir := newJournalBudget(t, prefix)
			changed := errors.New("worker volume changed")
			calls := 0
			w.guard = func(context.Context) error {
				calls++
				if calls > 1 {
					return changed
				}
				return nil
			}
			writes := []diskbudget.Write{
				{Name: "jobs-page-00-0.json", Size: 128 << 10},
				{Name: "jobs.json", Size: 1024},
			}
			original := slices.Clone(writes)
			finish, err := w.journalAdmission(prefix)(ctx, writes)
			must(t, err)
			during, statusErr := w.budget.Status(ctx)
			// A replacement fails before publishing the page. Conservatively
			// charge that attempt, but never charge the unstarted index.
			file, writeErr := os.OpenFile(filepath.Join(dir, original[0].Name), os.O_WRONLY, 0)
			if file != nil {
				file.Close()
			}
			err = finish(0, true)
			must(t, statusErr)
			if !errors.Is(writeErr, os.ErrNotExist) || !errors.Is(err, changed) || calls != 2 {
				t.Fatalf("write %v, settlement %v, guard calls %d", writeErr, err, calls)
			}
			if !slices.Equal(writes, original) || len(during.Pending) != len(original) {
				t.Fatal("journal writes mutated or batch not reserved together")
			}
			expected := map[string]int64{}
			for _, write := range original {
				expected[prefix+"/"+write.Name] = diskbudget.WriteCharge(write.Size)
				if write.Name != "jobs.json" {
					expected[prefix+"/"+write.Name] += diskbudget.WriteCharge(write.Size)
				}
			}
			for _, r := range during.Pending {
				if r.Class != "spool" || expected[r.Path] != r.Bytes {
					t.Fatalf("unexpected journal reservation %+v", r)
				}
				delete(expected, r.Path)
			}
			after, err := w.budget.Status(ctx)
			must(t, err)
			if len(expected) != 0 || len(after.Pending) != 0 || after.Used["spool"]-during.Used["spool"] != diskbudget.WriteCharge(original[0].Size) {
				t.Fatal("failure or final guard refusal lost the batch accounting boundary")
			}
		})
	}
}

func TestWorkerPeerJournalBatchRefusalsAndCancellation(t *testing.T) {
	ctx := t.Context()
	const prefix = "domains/domain/repository/1/peer"
	w, _ := newJournalBudget(t, prefix)
	before, err := w.budget.Status(ctx)
	must(t, err)
	index := diskbudget.Write{Name: "jobs.json", Size: 1024}
	refused := func(worker *Worker, dir string, want error, writes ...diskbudget.Write) {
		t.Helper()
		finish, err := worker.journalAdmission(dir)(ctx, writes)
		if finish != nil {
			must(t, finish(0, false))
			t.Fatal("unexpected admission", dir, writes)
		}
		if !errors.Is(err, want) {
			t.Fatalf("admission %q %+v returned %v, want %v", dir, writes, err, want)
		}
	}
	refused(&Worker{}, prefix, ErrDenied, index)
	guardErr := errors.New("guard refused journal")
	w.guard = func(context.Context) error { return guardErr }
	refused(w, prefix, guardErr, index)
	w.guard = nil
	for _, name := range []string{"", ".", "..", "/jobs.json", "../jobs.json", "sub/file", "sub/../file", "dir\\file", "a\x00b"} {
		refused(w, prefix, diskbudget.ErrInvalid, index, diskbudget.Write{Name: name, Size: 4096})
	}
	for _, dir := range []string{"", ".", "../peer", "/peer", "sub/../peer"} {
		refused(w, dir, diskbudget.ErrInvalid, index)
	}
	refused(w, prefix, diskbudget.ErrCapacity, diskbudget.Write{Name: "jobs-page-00-0.json", Size: 4 << 20}, index)
	after, err := w.budget.Status(ctx)
	must(t, err)
	if len(after.Pending) != 0 || after.Revision != before.Revision {
		t.Fatal("refusal changed budget state")
	}

	request, cancel := context.WithCancel(ctx)
	defer cancel()
	finish, err := w.journalAdmission(prefix)(request, []diskbudget.Write{{Name: "jobs-page-00-0.json", Size: 4096}, index})
	must(t, err)
	cancel()
	if err := finish(0, false); !errors.Is(err, context.Canceled) {
		t.Fatal("request cancellation not observed at settlement", err)
	}
	after, err = w.budget.Status(ctx)
	must(t, err)
	if len(after.Pending) != 0 || after.Used["spool"] != before.Used["spool"] {
		t.Fatal("cancellation retained an unstarted reservation")
	}
}
