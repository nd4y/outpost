package diskbudget

import (
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func batchStatus(t *testing.T, b *Budget) State {
	t.Helper()
	s, err := b.Status(t.Context())
	must(t, err)
	return s
}

func TestReserveJournalRequiresRepeatHeadroom(t *testing.T) {
	b, root := newBudget(t)
	ctx := t.Context()
	writes := []Write{{"left", 1 << 20}, {"right", 1 << 20}, {"jobs.json", 4096}}
	store := func(w Write) {
		t.Helper()
		path := filepath.Join(root, "replacement")
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(t, err)
		_, err = file.Write(make([]byte, w.Size))
		must(t, err)
		must(t, file.Sync())
		must(t, file.Close())
		must(t, os.Rename(path, filepath.Join(root, w.Name)))
	}
	store(writes[2])
	must(t, b.Reconcile(ctx, testLimits))
	limits := testLimits
	pages := WriteCharge(writes[0].Size) + WriteCharge(writes[1].Size)
	peak := pages + WriteCharge(writes[2].Size)
	limits.Spool = ledgerReserve + batchStatus(t, b).Used["spool"] + peak
	must(t, b.Reconcile(ctx, limits))
	// The first attempt fits exactly. A split that could leave a page
	// behind must be refused before writing even the reservation ledger.
	finish, err := b.ReserveBatch(ctx, writes)
	must(t, err)
	must(t, finish(0, false))
	before := batchStatus(t, b)
	if f, err := b.ReserveJournal(ctx, writes); !errors.Is(err, ErrCapacity) || f != nil {
		t.Fatal("admitted without repeat space", err)
	}
	if !reflect.DeepEqual(before, batchStatus(t, b)) {
		t.Fatal("refusal changed the ledger")
	}

	limits.Spool += pages
	must(t, b.Reconcile(ctx, limits))
	finish, err = b.ReserveJournal(ctx, writes)
	must(t, err)
	held := batchStatus(t, b)
	var reserved int64
	for _, r := range held.Pending {
		reserved += r.Bytes
	}
	if len(held.Pending) != 3 || reserved != peak+pages {
		t.Fatal("wrong peak or repeat allowance", held.Pending)
	}
	if err := b.CheckWrite(ctx, "interloper", 1); !errors.Is(err, ErrCapacity) {
		t.Fatal("another writer could consume the repeat allowance", err)
	}
	store(writes[0])
	must(t, finish(1, false))
	left, err := b.size(writes[0].Name)
	must(t, err)
	partial := batchStatus(t, b)
	if len(partial.Pending) != 0 || partial.Used["spool"] != held.Used["spool"]+left+overhead {
		t.Fatal("interruption charged unused writes or repeat space")
	}

	// Simulate startup with the old index and the first staged page.
	must(t, b.Reconcile(ctx, limits))
	prior := batchStatus(t, b)
	finish, err = b.ReserveJournal(ctx, writes)
	must(t, err)
	retry := batchStatus(t, b)
	want := prior.Used["spool"]
	for _, w := range writes {
		previous, err := b.size(w.Name)
		must(t, err)
		store(w)
		current, err := b.size(w.Name)
		must(t, err)
		want += current - previous
		if previous == 0 {
			want += overhead
		}
	}
	must(t, finish(3, false))
	after := batchStatus(t, b)
	if len(retry.Pending) != 3 || len(after.Pending) != 0 || after.Used["spool"] != want {
		t.Fatal("retry failed to settle actual page and index growth", after.Used, want)
	}
}

func TestReserveJournalExistingPageGrowthAndUncertainWrite(t *testing.T) {
	b, root := newBudget(t)
	ctx := t.Context()
	must(t, os.WriteFile(filepath.Join(root, "page"), make([]byte, 32768), 0600))
	must(t, b.Reconcile(ctx, testLimits))
	previous, err := b.size("page")
	must(t, err)
	for _, size := range []int{4096, 128<<10 + 1} {
		writes := []Write{{"page", size}, {"index", 4096}}
		before := batchStatus(t, b)
		finish, err := b.ReserveJournal(ctx, writes)
		must(t, err)
		during := batchStatus(t, b)
		charge := WriteCharge(size)
		growth := max(0, charge-overhead-previous)
		if previous == 0 {
			growth = charge
		}
		for _, r := range during.Pending {
			if r.Path == "page" && r.Bytes != charge+growth || r.Path == "index" && r.Bytes != WriteCharge(4096) {
				t.Fatal("wrong retained page or index allowance", r)
			}
		}
		must(t, finish(0, true))
		after := batchStatus(t, b)
		if len(during.Pending) != 2 || len(after.Pending) != 0 || after.Used["spool"] != before.Used["spool"]+charge {
			t.Fatal("uncertain replacement charged more or less than one attempt")
		}
	}
}

func TestReserveJournalBounds(t *testing.T) {
	b, _ := newBudget(t)
	ctx := t.Context()
	before := batchStatus(t, b)
	for _, writes := range [][]Write{
		nil, {{"index", 1}}, {{"a", 1}, {"b", 1}, {"c", 1}, {"index", 1}},
		{{"page", 4<<20 + 1}, {"index", 1}}, {{"page", 1}, {"index", 4<<20 + 1}},
		{{"objects/page", 1}, {"index", 1}}, {{"page", 1}, {"telemetry/index", 1}},
	} {
		if f, err := b.ReserveJournal(ctx, writes); !errors.Is(err, ErrInvalid) || f != nil {
			t.Fatal("accepted invalid journal batch", writes, err)
		}
	}
	if f, err := b.ReserveJournal(ctx, []Write{{"page", 4 << 20}, {"index", 1}}); !errors.Is(err, ErrCapacity) || f != nil {
		t.Fatal("maximum page must reach the capacity check", err)
	}
	if !reflect.DeepEqual(before, batchStatus(t, b)) {
		t.Fatal("refused journals changed ledger")
	}
}

func TestReserveBatchRejectsIndexShortfallAtomically(t *testing.T) {
	b, _ := newBudget(t)
	ctx := t.Context()
	// Each page fits. The page pair leaves less than a single index charge.
	writes := []Write{{"left", 928 << 10}, {"right", 928 << 10}, {"jobs.json", 4096}}
	finish, err := b.ReserveBatch(ctx, writes[:2])
	must(t, err)
	must(t, finish(0, false))
	before := batchStatus(t, b)
	must(t, b.CheckWrite(ctx, "jobs.json", 4096))
	if f, err := b.ReserveBatch(ctx, writes); !errors.Is(err, ErrCapacity) || f != nil {
		t.Fatal("index shortfall was not rejected", err)
	}
	if !reflect.DeepEqual(before, batchStatus(t, b)) {
		t.Fatal("partial admission changed the ledger")
	}
	// The same paths remain available for a smaller batch.
	writes[0].Size = 512 << 10
	finish, err = b.ReserveBatch(ctx, writes)
	must(t, err)
	must(t, finish(0, false))
}

func TestReserveBatchValidationAndBusyPath(t *testing.T) {
	b, _ := newBudget(t)
	ctx := t.Context()
	one := Write{"jobs.json", 30}
	before := batchStatus(t, b)
	for _, writes := range [][]Write{
		nil, {one, {"a", 1}, {"b", 1}, {"c", 1}}, {one, one},
		{one, {"../escape", 1}}, {one, {".capacity/ledger.json", 1}},
		{one, {"next", 0}}, {one, {"next", 64<<20 + 1}}, {one, {"objects", 1}},
	} {
		if f, err := b.ReserveBatch(ctx, writes); !errors.Is(err, ErrInvalid) || f != nil {
			t.Fatal("admitted invalid write", writes, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := b.ReserveBatch(canceled, []Write{one}); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled reservation", err)
	}
	if !reflect.DeepEqual(before, batchStatus(t, b)) {
		t.Fatal("rejected reservation left a trace")
	}
	release, err := b.Reserve(ctx, one.Name, one.Size)
	must(t, err)
	defer func() { must(t, release(false)) }()
	before = batchStatus(t, b)
	if f, err := b.ReserveBatch(ctx, []Write{{"page", 100}, one}); !errors.Is(err, ErrBusy) || f != nil {
		t.Fatal("missed pending path on last write", err)
	}
	if !reflect.DeepEqual(before, batchStatus(t, b)) {
		t.Fatal("conflict changed unrelated reservations")
	}
}

func TestReserveBatchSingleWriterSettlesOnce(t *testing.T) {
	b, _ := newBudget(t)
	before := batchStatus(t, b)
	writes := []Write{{"page", 4096}}
	finish, err := b.ReserveBatch(t.Context(), writes)
	must(t, err)
	writes[0] = Write{"objects/other", 8192}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- finish(0, true) }()
	}
	a, c := <-results, <-results
	if !(a == nil && errors.Is(c, ErrInvalid) || c == nil && errors.Is(a, ErrInvalid)) {
		t.Fatal("completion must succeed exactly once", a, c)
	}
	after := batchStatus(t, b)
	if len(after.Pending) != 0 || after.Revision != before.Revision+2 ||
		after.Used["spool"] != before.Used["spool"]+WriteCharge(4096) || after.Used["data"] != before.Used["data"] {
		t.Fatal("single reservation changed or was charged twice")
	}
}

func TestReserveBatchSharedLeaseAndMeasuredReplacements(t *testing.T) {
	b, root := newBudget(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	must(t, os.Mkdir(filepath.Join(root, "telemetry"), 0700))
	must(t, os.WriteFile(filepath.Join(root, "jobs.json"), make([]byte, 128<<10), 0600))
	must(t, b.Reconcile(ctx, testLimits))
	previous, err := b.size("jobs.json")
	must(t, err)
	writes := []Write{{"objects/new", 32 << 10}, {"telemetry/result", 16 << 10}, {"jobs.json", 4096}}
	before := batchStatus(t, b)
	finish, err := b.ReserveBatch(ctx, writes)
	must(t, err)
	other, err := Open(ctx, root, testLimits, false)
	must(t, err)
	defer other.Close()
	pending := batchStatus(t, other)
	if pending.Revision != before.Revision+1 || len(pending.Pending) != 3 || !maps.Equal(pending.Used, before.Used) {
		t.Fatal("batch not admitted in a single transaction")
	}
	for _, w := range writes {
		if err := other.CheckWrite(ctx, w.Name, 1); !errors.Is(err, ErrBusy) {
			t.Fatal("reservation not visible to other writer", w.Name, err)
		}
	}
	blocked, stop := context.WithTimeout(ctx, 40*time.Millisecond)
	defer stop()
	if err := other.Reconcile(blocked, testLimits); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("reconciled through a live batch", err)
	}
	want := maps.Clone(before.Used)
	for _, w := range writes {
		tmp := filepath.Join(root, "new-file")
		must(t, os.WriteFile(tmp, make([]byte, w.Size), 0600))
		must(t, os.Rename(tmp, filepath.Join(root, w.Name)))
		n, err := b.size(w.Name)
		must(t, err)
		delta := n + overhead
		if w.Name == "jobs.json" && previous != 0 {
			delta = n - previous
		}
		want[category(w.Name)] += delta
	}
	cancel()
	must(t, finish(3, false))
	if err := finish(0, false); !errors.Is(err, ErrInvalid) {
		t.Fatal("batch settled twice", err)
	}
	after := batchStatus(t, other)
	if after.Revision != pending.Revision+1 || len(after.Pending) != 0 || !maps.Equal(after.Used, want) {
		t.Fatal("wrong post-write accounting", after.Used, want)
	}
	must(t, other.Reconcile(t.Context(), testLimits))
}

func TestReserveBatchInterruptedPrefix(t *testing.T) {
	for _, test := range []struct {
		name      string
		completed int
		uncertain bool
	}{
		{"before-first", 0, false},
		{"first-uncertain", 0, true},
		{"between-pages", 1, false},
		{"second-uncertain", 1, true},
		{"index-uncertain", 2, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, root := newBudget(t)
			writes := []Write{{"left", 8192}, {"right", 16384}, {"jobs.json", 4096}}
			before := batchStatus(t, b)
			finish, err := b.ReserveBatch(t.Context(), writes)
			must(t, err)
			want := before.Used["spool"]
			for _, w := range writes[:test.completed] {
				must(t, os.WriteFile(filepath.Join(root, w.Name), make([]byte, w.Size), 0600))
				n, err := b.size(w.Name)
				must(t, err)
				want += n + overhead
			}
			if test.uncertain {
				want += WriteCharge(writes[test.completed].Size)
			}
			must(t, finish(test.completed, test.uncertain))
			after := batchStatus(t, b)
			if len(after.Pending) != 0 || after.Used["spool"] != want {
				t.Fatal("wrong prefix, uncertain write or unused tail", after.Used, want)
			}
		})
	}
}

func TestReserveBatchInvalidCompletionConservativelyCharged(t *testing.T) {
	for _, test := range []struct {
		completed int
		uncertain bool
		all       bool
	}{
		{-1, false, true}, {3, false, true}, {2, true, true},
		// The reported completed file is missing. The second was never started.
		{1, false, false},
	} {
		b, _ := newBudget(t)
		before := batchStatus(t, b)
		finish, err := b.ReserveBatch(t.Context(), []Write{{"first", 4096}, {"last", 8192}})
		must(t, err)
		if err := finish(test.completed, test.uncertain); !errors.Is(err, ErrInvalid) {
			t.Fatal("unreliable completion accepted", test, err)
		}
		want := before.Used["spool"] + WriteCharge(4096)
		if test.all {
			want += WriteCharge(8192)
		}
		after := batchStatus(t, b)
		if len(after.Pending) != 0 || after.Used["spool"] != want {
			t.Fatal("uncertain completion lost its charge", test, after.Used)
		}
		must(t, b.Reconcile(t.Context(), testLimits))
	}
}

func TestReserveBatchRestartReconcilesPartialPublication(t *testing.T) {
	const child = "OUTPOST_BUDGET_BATCH_CHILD_ROOT"
	writes := []Write{{"left", 8192}, {"right", 16384}, {"jobs.json", 4096}}
	if root := os.Getenv(child); root != "" {
		b, err := Open(t.Context(), root, testLimits, false)
		must(t, err)
		defer b.Close()
		_, err = b.ReserveBatch(t.Context(), writes)
		must(t, err)
		file, err := os.OpenFile(filepath.Join(root, "left"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(t, err)
		_, err = file.Write(make([]byte, 8192))
		must(t, err)
		must(t, file.Sync())
		must(t, file.Close())
		// Exit without settling. Only process exit releases the shared flock.
		return
	}
	b, root := newBudget(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReserveBatchRestartReconcilesPartialPublication$")
	cmd.Env = append(os.Environ(), child+"="+root)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("interrupted writer: %v %s", err, out)
	}
	if len(batchStatus(t, b).Pending) != 3 {
		t.Fatal("lost outstanding reservations")
	}
	other, err := Open(ctx, root, testLimits, false)
	must(t, err)
	defer other.Close()
	must(t, other.Reconcile(ctx, testLimits))
	after := batchStatus(t, b)
	n, err := other.size("left")
	must(t, err)
	info, err := os.Stat(filepath.Join(root, "left"))
	must(t, err)
	if len(after.Pending) != 0 || after.Used["spool"] < n || info.Size() != 8192 {
		t.Fatal("reconciliation lost retained file or left reservations")
	}
	finish, err := other.ReserveBatch(ctx, writes)
	must(t, err)
	must(t, finish(0, false))
}
