package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRecoveryExecutorProgressErrorsPreventPublication(t *testing.T) {
	stop := errors.New("stop tracking this restore")
	for _, tc := range []struct {
		name string
		at   int
		want error
	}{
		{"initial", 0, stop},
		{"last-block", 1, stop},
		{"cancel", 1, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newExecutorFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			commit := func(context.Context, func() error) error {
				t.Fatal("aborted progress reached publication")
				return nil
			}
			var calls [][2]int
			progress := func(checked, total int) error {
				calls = append(calls, [2]int{checked, total})
				if checked == tc.at {
					if tc.want == context.Canceled {
						cancel()
						return nil
					}
					return stop
				}
				return nil
			}
			_, err := f.executor.RestoreCommittedProgress(ctx, f.request, f.source, allowed, commit, progress)
			want := [][2]int{{0, 1}, {1, 1}}
			if !errors.Is(err, tc.want) || !slices.Equal(calls, want[:tc.at+1]) {
				t.Fatal("wrong progress interruption", calls, err)
			}
			if _, err := os.Lstat(filepath.Join(f.profile.Directory, "results", f.request.Operation)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("interrupted restore published output", err)
			}
			outcome, err := f.executor.Outcome(context.Background(), f.request)
			must(t, err)
			if outcome != nil {
				t.Fatal("interrupted restore claimed a receipt")
			}
		})
	}
}

func TestRecoveryExecutorProgressPreparedAndCompleteReplay(t *testing.T) {
	f := newExecutorFixture(t)
	ctx := context.Background()
	cut := errors.New("interrupted after publishing the prepared bundle")
	f.executor.Fault = func(point string) error {
		if point == "recovery-bundle-durable" {
			return cut
		}
		return nil
	}
	var calls [][2]int
	progress := func(checked, total int) error {
		calls = append(calls, [2]int{checked, total})
		return nil
	}
	commit := func(_ context.Context, publish func() error) error {
		// The catalog has two versions. Only the selected one-block version
		// contributes, even though its restored inode also has an alias.
		if !slices.Equal(calls, [][2]int{{0, 1}, {1, 1}}) {
			t.Fatal("unexpected progress before commit", calls)
		}
		return publish()
	}
	receipt, err := f.executor.RestoreCommittedProgress(ctx, f.request, f.source, allowed, commit, progress)
	if !errors.Is(err, cut) {
		t.Fatal("missing publication interruption", err)
	}
	must(t, os.Remove(f.profile.Presets[0].OwnerFile))
	reopened, err := OpenExecutor(ctx, f.profile, false)
	must(t, err)
	defer reopened.Close()
	for _, phase := range []string{"PREPARED", "COMPLETE"} {
		op, err := reopened.load(f.request)
		must(t, err)
		if op.Phase != phase {
			t.Fatal("unexpected replay phase", op.Phase)
		}
		calls = nil
		got, err := reopened.RestoreCommittedProgress(ctx, f.request, f.source, allowed, commit, progress)
		must(t, err)
		if len(calls) != 0 || digest(got) != digest(receipt) {
			t.Fatal("replay reported fresh work or changed the receipt", phase, calls)
		}
	}
}
