package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryFinalStageReconcilesBeforeAttemptLimit(t *testing.T) {
	f := newExecutorFixture(t)
	ctx := t.Context()
	rejected := errors.New("stopped before publication")
	for attempt := 1; attempt < maxAttempts; attempt++ {
		_, err := f.executor.RestoreCommitted(ctx, f.request, f.source, allowed,
			func(context.Context, func() error) error { return rejected })
		if !errors.Is(err, rejected) {
			t.Fatalf("interrupted attempt %d: %v", attempt, err)
		}
	}
	lost := errors.New("receipt interrupted")
	f.executor.Fault = func(point string) error {
		if point == "recovery-bundle-durable" {
			return lost
		}
		return nil
	}
	if _, err := f.executor.Restore(ctx, f.request, f.source, allowed); !errors.Is(err, lost) {
		t.Fatal("final publication fault not reached", err)
	}
	f.executor.Fault = nil
	result, err := f.executor.Restore(ctx, f.request, f.source, func(context.Context) error {
		t.Fatal("published final attempt was recopied")
		return ErrInvalid
	})
	must(t, err)
	if result.Operation != f.request.Operation || result.Binding != f.request.Binding {
		t.Fatal("wrong publication after final attempt")
	}
	retained, err := os.ReadDir(filepath.Join(f.profile.Directory, "staging"))
	must(t, err)
	if len(retained) != maxAttempts-1 {
		t.Fatal("interrupted stages changed", len(retained))
	}
}
