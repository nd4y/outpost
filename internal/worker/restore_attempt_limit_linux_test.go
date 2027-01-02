package worker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/recovery"
)

func TestWorkerRestoreControlExhaustionIsTerminal(t *testing.T) {
	f := newFixture(t)
	f.cfg.Limits.OperationMillis = (75 * time.Second).Milliseconds()
	f.endpoint(t, nil)
	_, sign := workerCommandSigner(t, f, 0, nil)
	w := f.nodes[0]
	w.enableRestoreControl = true
	x, profile := recoveryFixture(t, f)
	w.recovery = x
	ctx := t.Context()
	raw := sign("restore", f.generation, 1, func(r *command.Request) { r.ExpiresUnix = time.Now().Add(5 * time.Minute).Unix() })
	env, _, err := command.VerifyEnvelope(raw, w.owner)
	must(t, err)
	_, err = w.ExecuteCommand(ctx, raw)
	must(t, err)
	replica, err := generation.Open(filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
	must(t, err)
	defer replica.Close()
	// Three attempts left retained stages, with no published output.
	req := recoveryRequest(env, raw)
	allow := func(ctx context.Context) error { return ctx.Err() }
	for i := 0; i < 3; i++ {
		_, err = x.RestoreCommitted(ctx, req, replica, allow,
			func(context.Context, func() error) error { return context.Canceled })
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	result, err := x.Outcome(ctx, req)
	must(t, err)
	if result != nil {
		t.Fatal("unpublished attempt acquired a result")
	}
	// The permanent limit is recognizable before any fresh copy or
	// reservation. It cannot be classified as temporary disk pressure.
	if _, err = x.Restore(ctx, req, replica, allow); !errors.Is(err, recovery.ErrAttemptsExhausted) {
		t.Fatal("exhausted operation asked for another attempt", err)
	}
	stop := start(t, w)
	var record CommandRecord
	waitFor(t, 60*time.Second, func() bool {
		record = actionRecord(t, w, raw)
		return len(record.Ack) > 0 && !record.Work.CleanupPending
	})
	stop()
	ack := verifyWorkerAck(t, w, raw, record.Ack)
	if ack.State != "FAILED" || ack.ErrorCode != "RESTORE_ATTEMPTS_EXHAUSTED" || record.Work.NextMillis != 0 ||
		record.Work.RestoreControl != "" || record.Work.Attempts != 1 || len(record.Result) != 0 {
		t.Fatal("exhausted work silently retried", ack.State, ack.ErrorCode)
	}
	replay, err := w.ExecuteCommand(ctx, raw)
	must(t, err)
	if !bytes.Equal(replay, record.Ack) {
		t.Fatal("terminal receipt changed")
	}
	stages, err := os.ReadDir(filepath.Join(profile.Directory, "staging"))
	must(t, err)
	if len(stages) != 3 {
		t.Fatal("stage retained count", len(stages))
	}
	if _, err = os.Stat(filepath.Join(profile.Directory, "results", req.Operation)); !os.IsNotExist(err) {
		t.Fatal("late publication")
	}
}
