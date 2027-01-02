package worker

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/recovery"
	"github.com/nd4y/outpost/internal/storage"
)

func TestWorkerRestoreControlPauseWhileCleanupWaitsForExecutor(t *testing.T) {
	f := newFixture(t)
	f.cfg.Limits.Parallel = 3
	f.cfg.Limits.OperationMillis = (100 * time.Second).Milliseconds()
	f.endpoint(t, nil)
	_, sign := workerCommandSigner(t, f, 0, nil)
	w := f.nodes[0]
	w.enableRestoreControl = true
	x, profile := recoveryFixture(t, f)
	w.recovery = x
	ctx := context.Background()
	replica, err := generation.Open(filepath.Join(DomainDirectory(w.dir, f.domain.Trust), "replica"), f.domain.Trust, false)
	must(t, err)
	defer replica.Close()
	foreign := storage.Hash([]byte("unrelated cleanup control pin"))
	must(t, replica.Pin(ctx, foreign, f.generation, "restore"))

	// C has left the executor lock but still owns a pin. Hold A just before
	// publication inside that lock. B then waits to enter the executor.
	cReady, releaseC := make(chan struct{}), make(chan struct{})
	aReady, releaseA := make(chan struct{}), make(chan struct{})
	finishC := sync.OnceFunc(func() { close(releaseC) })
	finishA := sync.OnceFunc(func() { close(releaseA) })
	defer finishC()
	defer finishA()
	var published atomic.Bool
	waitA := sync.OnceFunc(func() {
		close(aReady)
		<-releaseA
	})
	x.Fault = func(point string) error {
		switch point {
		case "recovery-before-pin-release":
			if published.CompareAndSwap(false, true) {
				close(cReady)
				<-releaseC
				return recovery.ErrConflict
			}
		case "recovery-before-publish":
			if published.Load() {
				waitA()
			}
		}
		return nil
	}
	ready := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(75 * time.Second):
			t.Fatal("restore did not reach the executor barrier")
		}
	}
	queue := func(seq uint64) []byte {
		t.Helper()
		raw := sign("restore", f.generation, seq, nil)
		ack, err := w.ExecuteCommand(ctx, raw)
		must(t, err)
		if len(ack) != 0 {
			t.Fatal("restore already terminal at admission")
		}
		return raw
	}
	c := queue(1)
	stop := start(t, w)
	ready(cReady)
	a := queue(2)
	ready(aReady)
	b := queue(3)
	wait(t, func() bool { return actionRecord(t, w, b).runningRestore() })

	// Once C is terminal the scheduler must defer cleanup and still join B,
	// without asking A to release its reservation or touching C's output.
	finishC()
	failed := waitAction(t, w, c)
	receipt := verifyWorkerAck(t, w, c, failed.Ack)
	if receipt.State != "FAILED" || !failed.Work.CleanupPending {
		t.Fatal("missing terminal cleanup obligation")
	}
	pause := sign("pause", "", 4, restoreSelector(t, w, b))
	bounded, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	ack, err := w.ExecuteCommand(bounded, pause)
	must(t, err)
	if verifyWorkerAck(t, w, pause, ack).State != "COMPLETE" ||
		actionRecord(t, w, b).Work.RestoreControl != "PAUSED" ||
		!actionRecord(t, w, a).runningRestore() || !actionRecord(t, w, c).Work.CleanupPending {
		t.Fatal("pause did not stop only B with C still pending")
	}
	before, err := replica.Status(ctx)
	must(t, err)
	if len(before.Pins) != 3 || before.Pins[foreign].Generation != f.generation {
		t.Fatal("cleanup released a pin before obtaining the executor lock")
	}
	finishA()
	waitFor(t, 75*time.Second, func() bool {
		return len(actionRecord(t, w, a).Ack) != 0 && !actionRecord(t, w, c).Work.CleanupPending
	})
	stop()
	if verifyWorkerAck(t, w, a, actionRecord(t, w, a).Ack).State != "COMPLETE" ||
		!bytes.Equal(failed.Ack, actionRecord(t, w, c).Ack) ||
		actionRecord(t, w, b).Work.RestoreControl != "PAUSED" {
		t.Fatal("cleanup changed a command result or released the paused restore")
	}
	after, err := replica.Status(ctx)
	must(t, err)
	if len(after.Pins) != 1 || after.Pins[foreign].Generation != f.generation {
		t.Fatal("cleanup lost a foreign pin or retained a completed one")
	}
	body, err := os.ReadFile(filepath.Join(profile.Directory, "results", receipt.Operation, "data", "dataset/данные.bin"))
	must(t, err)
	if !bytes.Equal(body, f.content) {
		t.Fatal("cleanup changed C's published bytes")
	}
}
