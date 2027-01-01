package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/recovery"
	"github.com/nd4y/outpost/internal/storage"
)

func restoreSelector(t *testing.T, w *Worker, raw []byte) func(*command.Request) {
	t.Helper()
	env, _, err := command.VerifyEnvelope(raw, w.owner)
	must(t, err)
	return func(req *command.Request) {
		req.RestoreOperation = env.Request.Operation
		req.RestoreEnvelopeDigest = storage.Hash(raw)
	}
}

func checkRestoreControlAck(t *testing.T, w *Worker, raw []byte, state string, rev uint64) []byte {
	t.Helper()
	out, err := w.ExecuteCommand(context.Background(), raw)
	must(t, err)
	a := verifyWorkerAck(t, w, raw, out)
	if a.State != state || a.ControlRevision != rev {
		t.Fatalf("unexpected control result %s at %d (%s)", a.State, a.ControlRevision, a.ErrorCode)
	}
	return out
}

func TestWorkerRestoreControlScopeLegacyAndDomain(t *testing.T) {
	f := newFixture(t)
	f.endpoint(t, nil)
	_, sign := workerCommandSigner(t, f, 0, nil)
	ctx := context.Background()
	w := f.nodes[0]
	legacy := sign("restore", f.generation, 1, nil)
	_, err := w.ExecuteCommand(ctx, legacy)
	must(t, err)
	other, err := Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots, EnableRestoreControl: true})
	must(t, err)
	defer other.Close()
	raw := sign("restore", f.generation, 2, nil)
	_, err = other.ExecuteCommand(ctx, raw)
	must(t, err)
	target := restoreSelector(t, w, raw)
	checkRestoreControlAck(t, other, sign("pause", "", 3, restoreSelector(t, w, legacy)), "FAILED", 0)
	checkRestoreControlAck(t, other, sign("pause", "", 4, func(req *command.Request) {
		target(req)
		req.RestoreEnvelopeDigest = storage.Hash(legacy)
	}), "FAILED", 0)
	checkRestoreControlAck(t, other, sign("pause", "", 5, func(req *command.Request) {
		target(req)
		req.RestoreOperation = storage.Hash([]byte("unknown restore"))
	}), "FAILED", 0)
	checkRestoreControlAck(t, other, sign("resume", "", 6, target), "FAILED", 0)
	if actionRecord(t, w, legacy).Work.RestoreControl != "" || actionRecord(t, w, raw).Work.RestoreControl != "AVAILABLE" {
		t.Fatal("addressability changed on a rejected request")
	}
	pause := sign("pause", "", 7, target)
	ack := checkRestoreControlAck(t, other, pause, "COMPLETE", 2)
	s, err := w.Status(ctx)
	must(t, err)
	if len(s.Controls.Domains) != 0 || len(s.Controls.Jobs) != 0 || s.Controls.Revision != 1 || s.Controls.Applied != 1 {
		t.Fatal("targeted pause changed the execution view")
	}
	op := actionRecord(t, w, raw)
	observed, err := commandObservations(s, op.Tenant, op.Domain)
	must(t, err)
	found := false
	for _, c := range observed {
		if c.EnvelopeDigest == storage.Hash(raw) {
			found = c.RestoreControl == "PAUSED" && c.Phase == "QUEUED" && c.Attempts == 0
		}
	}
	if !found {
		t.Fatal("missing individual hold in observation")
	}
	// A reader without the opt-in still honors already marked operations.
	checkRestoreControlAck(t, w, sign("pause", "", 8, nil), "COMPLETE", 3)
	checkRestoreControlAck(t, w, sign("resume", "", 9, target), "COMPLETE", 4)
	if !bytes.Equal(ack, checkRestoreControlAck(t, w, pause, "COMPLETE", 2)) {
		t.Fatal("historical ACK changed")
	}
	s, err = w.Status(ctx)
	must(t, err)
	if !s.Controls.Domains[op.Domain] || s.Controls.Revision != 3 || s.Controls.Applied != 3 || actionRecord(t, w, raw).Work.RestoreControl != "AVAILABLE" {
		t.Fatal("individual resume released a domain hold or replay reapplied pause")
	}
	checkRestoreControlAck(t, w, sign("pause", "", 10, target), "COMPLETE", 5)
	checkRestoreControlAck(t, w, sign("resume", "", 11, nil), "COMPLETE", 6)
	if actionRecord(t, w, raw).Work.RestoreControl != "PAUSED" {
		t.Fatal("domain resume released an individual hold")
	}
}

func TestWorkerRestoreControlWaitsForAttemptAndPreservesSibling(t *testing.T) {
	f := newFixture(t)
	f.cfg.Limits.OperationMillis = (75 * time.Second).Milliseconds()
	f.endpoint(t, nil)
	_, sign := workerCommandSigner(t, f, 0, nil)
	w := f.nodes[0]
	w.enableRestoreControl = true
	x, profile := recoveryFixture(t, f)
	w.recovery = x
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	raw := sign("restore", f.generation, 1, nil)
	env, _, err := command.VerifyEnvelope(raw, w.owner)
	must(t, err)
	target := restoreSelector(t, w, raw)
	ready, release := waitForRestorePublication(t, x)
	defer release()
	_, err = w.ExecuteCommand(ctx, raw)
	must(t, err)
	stop := start(t, w)
	ready()
	// The first attempt owns the recovery reservation. The second can
	// enter RUNNING but cannot finish until the reservation is released.
	sibling := sign("restore", f.generation, 2, nil)
	_, err = w.ExecuteCommand(ctx, sibling)
	must(t, err)
	wait(t, func() bool { return actionRecord(t, w, sibling).runningRestore() })
	w.mu.Lock()
	active := w.active
	w.mu.Unlock()
	pause := sign("pause", "", 3, target)
	done := make(chan error, 1)
	go func() { _, e := w.ExecuteCommand(ctx, pause); done <- e }()
	wait(t, func() bool { return actionRecord(t, w, raw).Work.RestoreControl == "PAUSING" })
	if len(actionRecord(t, w, pause).Ack) != 0 {
		t.Fatal("ACK while publication attempt was still active")
	}
	select {
	case <-done:
		t.Fatal("pause returned before joining the target")
	default:
	}
	release()
	select {
	case e := <-done:
		must(t, e)
	case <-ctx.Done():
		t.Fatal("pause did not join the selected attempt")
	}
	first := actionRecord(t, w, pause)
	a := verifyWorkerAck(t, w, pause, first.Ack)
	if a.State != "COMPLETE" || a.ControlRevision != 2 {
		s, err := w.Status(ctx)
		must(t, err)
		selected := s.Controls.Operations[env.Request.Operation]
		neighbor := actionRecord(t, w, sibling)
		policyOK := w.cache.WithCurrentNow(ctx, func(cfg control.Config, policy []byte) error {
			return w.commandAdmission(cfg, policy, env, time.Now())
		}) == nil
		t.Fatalf("pause %s/%s at revision %d after %ds; target phase=%s control=%s attempts=%d code=%s ack=%t; sibling phase=%s attempts=%d; policy=%d active=%t global=%d applied=%d",
			a.State, a.ErrorCode, a.ControlRevision, a.ObservedUnix-a.StartedUnix,
			selected.Work.Phase, selected.Work.RestoreControl, selected.Work.Attempts, selected.Work.ErrorCode, len(selected.Ack) != 0,
			neighbor.Work.Phase, neighbor.Work.Attempts, s.Revision, policyOK, s.Controls.Revision, s.Controls.Applied)
	}
	if !bytes.Equal(first.Ack, checkRestoreControlAck(t, w, pause, "COMPLETE", 2)) {
		t.Fatal("pause replay changed the original ACK")
	}
	if _, err := os.Stat(filepath.Join(profile.Directory, "results", env.Request.Operation)); !os.IsNotExist(err) {
		t.Fatal("paused restore became visible", err)
	}
	second := waitAction(t, w, sibling)
	if second.Work.Attempts != 1 || verifyWorkerAck(t, w, sibling, second.Ack).State != "COMPLETE" {
		t.Fatal("sibling attempt was interrupted")
	}
	w.mu.Lock()
	sameView := active != nil && active == w.active && active.ctx.Err() == nil
	w.mu.Unlock()
	op := actionRecord(t, w, raw)
	if !sameView || op.Work.RestoreControl != "PAUSED" || op.Work.Phase != "QUEUED" || op.Work.Attempts != 1 ||
		op.Work.TotalObjects != 0 || op.Work.VerifiedObjects != 0 || len(op.Ack) != 0 {
		t.Fatal("individual hold lost the view, terminalized work or retained progress", op.Work)
	}
	checkRestoreControlAck(t, w, sign("resume", "", 4, target), "COMPLETE", 3)
	op = waitAction(t, w, raw)
	stop()
	if op.Work.Attempts != 2 || op.Work.RestoreControl != "" || op.Work.CleanupPending || verifyWorkerAck(t, w, raw, op.Ack).State != "COMPLETE" {
		t.Fatal("restore did not resume and finish once", op.Work)
	}
	checkRestoreControlAck(t, w, sign("pause", "", 5, target), "FAILED", 0)
}

func TestWorkerRestoreControlSIGKILLPublicationFence(t *testing.T) {
	for _, point := range []string{"recovery-prepared-durable", "worker-restore-publication-locked", "recovery-bundle-durable"} {
		t.Run(point, func(t *testing.T) {
			f := newFixture(t)
			f.cfg.Limits.OperationMillis = (75 * time.Second).Milliseconds()
			f.endpoint(t, nil)
			_, sign := workerCommandSigner(t, f, 0, nil)
			w := f.nodes[0]
			w.enableRestoreControl = true
			ctx := context.Background()
			x, profile := recoveryFixture(t, f)
			raw := sign("restore", f.generation, 1, nil)
			_, err := w.ExecuteCommand(ctx, raw)
			must(t, err)
			env, _, err := command.VerifyEnvelope(raw, w.owner)
			must(t, err)
			in := commandChild{planningChild: planningChild{Directory: w.dir, Node: w.node, Point: point, Owner: w.owner, Certificate: w.cert.Certificate[0], CA: f.ca.cert.Raw, Key: w.cert.PrivateKey.(ed25519.PrivateKey)}, Scheduled: true, Recovery: &profile}
			body, err := json.Marshal(in)
			must(t, err)
			file := filepath.Join(f.base, "restore-control-child.json")
			must(t, os.WriteFile(file, body, 0600))
			bounded, cancel := context.WithTimeout(ctx, 90*time.Second)
			defer cancel()
			child := exec.CommandContext(bounded, os.Args[0], "-test.run=^TestWorkerCommandSIGKILLChild$")
			child.WaitDelay = 5 * time.Second
			child.Env = append(os.Environ(), "OUTPOST_WORKER_COMMAND_CHILD="+file)
			output, err := child.CombinedOutput()
			exit, ok := err.(*exec.ExitError)
			if !ok || bounded.Err() != nil {
				t.Fatalf("child did not reach publication boundary %v %s", err, output)
			}
			status, ok := exit.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatal("wrong child termination", err)
			}
			other, err := Open(Options{Directory: w.dir, Node: w.node, Owner: w.owner, Certificate: w.cert, Roots: w.roots, Recovery: x})
			must(t, err)
			defer other.Close()
			op := actionRecord(t, other, raw)
			if !op.runningRestore() || (op.Work.RestoreControl == "LOCKED") != (point != "recovery-prepared-durable") {
				t.Fatal("incorrect durable decision at crash", op.Work)
			}
			target := restoreSelector(t, other, raw)
			pause := sign("pause", "", 2, target)
			if point == "recovery-prepared-durable" {
				// The execution lease proves that no active writer survived.
				checkRestoreControlAck(t, other, pause, "COMPLETE", 2)
				if actionRecord(t, other, raw).Work.RestoreControl != "PAUSED" {
					t.Fatal("interrupted restore was not held")
				}
				checkRestoreControlAck(t, other, sign("resume", "", 3, target), "COMPLETE", 3)
			} else {
				checkRestoreControlAck(t, other, pause, "FAILED", 0)
				checkRestoreControlAck(t, other, sign("resume", "", 3, target), "FAILED", 0)
				if actionRecord(t, other, raw).Work.RestoreControl != "LOCKED" {
					t.Fatal("post-decision operation was unlocked")
				}
			}
			var prior recovery.Receipt
			if point == "recovery-bundle-durable" {
				body, err := os.ReadFile(filepath.Join(profile.Directory, "results", env.Request.Operation, "receipt.json"))
				must(t, err)
				must(t, json.Unmarshal(body, &prior))
				must(t, os.Remove(profile.Presets[0].OwnerFile))
			} else if _, err := os.Stat(filepath.Join(profile.Directory, "results", env.Request.Operation)); !os.IsNotExist(err) {
				t.Fatal("bundle visible before rename", err)
			}
			stop := start(t, other)
			waitFor(t, 75*time.Second, func() bool { op = actionRecord(t, other, raw); return len(op.Ack) > 0 })
			stop()
			var receipt recovery.Receipt
			must(t, json.Unmarshal(op.Result, &receipt))
			if verifyWorkerAck(t, other, raw, op.Ack).State != "COMPLETE" || receipt.Binding != storage.Hash(raw) || op.Work.RestoreControl != "" ||
				point == "recovery-bundle-durable" && receipt != prior {
				t.Fatal("reconciliation lost the original result", op.Work)
			}
		})
	}
}

func TestWorkerRestoreControlReplayRechecksAuthority(t *testing.T) {
	f := newFixture(t)
	f.endpoint(t, nil)
	cfg, sign := workerCommandSigner(t, f, 0, nil)
	w := f.nodes[0]
	w.enableRestoreControl = true
	ctx := context.Background()
	raw := sign("restore", f.generation, 1, nil)
	_, err := w.ExecuteCommand(ctx, raw)
	must(t, err)
	target := restoreSelector(t, w, raw)
	checkRestoreControlAck(t, w, sign("pause", "", 2, target), "COMPLETE", 2)
	resume := sign("resume", "", 3, target)
	lost := errors.New("lost admission reply")
	w.Fault = func(point string) error {
		if point == "worker-command-intent-durable" {
			return lost
		}
		return nil
	}
	if out, err := w.ExecuteCommand(ctx, resume); !errors.Is(err, lost) || len(out) != 0 {
		t.Fatal("missing interrupted resume", err)
	}
	w.Fault = nil
	if actionRecord(t, w, raw).Work.RestoreControl != "PAUSED" {
		t.Fatal("pending resume released the hold")
	}
	cfg.Revision++
	cfg.Commands = nil
	policy, err := control.Sign(cfg, f.owner)
	must(t, err)
	must(t, w.Accept(ctx, policy))
	ack := checkRestoreControlAck(t, w, resume, "FAILED", 3)
	if !bytes.Equal(ack, checkRestoreControlAck(t, w, resume, "FAILED", 3)) || actionRecord(t, w, raw).Work.RestoreControl != "PAUSED" {
		t.Fatal("revoked replay changed the result or released the hold")
	}
}

func TestWorkerRestoreControlIntentDeadlineAtCommit(t *testing.T) {
	f := newFixture(t)
	f.endpoint(t, nil)
	ctx := context.Background()
	w := f.nodes[0]
	w.enableRestoreControl = true
	now := time.Now().Unix()
	f.domain.OfflineUntilUnix = now + 300
	push, _ := f.jobs()
	cfg, sign := workerCommandSigner(t, f, 0, []control.Job{push})
	must(t, w.admit(ctx, cfg))
	must(t, w.update(ctx, func(s *Status) error {
		j := s.Jobs[push.Operation]
		j.Phase = "BLOCKED"
		s.Jobs[push.Operation] = j
		return nil
	}))
	restore := sign("restore", f.generation, 1, func(r *command.Request) { r.ExpiresUnix = now + 120 })
	_, err := w.ExecuteCommand(ctx, restore)
	must(t, err)
	target := restoreSelector(t, w, restore)
	pauseUntil := func(seq uint64, until int64) []byte {
		return sign("pause", "", seq, func(r *command.Request) {
			target(r)
			r.ExpiresUnix = until
		})
	}
	// All grants and envelopes are valid at validation. Advance only the
	// instant used for the final admission decision, without sleeping or
	// modifying the signed clock or the process clock.
	deny := func(t *testing.T, raw []byte, at int64) {
		t.Helper()
		calls := 0
		ack, err := w.executeCommand(ctx, raw, func() time.Time {
			calls++
			return time.Unix(at, 0)
		})
		must(t, err)
		a := verifyWorkerAck(t, w, raw, ack)
		op := actionRecord(t, w, raw)
		if calls != 1 || a.State != "FAILED" || a.StartedUnix != 0 || a.ControlRevision != 0 ||
			op.StartedUnix != 0 || op.Revision != 0 || op.Work != nil || op.Generation != "" || op.JobBinding != "" {
			t.Fatal("late command retained an effective intent", calls, a.State, op.StartedUnix, op.Revision)
		}
		replay, err := w.ExecuteCommand(ctx, raw)
		must(t, err)
		if !bytes.Equal(ack, replay) {
			t.Fatal("negative ACK changed on replay")
		}
		s, err := w.Status(ctx)
		must(t, err)
		if s.Controls.lastRevision() != 1 || len(s.Controls.Domains) != 0 || len(s.Controls.Jobs) != 0 ||
			s.Jobs[push.Operation].Phase != "BLOCKED" || actionRecord(t, w, restore).Work.RestoreControl != "AVAILABLE" {
			t.Fatal("deadline rejection changed an independent hold or job")
		}
	}
	t.Run("control expiry", func(t *testing.T) { deny(t, pauseUntil(2, now+60), now+60) })
	t.Run("original expiry", func(t *testing.T) { deny(t, pauseUntil(3, now+180), now+120) })
	t.Run("domain expiry", func(t *testing.T) {
		raw := sign("pause", "", 4, func(r *command.Request) { r.ExpiresUnix = now + 600 })
		deny(t, raw, f.domain.OfflineUntilUnix)
	})
	t.Run("job expiry", func(t *testing.T) {
		raw := sign("pause", push.Operation, 5, func(r *command.Request) { r.ExpiresUnix = now + 60 })
		deny(t, raw, now+60)
	})
	t.Run("scheduled expiry", func(t *testing.T) {
		raw := sign("restore", f.generation, 6, func(r *command.Request) { r.ExpiresUnix = now + 60 })
		deny(t, raw, now+60)
	})
	t.Run("retry expiry", func(t *testing.T) {
		raw := sign("retry", push.Operation, 7, func(r *command.Request) { r.ExpiresUnix = now + 60 })
		deny(t, raw, now+60)
	})
	checkRestoreControlAck(t, w, pauseUntil(8, now+180), "COMPLETE", 2)
}

func TestWorkerRestoreControlRejectsContradictorySignedState(t *testing.T) {
	f := newFixture(t)
	f.endpoint(t, nil)
	_, sign := workerCommandSigner(t, f, 0, nil)
	w := f.nodes[0]
	w.enableRestoreControl = true
	ctx := context.Background()
	raw := sign("restore", f.generation, 1, nil)
	_, err := w.ExecuteCommand(ctx, raw)
	must(t, err)
	pause := sign("pause", "", 2, restoreSelector(t, w, raw))
	checkRestoreControlAck(t, w, pause, "COMPLETE", 2)
	env, _, err := command.VerifyEnvelope(pause, w.owner)
	must(t, err)
	for name, mutate := range map[string]func(*Controls, *CommandRecord, *CommandWork){
		"wrong target":     func(_ *Controls, ctl *CommandRecord, _ *CommandWork) { ctl.RestoreEnvelopeDigest = storage.Hash(nil) },
		"wrong tenant":     func(_ *Controls, ctl *CommandRecord, _ *CommandWork) { ctl.Tenant = storage.Hash(nil) },
		"wrong domain":     func(_ *Controls, ctl *CommandRecord, _ *CommandWork) { ctl.Domain = storage.Hash(nil) },
		"mixed selectors":  func(_ *Controls, ctl *CommandRecord, _ *CommandWork) { ctl.Job = storage.Hash(nil) },
		"counter rollback": func(c *Controls, _ *CommandRecord, _ *CommandWork) { c.LastControlRevision = 0 },
		"hold stripped":    func(_ *Controls, _ *CommandRecord, work *CommandWork) { work.RestoreControl = "" },
		"hold released":    func(_ *Controls, _ *CommandRecord, work *CommandWork) { work.RestoreControl = "AVAILABLE" },
		"wrong phase":      func(_ *Controls, _ *CommandRecord, work *CommandWork) { work.RestoreControl = "PAUSING" },
		"unknown":          func(_ *Controls, _ *CommandRecord, work *CommandWork) { work.RestoreControl = "OTHER" },
	} {
		t.Run(name, func(t *testing.T) {
			s, err := w.Status(ctx)
			must(t, err)
			c := s.Controls
			ctl := c.Operations[env.Request.Operation]
			mutate(c, &ctl, c.Operations[env.Request.RestoreOperation].Work)
			c.Operations[env.Request.Operation] = ctl
			must(t, w.signControls(c))
			if w.validateControls(c) == nil {
				t.Fatal("accepted inconsistent signed state")
			}
		})
	}
}
