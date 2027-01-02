package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nd4y/outpost/internal/recoveryaudit"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestExternalMetadataAuditBindsOperationBeforeListing(t *testing.T) {
	root := teststore.Root(t)
	dir := filepath.Join(root, "audit")
	containerMust(t, os.Mkdir(dir, 0700))
	op := storage.Hash([]byte("discovery"))
	gen := storage.Hash([]byte("selected-checkpoint"))
	a := recoveryAudit{dir: dir, reason: "RECOVERY_DRILL"}
	containerMust(t, a.configure("list-external", op, gen, "", filepath.Join(root, "selection")))
	check := func(want string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, op+".json"))
		containerMust(t, err)
		var event recoveryaudit.Record
		containerMust(t, json.Unmarshal(raw, &event))
		if event.OperationID != op || event.Target != gen || event.Command != "list-external" || event.Scope != "METADATA" || event.Result != want || event.Reason != "RECOVERY_DRILL" || event.ActorUID != os.Geteuid() {
			t.Fatal("external list is missing its metadata-only audit")
		}
	}
	_, err := a.run(t.Context(), "", filepath.Join(root, "versions"), func() (any, error) {
		check("ADMITTED")
		return true, nil
	})
	containerMust(t, err)
	check("COMPLETE")
	if _, err := a.run(t.Context(), "", filepath.Join(root, "replay"), func() (any, error) {
		t.Fatal("list operation repeated")
		return nil, nil
	}); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	check("COMPLETE")
	for _, scope := range []string{"SELECTED", "WHOLE", "KIT"} {
		if _, err := recoveryaudit.New(recoveryaudit.Options{Directory: dir, OperationID: op, Reason: "RECOVERY_DRILL", Command: "list-external", Target: gen, Scope: scope}); !errors.Is(err, recoveryaudit.ErrInvalid) {
			t.Fatal("list must not claim recovery of content")
		}
	}
}

func TestRecoveryAuditAdmissionCancelAndInterruptedReplay(t *testing.T) {
	base := teststore.Root(t)
	dir, target := filepath.Join(base, "journal"), storage.Hash([]byte("checkpoint"))
	containerMust(t, os.Mkdir(dir, 0700))
	same := storage.Hash([]byte("outer"))
	next := storage.Hash([]byte("inner"))
	makeAudit := func(op, reason string) recoveryAudit {
		t.Helper()
		a := recoveryAudit{dir: dir, reason: reason}
		containerMust(t, a.configure("restore-external", op, target, "", ""))
		return a
	}
	record := func(op string) recoveryaudit.Record {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, op+".json"))
		containerMust(t, err)
		var entry recoveryaudit.Record
		containerMust(t, json.Unmarshal(data, &entry))
		return entry
	}
	never := func() (any, error) {
		t.Fatal("duplicate, failed admission or interrupted operation was executed")
		return nil, nil
	}
	first := makeAudit(same, "INCIDENT_RESPONSE")
	second := makeAudit(next, "OPERATOR_REQUEST")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	output := filepath.Join(base, "outer")
	_, err := first.run(ctx, "", output, func() (any, error) {
		if r := record(same); r.Result != "ADMITTED" || r.CompletedUnix != 0 || r.Reason != "INCIDENT_RESPONSE" || r.FailureCode != "" {
			t.Fatal("missing durable admission")
		}
		if _, e := first.run(ctx, "", filepath.Join(base, "replay"), never); !errors.Is(e, os.ErrExist) {
			t.Fatal("already admitted operation was not rejected", e)
		}
		// An unrelated restore can enter and finish while the first is running.
		_, e := second.run(ctx, "", filepath.Join(base, "inner"), func() (any, error) { return true, nil })
		containerMust(t, e)
		cancel()
		return nil, ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if r := record(same); r.Result != "FAILED" || r.CompletedUnix == 0 || r.FailureCode != "CANCELED" {
		t.Fatal("cancellation lost its outcome")
	}
	if r := record(next); r.Result != "COMPLETE" || r.Reason != "OPERATOR_REQUEST" || r.FailureCode != "" {
		t.Fatal("independent operation blocked or changed")
	}
	// Simulate process interruption before a result has been produced.
	stopped := storage.Hash([]byte("stopped"))
	crash := makeAudit(stopped, "RECOVERY_DRILL")
	func() {
		defer func() {
			if recover() != "interrupted" {
				t.Fatal("restore did not reach interruption")
			}
		}()
		_, _ = crash.run(t.Context(), "", output, func() (any, error) { panic("interrupted") })
	}()
	if r := record(stopped); r.Result != "ADMITTED" || r.CompletedUnix != 0 {
		t.Fatal("interruption fabricated a result")
	}
	reopened := makeAudit(stopped, "OPERATOR_REQUEST")
	if _, e := reopened.run(t.Context(), "", output, never); !errors.Is(e, os.ErrExist) {
		t.Fatal("interrupted operation was not fenced", e)
	}
}

func TestRecoveryAuditRefusesMissingOrAlteredRecord(t *testing.T) {
	base := teststore.Root(t)
	dir := filepath.Join(base, "audit")
	a := recoveryAudit{dir: dir, reason: "RECOVERY_DRILL"}
	op := storage.Hash([]byte("recovery"))
	containerMust(t, a.configure("restore-kit", op, "", storage.Hash([]byte("target")), ""))
	store := filepath.Join(base, "kit")
	output := filepath.Join(base, "output")
	containerMust(t, os.Mkdir(store, 0700))
	never := func() (any, error) { t.Fatal("ran without an admission"); return nil, nil }
	if _, err := a.run(t.Context(), store, output, never); err == nil {
		t.Fatal("missing audit root")
	}
	containerMust(t, os.Mkdir(dir, 0700))
	path := filepath.Join(dir, op+".json")
	other := []byte("{\"other\":true}")
	result, err := a.run(t.Context(), store, output, func() (any, error) {
		containerMust(t, os.WriteFile(path, other, 0600))
		return "success", nil
	})
	if code, exit := failure(err); code != "AUDIT_UNCONFIRMED" || exit != 7 || result != nil {
		t.Fatal("reported success without a confirmed journal", err)
	}
	kept, err := os.ReadFile(path)
	containerMust(t, err)
	if !bytes.Equal(kept, other) {
		t.Fatal("changed record was overwritten")
	}
	if _, e := a.run(t.Context(), store, output, never); !errors.Is(e, os.ErrExist) {
		t.Fatal("occupied operation accepted", e)
	}
}
