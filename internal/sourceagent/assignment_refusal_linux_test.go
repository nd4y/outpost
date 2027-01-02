package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

func TestSourceAssignmentRefusalReplaysWithoutInstallation(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	c := f.openControl(t)
	in := f.input
	in.MinimumMinutes = 30
	must(t, c.Configure(ctx, in.Expected))
	key := f.a.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	before, err := f.a.store.Read("schedule.json")
	must(t, err)
	head, err := f.a.store.Read(sourceStateFile)
	must(t, err)
	f.rejectAssignment(t, c, in)
	if _, err := c.ReviewAssignment(ctx, in); err == nil {
		t.Fatal("review bypassed local minimum")
	}
	first, err := c.RefuseAssignment(ctx, in)
	must(t, err)
	refusal, err := sourceorder.VerifyRefusal(first, key, f.order)
	must(t, err)
	if refusal.MinimumMinutes != in.MinimumMinutes || refusal.Reason != sourceorder.IntervalBelowLocalMinimum {
		t.Fatal("wrong signed constraint")
	}
	reopened := f.openControl(t)
	replay, err := reopened.RefuseAssignment(ctx, in)
	must(t, err)
	after, err := f.a.store.Read("schedule.json")
	must(t, err)
	current, err := f.a.store.Read(sourceStateFile)
	must(t, err)
	if !bytes.Equal(first, replay) || !bytes.Equal(before, after) || !bytes.Equal(head, current) {
		t.Fatal("lost response changed evidence, local schedule or source")
	}

	// A compatible enabled revision can still install. A later disabled
	// order with a short interval must not quietly pause that installation.
	next := f.order
	next.OperationID, next.Revision, next.IntervalMinutes = storage.Hash([]byte("next")), next.Revision+1, in.MinimumMinutes
	in.Document, err = sourceorder.SignOrder(next, f.service)
	must(t, err)
	applied, err := reopened.ApplyAssignment(ctx, in)
	must(t, err)
	in.Expected = applied.Status.Config
	if !in.Expected.Enabled {
		t.Fatal("valid successor did not install")
	}
	before, err = f.a.store.Read("schedule.json")
	must(t, err)
	next.OperationID, next.Revision = storage.Hash([]byte("pause")), next.Revision+1
	next.Enabled, next.IntervalMinutes = false, 29
	in.Document, err = sourceorder.SignOrder(next, f.service)
	must(t, err)
	order, err := sourceorder.VerifyOrder(in.Document, in.Service)
	must(t, err)
	raw, err := reopened.RefuseAssignment(ctx, in)
	must(t, err)
	_, err = sourceorder.VerifyRefusal(raw, key, order)
	must(t, err)
	f.rejectAssignment(t, reopened, in)
	after, err = f.a.store.Read("schedule.json")
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("refusal changed the enabled assignment")
	}
}

func TestSourceAssignmentRefusalRequiresValidSuccessorAndLock(t *testing.T) {
	f := newAssignmentFixture(t)
	ctx := t.Context()
	c := f.openControl(t)
	must(t, c.Configure(ctx, f.input.Expected))
	reject := func(in AssignmentInput) {
		t.Helper()
		if raw, err := c.RefuseAssignment(ctx, in); err == nil || raw != nil {
			t.Fatal("signed an inadmissible refusal", err)
		}
	}
	reject(f.input) // Exactly the local minimum.
	in := f.input
	in.MinimumMinutes = 16
	must(t, f.a.store.WithLock(ctx, func() error {
		bounded, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
		defer cancel()
		if raw, err := c.RefuseAssignment(bounded, in); !errors.Is(err, context.DeadlineExceeded) || raw != nil {
			t.Fatal("signed without the local state lock", err)
		}
		return nil
	}))
	if _, err := c.RefuseAssignment(ctx, in); err != nil {
		t.Fatal("refusal remained blocked after unlock", err)
	}
	first, err := c.ApplyAssignment(ctx, f.input)
	must(t, err)
	reject(in) // Installation replay with previous Expected.
	in.Expected = first.Status.Config
	reject(in) // Already installed, even if the caller raised its minimum.
	before, err := f.a.store.Read("schedule.json")
	must(t, err)
	next := f.order
	next.Revision++
	next.OperationID = storage.Hash([]byte("successor"))
	other := storage.Hash([]byte("another scope"))
	for _, change := range []func(*sourceorder.Order){
		func(o *sourceorder.Order) { o.Revision = f.order.Revision },
		func(o *sourceorder.Order) { o.Revision = f.order.Revision - 1 },
		func(o *sourceorder.Order) { o.OperationID = f.order.OperationID },
		func(o *sourceorder.Order) { o.IntervalMinutes = 17 },
		func(o *sourceorder.Order) { o.IssuedUnix += 300 },
		func(o *sourceorder.Order) { o.ExpiresUnix++ },
		func(o *sourceorder.Order) { o.IssuedUnix, o.ExpiresUnix = f.grant.NotBefore, f.grant.NotBefore+1 },
		func(o *sourceorder.Order) { o.ConfigurationDigest = other },
		func(o *sourceorder.Order) { o.Source = other },
		func(o *sourceorder.Order) { o.Node = other },
		func(o *sourceorder.Order) { o.Profile = other },
		func(o *sourceorder.Order) { o.Tenant = other },
		func(o *sourceorder.Order) { o.Domain = other },
	} {
		order, request := next, in
		change(&order)
		request.Document, err = sourceorder.SignOrder(order, f.service)
		must(t, err)
		reject(request)
	}
	in.Document, err = sourceorder.SignOrder(next, f.service)
	must(t, err)
	for _, change := range []func(*AssignmentInput){
		func(x *AssignmentInput) { x.Service = other },
		func(x *AssignmentInput) { x.Expected = f.input.Expected },
		func(x *AssignmentInput) { x.MinimumMinutes = 525601 },
		func(x *AssignmentInput) {
			x.Document = bytes.Replace(x.Document, []byte(`"enabled":true`), []byte(`"enabled":false`), 1)
		},
	} {
		request := in
		change(&request)
		reject(request)
	}
	must(t, os.WriteFile(in.ConfigurationFile, []byte("{}"), 0600))
	reject(in)
	after, err := f.a.store.Read("schedule.json")
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("invalid refusal changed schedule")
	}
}
