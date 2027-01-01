package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

func installedObservation(t *testing.T) (*assignmentFixture, *ScheduleControl, ObservationInput, sourceorder.Receipt) {
	t.Helper()
	f := newAssignmentFixture(t)
	c := f.openControl(t)
	must(t, c.Configure(t.Context(), f.input.Expected))
	result, err := c.ApplyAssignment(t.Context(), f.input)
	must(t, err)
	public := f.a.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	receipt, err := sourceorder.VerifyReceipt(result.Receipt, public, f.order)
	must(t, err)
	in := ObservationInput{
		Format: ObservationInputFormat, Service: f.input.Service, ConfigurationFile: f.input.ConfigurationFile,
		MinimumMinutes: f.input.MinimumMinutes, Expected: result.Status.Config,
	}
	return f, c, in, receipt
}

func TestSourceObservationHoldReleaseWithoutOrder(t *testing.T) {
	f, c, in, receipt := installedObservation(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	public := f.a.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
	f.input.Document = nil
	f.server.Close()
	check := func(phase string) {
		t.Helper()
		before, err := f.a.store.Read("schedule.json")
		must(t, err)
		head, err := f.a.store.Read(sourceStateFile)
		must(t, err)
		status, err := c.Status(ctx)
		must(t, err)
		raw, err := c.ObserveAssignment(ctx, in)
		must(t, err)
		o, err := sourceorder.VerifyObservation(raw, public, f.order, receipt, time.Now().Unix())
		must(t, err)
		if o.Format != sourceorder.ObservationFormat || o.Hold != in.Hold || o.Blocked != in.Blocked ||
			o.Phase != phase || o.Enabled != status.Config.Enabled || o.LocalRevision != status.Config.Revision ||
			o.NextUnix != status.NextUnix || o.RetryUnix != status.RetryUnix || o.UpdatedUnix != status.UpdatedUnix ||
			o.Attempts != status.Attempts || o.ErrorCode != status.ErrorCode || o.LastSequence != status.LastSequence ||
			o.LastGeneration != status.LastGeneration || o.LastCompletedUnix != status.LastCompletedUnix {
			t.Fatal("observation changed the local schedule or interlocks")
		}
		for _, private := range []string{in.ConfigurationFile, status.Operation, status.PassID, in.Service, in.Expected.AssignmentPolicy} {
			if private != "" && bytes.Contains(raw, []byte(private)) {
				t.Fatal("observation disclosed private input or execution detail")
			}
		}
		after, err := f.a.store.Read("schedule.json")
		must(t, err)
		current, err := f.a.store.Read(sourceStateFile)
		must(t, err)
		if !bytes.Equal(before, after) || !bytes.Equal(head, current) {
			t.Fatal("observation mutated durable source state")
		}
	}
	check("READY")
	// Model an interrupted scheduled pass with a prior completed generation.
	// Observation must retain the assignment operation ID, not the capture ID.
	must(t, f.a.store.WithLock(ctx, func() error {
		s, err := f.a.loadSchedule()
		if err != nil {
			return err
		}
		s.Phase, s.Attempts, s.ErrorCode = "RETRY_WAIT", 3, "TIMEOUT"
		s.RetryUnix = time.Now().Unix() + 60
		s.LastSequence, s.LastCompletedUnix = 2, time.Now().Unix()
		s.LastGeneration = storage.Hash([]byte("completed generation"))
		s.Operation = storage.Hash([]byte("capture operation"))
		s.PassID = storage.Hash([]byte("local pass"))
		return f.a.saveSchedule(s)
	}))
	in.Blocked = true
	must(t, f.a.lease.WithLock(ctx, func() error {
		check("RETRY_WAIT")
		return nil
	}))
	in.Hold = true
	if raw, err := c.ObserveAssignment(ctx, in); !errors.Is(err, ingress.ErrDenied) || len(raw) != 0 {
		t.Fatal("reported a hold before the schedule paused", err)
	}
	previous := in
	in.Expected.Enabled = false
	in.Expected.Revision++
	must(t, c.Configure(ctx, in.Expected))
	c = f.openControl(t)
	if raw, err := c.ObserveAssignment(ctx, previous); !errors.Is(err, ingress.ErrConflict) || len(raw) != 0 {
		t.Fatal("stale schedule disclosed current state", err)
	}
	check("PAUSED")
	in.Hold, in.Blocked = false, false
	check("PAUSED")
}

func TestSourceObservationRequiresCurrentAuthority(t *testing.T) {
	f, c, in, _ := installedObservation(t)
	before, err := f.a.store.Read("schedule.json")
	must(t, err)
	reject := func(label string, input ObservationInput) {
		t.Helper()
		if raw, err := c.ObserveAssignment(t.Context(), input); err == nil || raw != nil {
			t.Fatal(label, "produced an observation")
		}
	}
	bad := in
	bad.Service = storage.Hash([]byte("other service"))
	reject("wrong service", bad)
	bad = in
	bad.Expected.AssignmentDigest = storage.Hash([]byte("other order"))
	reject("different expected schedule at the same revision", bad)
	bad = in
	bad.Expected = f.input.Expected
	reject("unmanaged", bad)
	bad = in
	bad.MinimumMinutes++
	reject("interval below owner minimum", bad)
	key := c.agent.cert.PrivateKey
	c.agent.cert.PrivateKey = f.service
	reject("key does not match certificate", in)
	c.agent.cert.PrivateKey = key
	c.agent.poisoned.Store(true)
	reject("unavailable source guard", in)
	c.agent.poisoned.Store(false)
	changed := f.policy
	changed.Revision++
	raw, err := control.Sign(changed, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(in.ConfigurationFile, raw, 0600))
	reject("different signed receiver policy", in)
	after, err := f.a.store.Read("schedule.json")
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("refusal changed schedule")
	}
}

func TestSourceObservationExpiredInstallation(t *testing.T) {
	f, c, in, _ := installedObservation(t)
	// Model a signed installation from a domain whose permission has expired
	// while the receiver's overall configuration is still active.
	order := f.order
	order.IssuedUnix = f.grant.NotBefore
	order.ExpiresUnix = time.Now().Unix() - 1
	policy := f.policy
	policy.Domains[0].OfflineUntilUnix = order.ExpiresUnix
	raw, err := control.Sign(policy, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(in.ConfigurationFile, raw, 0600))
	order.ConfigurationDigest = storage.Hash(raw)
	document, err := sourceorder.SignOrder(order, f.service)
	must(t, err)
	in.Expected = assignmentSchedule(order, storage.Hash(document), in.Expected.Revision, order.IssuedUnix+1)
	must(t, f.a.store.WithLock(t.Context(), func() error {
		s, err := f.a.loadSchedule()
		if err != nil {
			return err
		}
		s.configure(in.Expected, in.Expected.AssignmentAppliedUnix)
		return f.a.saveSchedule(s)
	}))
	in.Hold = true
	in.Expected.Enabled = false
	in.Expected.Revision++
	must(t, c.Configure(t.Context(), in.Expected))
	if raw, err := c.ObserveAssignment(t.Context(), in); !errors.Is(err, ingress.ErrDenied) || raw != nil {
		t.Fatal("expired assignment produced evidence", err)
	}
	status, err := c.Status(t.Context())
	must(t, err)
	if status.Config != in.Expected || status.Phase != "PAUSED" {
		t.Fatal("expiry changed the emergency pause")
	}
}

func TestSourceObservationInputStrictFields(t *testing.T) {
	_, _, in, _ := installedObservation(t)
	raw, err := json.Marshal(in)
	must(t, err)
	got, err := DecodeObservationInput(raw)
	must(t, err)
	if got != in {
		t.Fatal("observation input changed")
	}
	for _, change := range [][2]string{
		{`,"blocked":false`, ``},
		{`,"hold":false`, ``},
		{`"hold":false`, `"hold":null`},
		{`"blocked":false`, `"Blocked":false`},
		{`"hold":false`, `"hold":true,"hold":false`},
		{`"enabled":true`, `"enabled":false,"enabled":true`},
		{`"enabled":true`, `"enabled":true,"extra":false`},
		{`"hold":false`, `"hold":false,"document":"AA=="`},
	} {
		bad := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if _, err := DecodeObservationInput(bad); err == nil || bytes.Equal(bad, raw) {
			t.Fatal("invalid observation fields", change[0])
		}
	}
}
