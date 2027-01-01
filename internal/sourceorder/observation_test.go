package sourceorder

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

func observationFixture(t *testing.T, enabled bool) (Order, Receipt, Observation, ed25519.PrivateKey) {
	t.Helper()
	service, center := keys(t)
	pub, source := keys(t)
	raw, err := SignOrder(Order{
		Tenant: id("tenant"), Node: id("node"), Domain: id("domain"), Source: command.Identity(pub),
		Profile: id("profile"), ConfigurationDigest: id("policy"), OperationID: id("order"), Actor: id("owner"),
		Revision: 1, Enabled: enabled, IntervalMinutes: 15, IssuedUnix: 100, ExpiresUnix: 2000,
	}, center)
	if err != nil {
		t.Fatal(err)
	}
	order, err := VerifyOrder(raw, command.Identity(service))
	if err != nil {
		t.Fatal(err)
	}
	ack, err := SignReceipt(Receipt{
		Tenant: order.Tenant, Node: order.Node, Domain: order.Domain, Source: order.Source, Profile: order.Profile,
		OperationID: order.OperationID, Revision: order.Revision, OrderDigest: storage.Hash(raw), LocalRevision: 7, AppliedUnix: 150,
	}, source)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := VerifyReceipt(ack, pub, order)
	if err != nil {
		t.Fatal(err)
	}
	o := Observation{
		Tenant: receipt.Tenant, Node: receipt.Node, Domain: receipt.Domain, Source: receipt.Source, Profile: receipt.Profile,
		OperationID: receipt.OperationID, Revision: receipt.Revision, OrderDigest: receipt.OrderDigest,
		LocalRevision: receipt.LocalRevision, ObservedUnix: receipt.AppliedUnix, UpdatedUnix: receipt.AppliedUnix,
		Enabled: enabled, Phase: "PAUSED", NextUnix: receipt.AppliedUnix + order.IntervalMinutes*60,
	}
	if enabled {
		o.Phase = "READY"
	}
	return order, receipt, o, source
}

func TestSourceObservationWireAndSignature(t *testing.T) {
	order, receipt, o, source := observationFixture(t, false)
	key := source.Public().(ed25519.PublicKey)
	raw, err := SignObservation(o, source)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyObservation(raw, key, order, receipt, o.ObservedUnix)
	if err != nil || got.Format != ObservationFormat || got.Enabled || got.Hold || got.Blocked || len(raw) > MaxDocument {
		t.Fatal("invalid observation at installation", err)
	}
	const prefix = "format tenant node domain source profile operationId revision orderDigest localRevision observedUnix updatedUnix enabled hold blocked phase nextUnix "
	checkWire(t, raw, "outpost-source-observation-1", key, got.Signature, prefix+"lastSequence attempts signature")
	if again, err := SignObservation(got, source); err != nil || !bytes.Equal(again, raw) {
		t.Fatal("retry changed the signed bytes")
	}
	for _, k := range []ed25519.PrivateKey{nil, source[:32]} {
		if _, err := SignObservation(o, k); err != ErrInvalid {
			t.Error("invalid signing key")
		}
	}
	other, signer := keys(t)
	if _, err := SignObservation(o, signer); err != ErrInvalid {
		t.Error("wrong signer")
	}
	for _, k := range []ed25519.PublicKey{nil, key[:31], other} {
		if _, err := VerifyObservation(raw, k, order, receipt, o.ObservedUnix); err != ErrInvalid {
			t.Error("wrong source key")
		}
	}
	bad := nonCanonical(raw)
	for _, change := range [][2]string{
		{`"enabled":false,`, ""}, {`"hold":false,`, ""}, {`"blocked":false,`, ""},
		{`"lastSequence":0,`, ""}, {`"attempts":0,`, ""}, {`"attempts":0`, `"attempts":null`},
		{`"hold":false`, `"hold":true`}, {`"blocked":false`, `"blocked":null`},
		{`"lastSequence":0`, `"retryUnix":0,"lastSequence":0`},
		{`"attempts":0`, `"attempts":0,"errorCode":""`},
		{`"attempts":0`, `"attempts":0,"operation":"other"`},
		{`"lastSequence":0,"attempts":0`, `"attempts":0,"lastSequence":0`},
		{`"signature":"`, `"signature":"\n`},
	} {
		bad = append(bad, bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1))
	}
	got.Signature = nil
	unsigned, _ := json.Marshal(got)
	got.Signature = ed25519.Sign(source, append([]byte(ReceiptFormat+"\x00"), unsigned...))
	wrongFormat, _ := json.Marshal(got)
	bad = append(bad, unsigned, wrongFormat)
	for i, b := range bad {
		if _, err := VerifyObservation(b, key, order, receipt, o.ObservedUnix); err != ErrInvalid {
			t.Errorf("accepted noncanonical or unauthenticated observation %d", i)
		}
	}

	order, receipt, o, source = observationFixture(t, true)
	key = source.Public().(ed25519.PublicKey)
	o.Phase, o.Blocked, o.ErrorCode = "RETRY_WAIT", true, "COPY_THRESHOLD_PENDING"
	o.UpdatedUnix, o.ObservedUnix, o.RetryUnix = 1100, 1101, 1160
	o.LastSequence, o.LastGeneration, o.LastCompletedUnix = command.MaxSafeInteger, id("previous"), 99
	o.Attempts = command.MaxSafeInteger
	raw, err = SignObservation(o, source)
	if err != nil {
		t.Fatal(err)
	}
	got, err = VerifyObservation(raw, key, order, receipt, order.ExpiresUnix-1)
	if err != nil || got.LastSequence != o.LastSequence || got.Attempts != o.Attempts || !got.Blocked {
		t.Fatal("valid historical observation with previous generation", err)
	}
	checkWire(t, raw, "outpost-source-observation-1", key, got.Signature, prefix+"retryUnix lastSequence lastGeneration lastCompletedUnix attempts errorCode signature")
}

func TestSourceObservationInstallationAndLocalPause(t *testing.T) {
	order, receipt, o, source := observationFixture(t, true)
	key := source.Public().(ed25519.PublicKey)
	o.ObservedUnix = 200
	verify := func(o Observation, order Order, receipt Receipt, now int64, valid bool) {
		t.Helper()
		raw, err := SignObservation(o, source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = VerifyObservation(raw, key, order, receipt, now); (err == nil) != valid {
			t.Fatalf("unexpected installation result, wanted valid=%t, got %v", valid, err)
		}
	}
	verify(o, order, receipt, 200, true)
	verify(o, order, receipt, 199, false)
	verify(o, order, receipt, order.ExpiresUnix, false)
	running := o
	running.Phase, running.Attempts = "RUNNING", 1
	running.ObservedUnix, running.UpdatedUnix = running.NextUnix, running.NextUnix
	verify(running, order, receipt, running.ObservedUnix, true)
	for _, edit := range []func(*Observation){
		func(x *Observation) { x.Tenant = id("other") }, func(x *Observation) { x.Node = id("other") },
		func(x *Observation) { x.Domain = id("other") }, func(x *Observation) { x.Profile = id("other") },
		func(x *Observation) { x.OperationID = id("other") }, func(x *Observation) { x.OrderDigest = id("other") },
		func(x *Observation) { x.Revision++ }, func(x *Observation) { x.LocalRevision-- },
		func(x *Observation) { x.LocalRevision++ }, func(x *Observation) { x.UpdatedUnix-- },
		func(x *Observation) { x.ObservedUnix, x.UpdatedUnix = 149, 149 },
	} {
		bad := o
		edit(&bad)
		verify(bad, order, receipt, 200, false)
	}
	other, ack, _, _ := observationFixture(t, true)
	verify(o, other, receipt, 200, false)
	verify(o, order, ack, 200, false)
	other = order
	other.ConfigurationDigest = id("changed")
	verify(o, other, receipt, 200, false)
	ack = receipt
	ack.Signature = nil
	verify(o, order, ack, 200, false)
	o.Enabled, o.Phase, o.Hold = false, "PAUSED", true
	verify(o, order, receipt, 200, false)
	o.LocalRevision++
	verify(o, order, receipt, 200, true)
	o.Hold = false
	verify(o, order, receipt, 200, true)
	o.LocalRevision++
	verify(o, order, receipt, 200, false)

	order, receipt, o, source = observationFixture(t, false)
	key = source.Public().(ed25519.PublicKey)
	o.Hold = true
	verify(o, order, receipt, 200, true)
	o.Hold, o.Enabled, o.Phase = false, true, "RUNNING"
	verify(o, order, receipt, 200, false)
}

func TestSourceObservationBoundsAndCodes(t *testing.T) {
	order, receipt, o, source := observationFixture(t, true)
	key := source.Public().(ed25519.PublicKey)
	for _, code := range []string{"CANCELLED", "TIMEOUT", "COPY_THRESHOLD_PENDING", "AUTHORITY_UNAVAILABLE",
		"CAPACITY", "SOURCE_CHANGED", "IO_UNAVAILABLE", "SCHEDULE_CHANGED", "EXPORT_NOT_ADVANCED", "REQUIRED_FILE_METADATA"} {
		x := o
		x.ErrorCode, x.Phase, x.RetryUnix = code, "RETRY_WAIT", 1<<40
		if _, err := SignObservation(x, source); err != nil {
			t.Error("rejected schedule error code", code)
		}
	}
	for i, edit := range []func(*Observation){
		func(x *Observation) { x.Node = x.Source }, func(x *Observation) { x.Profile = strings.Repeat("A", 64) },
		func(x *Observation) { x.OrderDigest = "" }, func(x *Observation) { x.OperationID = "local" },
		func(x *Observation) { x.Revision = 0 }, func(x *Observation) { x.Revision = 1 << 53 },
		func(x *Observation) { x.LocalRevision = 0 }, func(x *Observation) { x.LocalRevision = 1 << 53 },
		func(x *Observation) { x.ObservedUnix = 1<<40 + 1 }, func(x *Observation) { x.UpdatedUnix = 0 },
		func(x *Observation) { x.UpdatedUnix++ }, func(x *Observation) { x.NextUnix = 0 },
		func(x *Observation) { x.NextUnix = 1<<40 + 1 }, func(x *Observation) { x.RetryUnix = -1 },
		func(x *Observation) { x.RetryUnix = 1<<40 + 1 }, func(x *Observation) { x.Hold = true },
		func(x *Observation) { x.Phase = "PAUSED" }, func(x *Observation) { x.Enabled = false },
		func(x *Observation) { x.Phase = "COMPLETE" }, func(x *Observation) { x.ErrorCode = "local detail" },
		func(x *Observation) { x.LastGeneration = id("unused") }, func(x *Observation) { x.LastCompletedUnix = 1 },
		func(x *Observation) { x.LastSequence, x.LastGeneration = 1, id("previous") },
		func(x *Observation) { x.LastSequence, x.LastCompletedUnix = 1, 1 },
		func(x *Observation) {
			x.LastSequence, x.LastGeneration, x.LastCompletedUnix = 1, id("future"), x.UpdatedUnix+1
		},
		func(x *Observation) { x.LastSequence, x.LastGeneration, x.LastCompletedUnix = 1<<53, id("previous"), 1 },
		func(x *Observation) { x.Attempts = 1 << 53 },
	} {
		bad := o
		edit(&bad)
		if raw, err := SignObservation(bad, source); err != ErrInvalid || raw != nil {
			t.Errorf("signed invalid observation %d", i)
		}
		// A source signature alone cannot override the schema.
		bad.Format = ObservationFormat
		bad.Signature = ed25519.Sign(source, bad.message())
		raw, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyObservation(raw, key, order, receipt, 200); err != ErrInvalid {
			t.Errorf("accepted signed invalid observation %d", i)
		}
	}
}
