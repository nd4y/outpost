package sourceorder

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

func TestSourceAssignmentRefusalWireAndSignature(t *testing.T) {
	pub, center := keys(t)
	node, source := keys(t)
	order, err := SignOrder(Order{
		Tenant: id("tenant"), Node: id("node"), Domain: id("domain"), Source: command.Identity(node),
		Profile: id("profile"), ConfigurationDigest: id("policy"), OperationID: id("operation"), Actor: id("actor"),
		Revision: 1, Enabled: false, IntervalMinutes: 30, IssuedUnix: 1, ExpiresUnix: 100,
	}, center)
	if err != nil {
		t.Fatal(err)
	}
	o, err := VerifyOrder(order, command.Identity(pub))
	if err != nil {
		t.Fatal(err)
	}
	spec := Refusal{
		Tenant: o.Tenant, Node: o.Node, Domain: o.Domain, Source: o.Source, Profile: o.Profile, OperationID: o.OperationID,
		Revision: o.Revision, OrderDigest: storage.Hash(order), Reason: IntervalBelowLocalMinimum, MinimumMinutes: 525600,
	}
	raw, err := SignRefusal(spec, source)
	if err != nil {
		t.Fatal(err)
	}
	r, err := VerifyRefusal(raw, node, o)
	if err != nil || r.Format != "outpost-source-assignment-refusal-1" || r.Reason != "INTERVAL_BELOW_LOCAL_MINIMUM" || r.MinimumMinutes != spec.MinimumMinutes {
		t.Fatal("invalid refusal", err)
	}
	checkWire(t, raw, RefusalFormat, node, r.Signature, "format tenant node domain source profile operationId revision orderDigest reason minimumMinutes signature")
	again, err := SignRefusal(r, source)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("refusal changed on replay", err)
	}
	for _, bad := range append(nonCanonical(raw), bytes.Replace(raw, []byte("525600"), []byte("525599"), 1)) {
		if _, err := VerifyRefusal(bad, node, o); err == nil {
			t.Error("accepted a noncanonical or modified refusal")
		}
	}
	if _, err := VerifyReceipt(raw, node, o); err == nil {
		t.Error("refusal counted as installation")
	}
	if _, err := VerifyRefusal(raw, pub, o); err == nil {
		t.Error("wrong source key")
	}
	for _, key := range []ed25519.PrivateKey{nil, center} {
		if _, err := SignRefusal(spec, key); err == nil {
			t.Error("signed with missing or foreign key")
		}
	}
	for _, change := range []func(*Refusal){
		func(x *Refusal) { x.Reason = "OTHER" }, func(x *Refusal) { x.MinimumMinutes = 15 },
		func(x *Refusal) { x.MinimumMinutes++ }, func(x *Refusal) { x.Revision = 1 << 53 },
		func(x *Refusal) { x.OperationID = "" }, func(x *Refusal) { x.Source = x.Node },
	} {
		bad := spec
		change(&bad)
		if _, err := SignRefusal(bad, source); err == nil {
			t.Error("signed malformed refusal")
		}
	}
	for _, change := range []func(*Refusal){
		func(x *Refusal) { x.MinimumMinutes = 29 }, func(x *Refusal) { x.MinimumMinutes = 30 },
		func(x *Refusal) { x.Tenant = id("other") }, func(x *Refusal) { x.Node = id("other") },
		func(x *Refusal) { x.Domain = id("other") }, func(x *Refusal) { x.Profile = id("other") },
		func(x *Refusal) { x.OperationID = id("other") }, func(x *Refusal) { x.Revision++ },
		func(x *Refusal) { x.OrderDigest = id("other") },
	} {
		bad := spec
		change(&bad)
		doc, err := SignRefusal(bad, source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyRefusal(doc, node, o); err == nil {
			t.Error("accepted signed refusal for another order or admissible interval")
		}
	}
	// A matching digest of a modified order cannot replace the service signature.
	o.Enabled = true
	altered, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	spec.OrderDigest = storage.Hash(altered)
	doc, err := SignRefusal(spec, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRefusal(doc, node, o); err == nil {
		t.Fatal("accepted refusal with an unauthenticated order")
	}
}
