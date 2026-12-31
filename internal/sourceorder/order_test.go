package sourceorder

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

func id(name string) string { return storage.Hash([]byte(name)) }

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func TestSourceOrderWireAndDomainSeparation(t *testing.T) {
	pub, center := keys(t)
	node, agent := keys(t)
	service := command.Identity(pub)
	spec := Order{Tenant: id("tenant"), Node: id("receiver"), Domain: id("domain"), Source: command.Identity(node), Profile: id("profile"), ConfigurationDigest: id("configuration"), OperationID: id("op"), Actor: id("owner"), Revision: 1, Enabled: false, IntervalMinutes: 15, IssuedUnix: 100, ExpiresUnix: 200}
	raw, err := SignOrder(spec, center)
	if err != nil {
		t.Fatal(err)
	}
	o, err := VerifyOrder(raw, service)
	if err != nil || o.Enabled || o.Service != service || o.Format != OrderFormat {
		t.Fatal("missing or invalid signed pause", err)
	}
	// Validate against the protocol independent of the production marshaller.
	checkWire(t, raw, OrderFormat, pub, o.Signature, "format service publicKey tenant node domain source profile configurationDigest operationId actor revision enabled intervalMinutes issuedUnix expiresUnix signature")
	for _, bad := range nonCanonical(raw) {
		if _, err := VerifyOrder(bad, service); err == nil {
			t.Error("accepted a noncanonical order")
		}
	}
	if _, err := VerifyOrder(raw, command.Identity(node)); err == nil {
		t.Error("wrong service pin")
	}
	altered := bytes.Replace(raw, []byte(`"enabled":false`), []byte(`"enabled":true`), 1)
	if _, err := VerifyOrder(altered, service); err == nil {
		t.Error("modified order")
	}
	if _, err := SignOrder(spec, nil); err == nil {
		t.Error("missing key")
	}
	for _, change := range []func(*Order){
		func(x *Order) { x.Source = x.Node }, func(x *Order) { x.Actor = "" }, func(x *Order) { x.Tenant = strings.Repeat("A", 64) },
		func(x *Order) { x.IssuedUnix = x.ExpiresUnix }, func(x *Order) { x.ExpiresUnix = 1<<40 + 1 },
		func(x *Order) { x.Revision = 0 }, func(x *Order) { x.Revision = 1 << 53 }, func(x *Order) { x.ConfigurationDigest = "" },
		func(x *Order) { x.IntervalMinutes = 14 }, func(x *Order) { x.IntervalMinutes = 525601 },
	} {
		bad := spec
		change(&bad)
		if _, err := SignOrder(bad, center); err == nil {
			t.Error("invalid order signed")
		}
	}

	receipt := Receipt{Tenant: o.Tenant, Node: o.Node, Domain: o.Domain, Source: o.Source, Profile: o.Profile, OperationID: o.OperationID, Revision: o.Revision, OrderDigest: storage.Hash(raw), LocalRevision: 2, AppliedUnix: o.IssuedUnix}
	ack, err := SignReceipt(receipt, agent)
	if err != nil {
		t.Fatal(err)
	}
	r, err := VerifyReceipt(ack, node, o)
	if err != nil || r.Format != ReceiptFormat || r.LocalRevision != 2 {
		t.Fatal("valid signed receipt", err)
	}
	checkWire(t, ack, ReceiptFormat, node, r.Signature, "format tenant node domain source profile operationId revision orderDigest localRevision appliedUnix signature")
	if again, err := SignReceipt(r, agent); err != nil || !bytes.Equal(again, ack) {
		t.Error("receipt bytes changed on retry")
	}
	for _, bad := range nonCanonical(ack) {
		if _, err := VerifyReceipt(bad, node, o); err == nil {
			t.Error("noncanonical receipt")
		}
	}
	if _, err := VerifyReceipt(ack, pub, o); err == nil {
		t.Error("different source key")
	}
	if _, err := SignReceipt(receipt, center); err == nil {
		t.Error("wrong receipt signer")
	}
	if _, err := SignReceipt(receipt, nil); err == nil {
		t.Error("missing signer")
	}
	for _, change := range []func(*Receipt){
		func(x *Receipt) { x.Tenant = id("other") }, func(x *Receipt) { x.Node = id("other") }, func(x *Receipt) { x.Domain = id("other") },
		func(x *Receipt) { x.Profile = id("other") }, func(x *Receipt) { x.OperationID = id("other") }, func(x *Receipt) { x.Revision++ },
		func(x *Receipt) { x.AppliedUnix = o.IssuedUnix - 1 }, func(x *Receipt) { x.AppliedUnix = o.ExpiresUnix }, func(x *Receipt) { x.OrderDigest = id("other") },
	} {
		bad := receipt
		change(&bad)
		misbound, err := SignReceipt(bad, agent)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyReceipt(misbound, node, o); err == nil {
			t.Error("incorrectly bound receipt")
		}
	}
	// Even a receipt signed for the digest of a modified, unsigned order fails.
	o.Enabled = true
	mod, _ := json.Marshal(o)
	receipt.OrderDigest = storage.Hash(mod)
	ack, err = SignReceipt(receipt, agent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceipt(ack, node, o); err == nil {
		t.Fatal("invalid original order signature")
	}
}

func checkWire(t *testing.T, raw []byte, format string, key ed25519.PublicKey, sig []byte, fields string) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatal("object expected")
	}
	for _, name := range strings.Fields(fields) {
		tok, err := dec.Token()
		if err != nil || tok != name || dec.Decode(new(json.RawMessage)) != nil {
			t.Fatalf("expected wire field %s", name)
		}
	}
	i := bytes.Index(raw, []byte(`,"signature":`))
	if dec.More() || i < 0 {
		t.Fatal("unexpected signed field")
	}
	body := append(append([]byte(format+"\x00"), raw[:i]...), '}')
	if !ed25519.Verify(key, body, sig) {
		t.Fatal("wire signature")
	}
}

func nonCanonical(raw []byte) [][]byte {
	return [][]byte{nil, bytes.Repeat([]byte{' '}, MaxDocument+1), append(bytes.Clone(raw), '\n'),
		bytes.Replace(raw, []byte(`"format":`), []byte(`"Format":`), 1),
		bytes.Replace(raw, []byte(`"revision":1`), []byte(`"revision":1,"revision":1`), 1),
		bytes.Replace(raw, []byte(`"revision":1`), []byte(`"revision":1,"extra":false`), 1)}
}
