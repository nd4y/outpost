// Package sourceorder binds a schedule to one approved source profile and the
// signed policy of its receiver. Callers must check the current grant and clock.
package sourceorder

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

const (
	OrderFormat          = "outpost-source-assignment-1"
	ImmediateOrderFormat = "outpost-source-assignment-2"
	ReceiptFormat        = "outpost-source-assignment-receipt-1"
	MaxDocument          = 8192
)

var ErrInvalid = errors.New("invalid source schedule document")

// Field order is part of the signed version 1 wire contract.
type Order struct {
	Format              string            `json:"format"`
	Service             string            `json:"service"`
	PublicKey           ed25519.PublicKey `json:"publicKey"`
	Tenant              string            `json:"tenant"`
	Node                string            `json:"node"`
	Domain              string            `json:"domain"`
	Source              string            `json:"source"`
	Profile             string            `json:"profile"`
	ConfigurationDigest string            `json:"configurationDigest"`
	OperationID         string            `json:"operationId"`
	Actor               string            `json:"actor"`
	Revision            uint64            `json:"revision"`
	Enabled             bool              `json:"enabled"`
	IntervalMinutes     int64             `json:"intervalMinutes"`
	StartNow            bool              `json:"startNow,omitempty"`
	IssuedUnix          int64             `json:"issuedUnix"`
	ExpiresUnix         int64             `json:"expiresUnix"`
	Signature           []byte            `json:"signature,omitempty"`
}

// Receipt confirms installation only. It is not evidence of a backup.
type Receipt struct {
	Format        string `json:"format"`
	Tenant        string `json:"tenant"`
	Node          string `json:"node"`
	Domain        string `json:"domain"`
	Source        string `json:"source"`
	Profile       string `json:"profile"`
	OperationID   string `json:"operationId"`
	Revision      uint64 `json:"revision"`
	OrderDigest   string `json:"orderDigest"`
	LocalRevision uint64 `json:"localRevision"`
	AppliedUnix   int64  `json:"appliedUnix"`
	Signature     []byte `json:"signature,omitempty"`
}

func validScope(tenant, node, domain, source, profile, op string, revision uint64) bool {
	return storage.ID(tenant) && storage.ID(node) && storage.ID(domain) &&
		storage.ID(source) && source != node && storage.ID(profile) && storage.ID(op) &&
		revision > 0 && revision <= command.MaxSafeInteger
}

func (o Order) valid(service string) bool {
	validMode := o.Format == OrderFormat && !o.StartNow ||
		o.Format == ImmediateOrderFormat && o.StartNow && o.Enabled
	return validMode && storage.ID(service) && o.Service == service &&
		command.Identity(o.PublicKey) == service && storage.ID(o.Actor) && storage.ID(o.ConfigurationDigest) &&
		validScope(o.Tenant, o.Node, o.Domain, o.Source, o.Profile, o.OperationID, o.Revision) &&
		o.IntervalMinutes >= 15 && o.IntervalMinutes <= 525600 &&
		o.IssuedUnix > 0 && o.IssuedUnix < o.ExpiresUnix && o.ExpiresUnix <= 1<<40
}

func (r Receipt) valid(key ed25519.PublicKey) bool {
	return r.Format == ReceiptFormat && r.Source == command.Identity(key) && storage.ID(r.OrderDigest) &&
		validScope(r.Tenant, r.Node, r.Domain, r.Source, r.Profile, r.OperationID, r.Revision) &&
		r.LocalRevision > 0 && r.LocalRevision <= command.MaxSafeInteger &&
		r.AppliedUnix > 0 && r.AppliedUnix <= 1<<40
}

func message(format string, unsigned any) []byte {
	// Wire structs contain only strings, bounded integers, booleans and bytes.
	raw, _ := json.Marshal(unsigned)
	return append([]byte(format+"\x00"), raw...)
}

func (o Order) message() []byte {
	o.Signature = nil
	return message(o.Format, o)
}

func (r Receipt) message() []byte {
	r.Signature = nil
	return message(ReceiptFormat, r)
}

func SignOrder(o Order, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	o.Format = OrderFormat
	if o.StartNow {
		o.Format = ImmediateOrderFormat
	}
	o.PublicKey = key.Public().(ed25519.PublicKey)
	o.Service = command.Identity(o.PublicKey)
	if !o.valid(o.Service) {
		return nil, ErrInvalid
	}
	o.Signature = ed25519.Sign(key, o.message())
	return json.Marshal(o)
}

// VerifyOrder requires the independently pinned service ID. Time and policy
// checks stay with the caller so signed history can also be validated offline.
func VerifyOrder(raw []byte, service string) (Order, error) {
	var o Order
	if storage.Decode(raw, &o, MaxDocument) != nil || !o.valid(service) ||
		!ed25519.Verify(o.PublicKey, o.message(), o.Signature) {
		return Order{}, ErrInvalid
	}
	return o, nil
}

func SignReceipt(r Receipt, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	r.Format = ReceiptFormat
	if !r.valid(key.Public().(ed25519.PublicKey)) {
		return nil, ErrInvalid
	}
	r.Signature = ed25519.Sign(key, r.message())
	return json.Marshal(r)
}

// Both installation and refusal cover the exact signed order, not just its scope.
func (o Order) matchesResponse(tenant, node, domain, source, profile, operation string, revision uint64, digest string) bool {
	if tenant != o.Tenant || node != o.Node || domain != o.Domain || source != o.Source ||
		profile != o.Profile || operation != o.OperationID || revision != o.Revision ||
		!o.valid(o.Service) || !ed25519.Verify(o.PublicKey, o.message(), o.Signature) {
		return false
	}
	signed, err := json.Marshal(o)
	return err == nil && digest == storage.Hash(signed)
}

// VerifyReceipt binds the enrolled source key and every identifier to the
// previously accepted order, including its signature in the document digest.
func VerifyReceipt(raw []byte, key ed25519.PublicKey, o Order) (Receipt, error) {
	var r Receipt
	if storage.Decode(raw, &r, MaxDocument) != nil || !r.valid(key) ||
		!o.matchesResponse(r.Tenant, r.Node, r.Domain, r.Source, r.Profile, r.OperationID, r.Revision, r.OrderDigest) ||
		r.AppliedUnix < o.IssuedUnix || r.AppliedUnix >= o.ExpiresUnix ||
		!ed25519.Verify(key, r.message(), r.Signature) {
		return Receipt{}, ErrInvalid
	}
	return r, nil
}
