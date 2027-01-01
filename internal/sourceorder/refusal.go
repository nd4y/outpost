package sourceorder

import (
	"crypto/ed25519"
	"encoding/json"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

const RefusalFormat = "outpost-source-assignment-refusal-1"
const IntervalBelowLocalMinimum = "INTERVAL_BELOW_LOCAL_MINIMUM"

// Refusal binds a local interval constraint to one signed order. It has no
// source timestamp so a retry can reproduce the exact original document.
type Refusal struct {
	Format         string `json:"format"`
	Tenant         string `json:"tenant"`
	Node           string `json:"node"`
	Domain         string `json:"domain"`
	Source         string `json:"source"`
	Profile        string `json:"profile"`
	OperationID    string `json:"operationId"`
	Revision       uint64 `json:"revision"`
	OrderDigest    string `json:"orderDigest"`
	Reason         string `json:"reason"`
	MinimumMinutes int64  `json:"minimumMinutes"`
	Signature      []byte `json:"signature,omitempty"`
}

func (r Refusal) valid(key ed25519.PublicKey) bool {
	return r.Format == RefusalFormat && r.Source == command.Identity(key) && storage.ID(r.OrderDigest) &&
		validScope(r.Tenant, r.Node, r.Domain, r.Source, r.Profile, r.OperationID, r.Revision) &&
		r.Reason == IntervalBelowLocalMinimum && r.MinimumMinutes > 15 && r.MinimumMinutes <= 525600
}

func (r Refusal) message() []byte {
	r.Signature = nil
	return message(RefusalFormat, r)
}

func SignRefusal(r Refusal, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	r.Format = RefusalFormat
	if !r.valid(key.Public().(ed25519.PublicKey)) {
		return nil, ErrInvalid
	}
	r.Signature = ed25519.Sign(key, r.message())
	return json.Marshal(r)
}

func VerifyRefusal(raw []byte, key ed25519.PublicKey, o Order) (Refusal, error) {
	var r Refusal
	if storage.Decode(raw, &r, MaxDocument) != nil || !r.valid(key) || r.MinimumMinutes <= o.IntervalMinutes ||
		!o.matchesResponse(r.Tenant, r.Node, r.Domain, r.Source, r.Profile, r.OperationID, r.Revision, r.OrderDigest) ||
		!ed25519.Verify(key, r.message(), r.Signature) {
		return Refusal{}, ErrInvalid
	}
	return r, nil
}
