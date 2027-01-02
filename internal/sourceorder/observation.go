package sourceorder

import (
	"crypto/ed25519"
	"encoding/json"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/storage"
)

const ObservationFormat = "outpost-source-observation-1"

// Observation describes one installed schedule. Keep the signed field order
// independent of local state, credentials and capture operation identifiers.
type Observation struct {
	Format            string `json:"format"`
	Tenant            string `json:"tenant"`
	Node              string `json:"node"`
	Domain            string `json:"domain"`
	Source            string `json:"source"`
	Profile           string `json:"profile"`
	OperationID       string `json:"operationId"`
	Revision          uint64 `json:"revision"`
	OrderDigest       string `json:"orderDigest"`
	LocalRevision     uint64 `json:"localRevision"`
	ObservedUnix      int64  `json:"observedUnix"`
	UpdatedUnix       int64  `json:"updatedUnix"`
	Enabled           bool   `json:"enabled"`
	Hold              bool   `json:"hold"`
	Blocked           bool   `json:"blocked"`
	Phase             string `json:"phase"`
	NextUnix          int64  `json:"nextUnix"`
	RetryUnix         int64  `json:"retryUnix,omitempty"`
	LastSequence      uint64 `json:"lastSequence"`
	LastGeneration    string `json:"lastGeneration,omitempty"`
	LastCompletedUnix int64  `json:"lastCompletedUnix,omitempty"`
	Attempts          uint64 `json:"attempts"`
	ErrorCode         string `json:"errorCode,omitempty"`
	Signature         []byte `json:"signature,omitempty"`
}

func (o Observation) valid(key ed25519.PublicKey) bool {
	if o.Format != ObservationFormat || o.Source != command.Identity(key) ||
		!validScope(o.Tenant, o.Node, o.Domain, o.Source, o.Profile, o.OperationID, o.Revision) ||
		!storage.ID(o.OrderDigest) || o.LocalRevision == 0 || o.LocalRevision > command.MaxSafeInteger ||
		o.UpdatedUnix < 1 || o.UpdatedUnix > o.ObservedUnix || o.ObservedUnix > 1<<40 ||
		o.NextUnix < 1 || o.NextUnix > 1<<40 || o.RetryUnix < 0 || o.RetryUnix > 1<<40 ||
		o.LastSequence > command.MaxSafeInteger || o.Attempts > command.MaxSafeInteger ||
		o.Hold && o.Enabled {
		return false
	}
	if o.LastSequence == 0 {
		if o.LastGeneration != "" || o.LastCompletedUnix != 0 {
			return false
		}
	} else if !storage.ID(o.LastGeneration) || o.LastCompletedUnix < 1 || o.LastCompletedUnix > o.UpdatedUnix {
		return false
	}
	switch o.Phase {
	case "PAUSED":
		if o.Enabled {
			return false
		}
	case "READY", "RUNNING", "RETRY_WAIT":
		if !o.Enabled {
			return false
		}
	default:
		return false
	}
	switch o.ErrorCode {
	case "", "CANCELLED", "TIMEOUT", "COPY_THRESHOLD_PENDING", "AUTHORITY_UNAVAILABLE", "CAPACITY",
		"SOURCE_CHANGED", "IO_UNAVAILABLE", "SCHEDULE_CHANGED", "EXPORT_NOT_ADVANCED", "REQUIRED_FILE_METADATA":
		return true
	}
	return false
}

func (o Observation) message() []byte {
	o.Signature = nil
	return message(ObservationFormat, o)
}

func SignObservation(o Observation, key ed25519.PrivateKey) ([]byte, error) {
	o.Format = ObservationFormat
	if len(key) != ed25519.PrivateKeySize || !o.valid(key.Public().(ed25519.PublicKey)) {
		return nil, ErrInvalid
	}
	o.Signature = ed25519.Sign(key, o.message())
	raw, err := json.Marshal(o)
	if err != nil || len(raw) > MaxDocument {
		return nil, ErrInvalid
	}
	return raw, nil
}

// VerifyObservation requires the registry's pinned order and installation
// receipt. The registry checks authority, replay and display age separately.
func VerifyObservation(raw []byte, key ed25519.PublicKey, order Order, receipt Receipt, now int64) (Observation, error) {
	var o Observation
	if storage.Decode(raw, &o, MaxDocument) != nil || !o.valid(key) ||
		o.UpdatedUnix < receipt.AppliedUnix || o.ObservedUnix > now || now >= order.ExpiresUnix ||
		o.Tenant != receipt.Tenant || o.Node != receipt.Node || o.Domain != receipt.Domain ||
		o.Source != receipt.Source || o.Profile != receipt.Profile || o.OperationID != receipt.OperationID ||
		o.Revision != receipt.Revision || o.OrderDigest != receipt.OrderDigest ||
		!ed25519.Verify(key, o.message(), o.Signature) {
		return Observation{}, ErrInvalid
	}
	// A local pause increments the installed revision once. Releasing the
	// hold leaves the schedule paused until a new order is installed.
	if order.Enabled && !o.Enabled {
		if o.LocalRevision != receipt.LocalRevision+1 {
			return Observation{}, ErrInvalid
		}
	} else if o.Enabled != order.Enabled || o.LocalRevision != receipt.LocalRevision {
		return Observation{}, ErrInvalid
	}
	signed, err := json.Marshal(receipt)
	if err != nil {
		return Observation{}, ErrInvalid
	}
	if _, err = VerifyReceipt(signed, key, order); err != nil {
		return Observation{}, ErrInvalid
	}
	return o, nil
}
