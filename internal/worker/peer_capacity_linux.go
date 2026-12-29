package worker

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

// This optional observation is separate from worker.json. A shortfall must
// never prevent recording BLOCKED, become a receipt or authorize a retry.
const peerCapacityFormat = "outpost-peer-publication-capacity-1"
const peerCapacityLimit = 1024

type peerCapacityRecord struct {
	Format    string               `json:"format"`
	Revision  uint64               `json:"configurationRevision"`
	Binding   string               `json:"binding"`
	Attempt   uint64               `json:"attempt"`
	Updated   int64                `json:"updatedUnix"`
	Peak      diskbudget.PeakError `json:"peak"`
	Signature []byte               `json:"signature,omitempty"`
}

func blockedPeer(s Status, op string, j JobState) bool {
	return j.Phase == "BLOCKED" && j.ErrorCode == "CAPACITY_BLOCKED" && j.Attempts > 0 && j.UpdatedUnix > 0 &&
		j.Job.Operation == op && storage.ID(op) && j.Job.Executor == s.Node && s.Rejected[op] == "" &&
		(j.Job.Kind == "push" || j.Job.Kind == "pull") && j.Job.Repair == "" &&
		len(j.Receipt) == 0 && j.Binding == binding(j.Job)
}

func peerCapacityName(op string) string { return "peer-capacity-" + op + ".json" }

// Caller holds the state lock and has already persisted the failed attempt.
// One bounded file per admitted operation can be replaced on a later failure.
func (w *Worker) recordPeerCapacity(s Status, op string, cause error) {
	j := s.Jobs[op]
	var peak *diskbudget.PeakError
	if !blockedPeer(s, op, j) || !errors.As(cause, &peak) || peak == nil || !peak.Shortfall() {
		return
	}
	item := peerCapacityRecord{Format: peerCapacityFormat, Revision: s.Revision, Binding: j.Binding, Attempt: j.Attempts, Updated: j.UpdatedUnix, Peak: *peak}
	raw, err := json.Marshal(item)
	if err != nil {
		return
	}
	item.Signature = ed25519.Sign(w.cert.PrivateKey.(ed25519.PrivateKey), append([]byte(peerCapacityFormat+"\x00"), raw...))
	raw, err = json.Marshal(item)
	if err == nil && len(raw) <= peerCapacityLimit {
		// The normal state admission charges this write against the spool.
		// If no space remains even for diagnostics, the amount stays unknown.
		_ = w.state.Write(peerCapacityName(op), raw)
	}
}

func peerCapacityFromRecord(raw []byte, key ed25519.PublicKey, s Status, op string, j JobState) (diskbudget.PeakError, bool) {
	var r peerCapacityRecord
	if !blockedPeer(s, op, j) || storage.Decode(raw, &r, peerCapacityLimit) != nil ||
		r.Format != peerCapacityFormat || r.Revision != s.Revision || r.Binding != j.Binding ||
		r.Attempt != j.Attempts || r.Updated != j.UpdatedUnix || !r.Peak.Shortfall() {
		return diskbudget.PeakError{}, false
	}
	sig := r.Signature
	r.Signature = nil
	b, err := json.Marshal(r)
	if err != nil || !ed25519.Verify(key, append([]byte(peerCapacityFormat+"\x00"), b...), sig) {
		return diskbudget.PeakError{}, false
	}
	return r.Peak, true
}

func (w *Worker) peerCapacity(ctx context.Context, s Status) map[string]diskbudget.PeakError {
	var amounts map[string]diskbudget.PeakError
	var reader *statefile.Store
	for op, j := range s.Jobs {
		if !blockedPeer(s, op, j) {
			continue
		}
		if w.check(ctx) != nil {
			return nil
		}
		if reader == nil {
			var err error
			reader, err = statefile.OpenAt(w.root, "state", peerCapacityLimit, false)
			if err != nil {
				return nil
			}
			defer reader.Close()
		}
		raw, err := reader.Read(peerCapacityName(op))
		if err != nil {
			continue
		}
		key := w.cert.PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
		if amount, ok := peerCapacityFromRecord(raw, key, s, op, j); ok {
			if amounts == nil {
				amounts = make(map[string]diskbudget.PeakError)
			}
			amounts[op] = amount
		}
	}
	return amounts
}
