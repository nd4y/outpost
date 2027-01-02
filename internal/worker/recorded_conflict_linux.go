package worker

import (
	"context"

	"github.com/nd4y/outpost/internal/generation"
)

const ReplicaConflictStatusFormat = "outpost-replica-conflict-status-1"

// ReplicaConflictStatus describes a local fence, without exposing either
// catalog identifier or making a claim about the health of retained copies.
type ReplicaConflictStatus struct {
	Format   string `json:"format"`
	State    string `json:"state"`
	Sequence uint64 `json:"sequence,omitempty"`
}

func (w *Worker) ReplicaConflictStatus(ctx context.Context, domain string) (ReplicaConflictStatus, error) {
	conflict, err := readReplicaRecord(ctx, w, domain, generation.ReadRecordedConflictAt)
	if err != nil {
		return ReplicaConflictStatus{}, err
	}
	out := ReplicaConflictStatus{Format: ReplicaConflictStatusFormat, State: "NO_CONFLICT_RECORDED"}
	if conflict != nil {
		out.State = "CONFLICT"
		out.Sequence = conflict.Sequence
	}
	return out, nil
}
