package sourceagent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"

	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

const ObservationInputFormat = "outpost-source-observation-input-1"
const MaxObservationInput = MaxAssignmentInput

// ObservationInput carries local console interlocks and an exact schedule
// precondition. An observation never requires the original order document.
type ObservationInput struct {
	Format            string   `json:"format"`
	Service           string   `json:"service"`
	ConfigurationFile string   `json:"configurationFile"`
	MinimumMinutes    int64    `json:"minimumMinutes"`
	Expected          Schedule `json:"expected"`
	Hold              bool     `json:"hold"`
	Blocked           bool     `json:"blocked"`
}

func (in ObservationInput) valid() bool {
	return in.Format == ObservationInputFormat && storage.ID(in.Service) && filepath.IsAbs(in.ConfigurationFile) &&
		filepath.Clean(in.ConfigurationFile) == in.ConfigurationFile && len(in.ConfigurationFile) <= 4096 &&
		in.MinimumMinutes >= 15 && in.MinimumMinutes <= 525600 && in.Expected.valid() && in.Expected.managed()
}

func DecodeObservationInput(raw []byte) (ObservationInput, error) {
	var in ObservationInput
	if worker.DecodeInput(raw, &in, MaxObservationInput) != nil || !in.valid() {
		return ObservationInput{}, ErrInvalid
	}
	canonical, err := json.Marshal(in)
	if err != nil || !assignmentFields(raw, canonical) {
		return ObservationInput{}, ErrInvalid
	}
	return in, nil
}

// ObserveAssignment signs the installed schedule without polling, applying
// an order or advancing the local schedule. A released hold can remain paused.
func (c *ScheduleControl) ObserveAssignment(ctx context.Context, in ObservationInput) ([]byte, error) {
	if !in.valid() {
		return nil, ErrInvalid
	}
	a := c.agent
	want := in.Expected
	var raw []byte
	err := a.withAssignmentState(ctx, in.ConfigurationFile, want.AssignmentPolicy, want.AssignmentAppliedUnix, want.AssignmentUntilUnix, func(s scheduleState, now int64, key ed25519.PrivateKey) error {
		cfg := s.Config
		if cfg != want {
			return ingress.ErrConflict
		}
		if cfg.AssignmentService != in.Service || cfg.IntervalSeconds < in.MinimumMinutes*60 || in.Hold && cfg.Enabled {
			return ingress.ErrDenied
		}
		g := a.grant
		o := sourceorder.Observation{
			Format: sourceorder.ObservationFormat, Tenant: g.Tenant, Node: g.Ingress, Domain: g.Trust.Domain,
			Source: g.Source, Profile: s.Profile, OperationID: s.AssignmentOperation,
			Revision: cfg.AssignmentRevision, OrderDigest: cfg.AssignmentDigest, LocalRevision: cfg.Revision,
			ObservedUnix: now, UpdatedUnix: s.UpdatedUnix, Enabled: cfg.Enabled, Hold: in.Hold, Blocked: in.Blocked,
			Phase: s.Phase, NextUnix: s.NextUnix, RetryUnix: s.RetryUnix, LastSequence: s.LastSequence,
			LastGeneration: s.LastGeneration, LastCompletedUnix: s.LastCompletedUnix, Attempts: s.Attempts, ErrorCode: s.ErrorCode,
		}
		var err error
		raw, err = sourceorder.SignObservation(o, key)
		return err
	})
	if err != nil {
		return nil, err
	}
	return raw, nil
}
