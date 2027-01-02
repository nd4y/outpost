package management

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"time"

	"github.com/nd4y/outpost/internal/command"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

const RetentionStepInputFormat = "outpost-retention-step-input-1"

// RetentionStepInput records the owner's selection independently of the signed
// grant or permit. Only RELEASE requires the two expected evidence digests.
type RetentionStepInput struct {
	Format                        string        `json:"format"`
	Plan                          RetentionPlan `json:"plan"`
	Authority                     []byte        `json:"authority"`
	ExpectedConfigurationRevision uint64        `json:"expectedConfigurationRevision"`
	OperationID                   string        `json:"operationId"`
	Action                        string        `json:"action"`
	ExpiresUnix                   int64         `json:"expiresUnix"`
	Node                          string        `json:"node"`
	HoldDigest                    string        `json:"holdDigest,omitempty"`
	ClosureDigest                 string        `json:"closureDigest,omitempty"`
}

// BuildRetentionStep packages existing signed documents for local review.
// The registry still checks the registered plan, live configuration, principal,
// command history and eligibility for dispatch.
func BuildRetentionStep(input RetentionStepInput, signed, originalHold []byte, trust generation.Trust, owner ed25519.PublicKey, now time.Time) (RetentionStepRequest, error) {
	var zero RetentionStepRequest
	plan, t := input.Plan, now.Unix()
	p := plan.Request.Preview
	if input.Format != RetentionStepInputFormat || !validTime(t) || input.ExpiresUnix <= t || input.ExpiresUnix > t+86400 ||
		plan.Format != "outpost-retention-plan-1" || !storage.ID(plan.Tenant) || !storage.ID(plan.Actor) ||
		!validTime(plan.RegisteredUnix) || plan.RegisteredUnix > t || plan.RegistrationRevision == 0 || !safe(plan.RegistrationRevision) ||
		!validRetentionDraftInput(plan.Request, trust.Domain, RetentionPlanRequestFormat) || plan.RegisteredUnix >= p.Window.ExpiresUnix ||
		p.Repository != trust.Repository || p.Epoch != trust.Epoch || !safe(p.Epoch) || !safe(p.Revision) {
		return zero, ErrInvalid
	}
	if input.Action != "RELEASE" && (len(originalHold) != 0 || input.HoldDigest != "" || input.ClosureDigest != "") {
		return zero, ErrInvalid
	}
	a, err := command.VerifyAuthority(input.Authority, owner)
	if err != nil || a.Active(now) != nil || a.Node != input.Node || a.Repository != p.Repository || a.WriterEpoch != p.Epoch {
		return zero, ErrDenied
	}
	req := command.Request{
		Operation: input.OperationID, Reason: "OWNER_MAINTENANCE", Tenant: plan.Tenant, Domain: p.Domain,
		ExpectedRevision: input.ExpectedConfigurationRevision, ExpiresUnix: input.ExpiresUnix, Authority: bytes.Clone(input.Authority),
	}
	switch input.Action {
	case "RETIRE":
		if len(signed) > generation.MaxPermit {
			return zero, ErrInvalid
		}
		req.Kind, req.MaintenancePermit = "maintenance", bytes.Clone(signed)
	case "HOLD", "CLOSE", "RELEASE":
		if len(signed) > generation.MaxRetentionProtection {
			return zero, ErrInvalid
		}
		req.Kind, req.RetentionGrant = "retention", bytes.Clone(signed)
	default:
		return zero, ErrInvalid
	}
	out := RetentionStepRequest{Format: RetentionStepRequestFormat, Node: input.Node, Command: req}
	if req.Validate(a) != nil || !validRetentionStepInput(out) {
		return zero, ErrInvalid
	}
	record := retentionPlanRecord{Plan: plan, Trust: trust}
	if input.Action == "RETIRE" {
		permit, err := generation.VerifyPermit(req.MaintenancePermit, trust)
		if err != nil || !record.matches(plan.Tenant, input.Node, req, permit) ||
			t >= p.Window.ExpiresUnix || p.Window.StartUnix >= req.ExpiresUnix {
			return zero, ErrConflict
		}
		for _, proof := range permit.Coverage.Witnesses {
			if !safe(proof.Revision) || proof.ObservedUnix > t {
				return zero, ErrConflict
			}
		}
		return out, nil
	}
	grant, err := retentionStepBinding(record, out)
	if err != nil || grant.Action != input.Action || grant.Operation == req.Operation || req.Operation == p.Operation ||
		grant.NotBefore >= req.ExpiresUnix || grant.ExpiresUnix <= t ||
		grant.Action != "HOLD" && slices.Contains(plan.Request.HoldCommands, req.Operation) ||
		grant.Action == "HOLD" && max(t, grant.NotBefore) >= p.Window.ExpiresUnix {
		return zero, ErrConflict
	}
	if grant.Action == "RELEASE" && !matchesReleaseEvidence(input, grant, originalHold, trust, t) {
		return zero, ErrConflict
	}
	return out, nil
}

func matchesReleaseEvidence(input RetentionStepInput, grant generation.RetentionProtection, originalHold []byte, trust generation.Trust, now int64) bool {
	// A previously admitted hold can outlive both admission windows.
	hold, err := generation.VerifyRetentionProtection(originalHold, trust, input.Node)
	if err != nil || hold.Action != "HOLD" || hold.Operation != grant.Operation || hold.Generation != grant.Generation ||
		hold.Retirement == nil || grant.Retirement == nil || *hold.Retirement != *grant.Retirement ||
		input.HoldDigest != grant.HoldDigest || storage.Hash(originalHold) != input.HoldDigest ||
		len(grant.PendingHold) > 0 && !bytes.Equal(grant.PendingHold, originalHold) ||
		grant.Closure == nil || !safe(grant.Closure.Revision) || grant.Closure.ObservedUnix > now {
		return false
	}
	raw, err := json.Marshal(grant.Closure)
	return err == nil && storage.Hash(raw) == input.ClosureDigest
}
