package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

const PolicyReviewInputFormat = "outpost-source-policy-review-input-1"
const PolicyReviewFormat = "outpost-source-policy-review-1"
const MaxPolicyReviewInput = 24 << 10

// PolicyReviewInput is accepted from a local private file only. Both paths
// belong to the operator. Neither is obtained from remote policy contents.
type PolicyReviewInput struct {
	Format            string   `json:"format"`
	Service           string   `json:"service"`
	PreviousFile      string   `json:"previousFile"`
	ConfigurationFile string   `json:"configurationFile"`
	MinimumMinutes    int64    `json:"minimumMinutes"`
	Document          []byte   `json:"document"`
	Expected          Schedule `json:"expected"`
	Approval          string   `json:"approval,omitempty"`
}

type PolicyReview struct {
	Format                string `json:"format"`
	PreviousDigest        string `json:"previousDigest"`
	ConfigurationDigest   string `json:"configurationDigest"`
	PreviousRevision      uint64 `json:"previousRevision"`
	ConfigurationRevision uint64 `json:"configurationRevision"`
	OrderDigest           string `json:"orderDigest"`
	OperationID           string `json:"operationId"`
	Revision              uint64 `json:"revision"`
	ExpiresUnix           int64  `json:"expiresUnix"`
	Approval              string `json:"approval"`
}

func (in PolicyReviewInput) assignment() AssignmentInput {
	return AssignmentInput{Format: AssignmentInputFormat, Service: in.Service,
		ConfigurationFile: in.ConfigurationFile, MinimumMinutes: in.MinimumMinutes,
		Document: in.Document, Expected: in.Expected}
}

func (in PolicyReviewInput) valid() bool {
	return in.Format == PolicyReviewInputFormat && in.assignment().valid() &&
		filepath.IsAbs(in.PreviousFile) && filepath.Clean(in.PreviousFile) == in.PreviousFile &&
		len(in.PreviousFile) <= 4096 && in.PreviousFile != in.ConfigurationFile &&
		in.Expected.managed() && !in.Expected.Enabled && in.Expected.AssignmentService == in.Service &&
		in.Expected.Revision < maxAssignmentRevision && in.Expected.IntervalSeconds >= in.MinimumMinutes*60 &&
		(in.Approval == "" || storage.ID(in.Approval))
}

func DecodePolicyReviewInput(raw []byte) (PolicyReviewInput, error) {
	var in PolicyReviewInput
	if worker.DecodeInput(raw, &in, MaxPolicyReviewInput) != nil || !in.valid() {
		return PolicyReviewInput{}, ErrInvalid
	}
	b, err := json.Marshal(in)
	if err != nil || !assignmentFields(raw, b) {
		return PolicyReviewInput{}, ErrInvalid
	}
	return in, nil
}

// Renew a window or revision, never change the endpoints, credentials,
// authorization graph, jobs, limits or a domain-specific offline deadline.
// Future policy fields are included in the comparison by default.
func samePolicyScope(old, next control.Config) bool {
	if len(old.Domains) != 1 || old.Revision >= next.Revision || old.NotBefore > next.NotBefore {
		return false
	}
	old.Revision, old.NotBefore, old.ExpiresUnix = next.Revision, next.NotBefore, next.ExpiresUnix
	old.Signature, next.Signature = nil, nil
	left, err := json.Marshal(old)
	if err != nil {
		return false
	}
	right, err := json.Marshal(next)
	return err == nil && bytes.Equal(left, right)
}

func (c *ScheduleControl) ReviewPolicy(ctx context.Context, in PolicyReviewInput) (PolicyReview, error) {
	if in.Approval != "" {
		return PolicyReview{}, ErrInvalid
	}
	review, _, err := c.reviewedPolicy(ctx, in)
	return review, err
}

func (c *ScheduleControl) ApplyPolicy(ctx context.Context, in PolicyReviewInput) (AssignmentResult, error) {
	if !storage.ID(in.Approval) {
		return AssignmentResult{}, ErrInvalid
	}
	_, result, err := c.reviewedPolicy(ctx, in)
	return result, err
}

// Approval binds the precise local schedule and source checkpoint to the
// reviewed policy and signed paused order. No authority derives from this
// digest. Reverify both policies, the grant and the order on every request.
func (in PolicyReviewInput) approvalFor(review PolicyReview, head state) (string, error) {
	body, err := json.Marshal(struct {
		Review     PolicyReview `json:"review"`
		Expected   Schedule     `json:"expected"`
		Minimum    int64        `json:"minimumMinutes"`
		Sequence   uint64       `json:"sequence"`
		Generation string       `json:"generation"`
		Binding    string       `json:"binding"`
	}{review, in.Expected, in.MinimumMinutes, head.Sequence, head.Generation, head.Binding})
	if err != nil {
		return "", err
	}
	return storage.Hash(body), nil
}

func (c *ScheduleControl) reviewedPolicy(ctx context.Context, in PolicyReviewInput) (PolicyReview, AssignmentResult, error) {
	var review PolicyReview
	var result AssignmentResult
	if !in.valid() {
		return review, result, ErrInvalid
	}
	a := c.agent
	order, err := sourceorder.VerifyOrder(in.Document, in.Service)
	if err != nil {
		return review, result, err
	}
	g := a.grant
	if order.Enabled || order.Service != in.Service || order.Node != g.Ingress || order.Source != g.Source ||
		order.Profile != g.Profile || order.Tenant != g.Tenant || order.Domain != g.Trust.Domain ||
		order.Revision <= in.Expected.AssignmentRevision || order.IntervalMinutes < in.MinimumMinutes ||
		order.IntervalMinutes > 525600 || order.ConfigurationDigest == in.Expected.AssignmentPolicy {
		return review, result, ingress.ErrDenied
	}
	previous := in.Expected
	digest := storage.Hash(in.Document)
	// Acquire both leases in the same order as a real pass. A blocked or
	// running capture cannot be mistaken for an idle source.
	lease, err := statefile.OpenAt(a.root, "scheduler", 4096, false)
	if err != nil {
		return review, result, err
	}
	defer lease.Close()
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err = lease.WithLock(wait, func() error {
		return a.lease.WithLock(wait, func() error {
			return a.withAssignmentState(ctx, in.ConfigurationFile, order.ConfigurationDigest, order.IssuedUnix, order.ExpiresUnix, func(s scheduleState, now int64, key ed25519.PrivateKey) error {
				if s.Phase != "PAUSED" || s.Config.Enabled || s.Operation != "" {
					return ingress.ErrDenied
				}
				head, err := a.load()
				if err != nil {
					return err
				}
				if (head.Phase != "IDLE" && head.Phase != "COMPLETE") || head.Sequence != s.LastSequence || head.Generation != s.LastGeneration {
					return ErrScheduleChanged
				}
				if s.Config != previous {
					// Replaying the exact approved request after losing its reply may
					// recover its receipt. A new review must start at the actual head.
					if in.Approval == "" || s.AssignmentOperation != order.OperationID ||
						s.Config != assignmentSchedule(order, digest, previous.Revision+1, s.Config.AssignmentAppliedUnix) {
						return ingress.ErrConflict
					}
				} else if s.AssignmentOperation == order.OperationID {
					return ingress.ErrConflict
				}
				authority, err := worker.ReadPrivate(a.b.AuthorityFile, ingress.MaxDocument)
				if err != nil {
					return err
				}
				if !bytes.Equal(authority, a.authority) {
					return ingress.ErrDenied
				}
				old, err := a.assignmentPolicy(in.PreviousFile, previous.AssignmentPolicy, previous.AssignmentAppliedUnix, previous.AssignmentUntilUnix)
				if err != nil {
					return err
				}
				next, err := a.assignmentPolicy(in.ConfigurationFile, order.ConfigurationDigest, order.IssuedUnix, order.ExpiresUnix)
				if err != nil {
					return err
				}
				if !samePolicyScope(old, next) {
					return ingress.ErrDenied
				}
				r := PolicyReview{Format: PolicyReviewFormat, PreviousDigest: previous.AssignmentPolicy, ConfigurationDigest: order.ConfigurationDigest,
					PreviousRevision: old.Revision, ConfigurationRevision: next.Revision, OrderDigest: digest,
					OperationID: order.OperationID, Revision: order.Revision, ExpiresUnix: order.ExpiresUnix}
				r.Approval, err = in.approvalFor(r, head)
				if err != nil {
					return err
				}
				if time.Now().Unix() >= order.ExpiresUnix || ctx.Err() != nil {
					return ingress.ErrDenied
				}
				if in.Approval == "" {
					review = r
					return nil
				}
				if in.Approval != r.Approval {
					return ingress.ErrConflict
				}
				return a.installAssignment(ctx, in.assignment(), s, order, digest, now, key, &result)
			})
		})
	})
	return review, result, err
}
