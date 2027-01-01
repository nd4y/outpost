package management

import (
	"bytes"
	"context"

	"github.com/nd4y/outpost/internal/storage"
)

const EnrollmentReviewFormat = "outpost-enrollment-review-1"

type EnrollmentReview struct {
	Format              string            `json:"format"`
	Tenant              string            `json:"tenant"`
	Node                string            `json:"node"`
	Operation           string            `json:"operationId"`
	Reason              string            `json:"reason"`
	RequestDigest       string            `json:"requestDigest"`
	DocumentDigest      string            `json:"documentDigest"`
	ExpectedRevision    uint64            `json:"expectedRevision"`
	Revision            uint64            `json:"revision"`
	PreviousNotBefore   int64             `json:"previousNotBefore"`
	PreviousExpiresUnix int64             `json:"previousExpiresUnix"`
	NotBefore           int64             `json:"notBefore"`
	ExpiresUnix         int64             `json:"expiresUnix"`
	Class               string            `json:"class"`
	Revoked             bool              `json:"revoked"`
	Domains             []DomainAdmission `json:"domains"`
}

// The general enrollment API can change placement authority and advance
// shared writer fences. A renewal or revocation must do neither. Both
// documents have already passed signature, uniqueness and scope checks.
func sameEnrollmentScope(s registryState, old, next Enrollment) bool {
	if old.Revoked || old.Node != next.Node || old.Tenant != next.Tenant || old.Class != next.Class ||
		!bytes.Equal(old.PublicKey, next.PublicKey) || len(old.Domains) != len(next.Domains) ||
		(!next.Revoked && next.ExpiresUnix <= old.ExpiresUnix) {
		return false
	}
	for _, d := range next.Domains {
		original, ok := old.Domain(d.Domain)
		if !ok || original != d || !reportDomainCurrent(s, next.Tenant, d) {
			return false
		}
	}
	return true
}

func (r *Registry) reviewedEnrollmentRequest(p Principal, tenant, node string, input SignedMutation, confirm bool) (enrollmentRequest, error) {
	if p.Validate() != nil || !p.Role("owner") || !p.Allows(tenant, "") {
		return enrollmentRequest{}, ErrDenied
	}
	if !storage.ID(tenant) || !storage.ID(node) || input.Expected == 0 || !oneOf(input.Reason, "POLICY_CHANGE", "REVOKE") ||
		(confirm && !storage.ID(input.PreviewDigest)) || (!confirm && input.PreviewDigest != "") {
		return enrollmentRequest{}, ErrInvalid
	}
	req, err := r.enrollmentRequest(p, input)
	if err != nil {
		return enrollmentRequest{}, err
	}
	if req.next.Tenant != tenant || req.next.Node != node {
		return enrollmentRequest{}, ErrInvalid
	}
	if !scopeEnrollment(p, req.next) {
		return enrollmentRequest{}, ErrDenied
	}
	if confirm && input.PreviewDigest != req.digest {
		return enrollmentRequest{}, ErrConflict
	}
	req.reviewed = true
	return req, nil
}

// PreviewEnrollment checks the current registry without creating an intent.
// Nothing about this read reserves an operation ID or a registry revision.
func (r *Registry) PreviewEnrollment(ctx context.Context, p Principal, tenant, node string, input SignedMutation) (EnrollmentReview, error) {
	req, err := r.reviewedEnrollmentRequest(p, tenant, node, input, false)
	if err != nil {
		return EnrollmentReview{}, err
	}
	var out EnrollmentReview
	err = r.store.WithLock(ctx, func() error {
		if err := r.check(ctx); err != nil {
			return err
		}
		s, err := r.load()
		if err != nil {
			return err
		}
		if managementIDUsed(s, req.Operation) {
			return ErrConflict
		}
		old, err := r.checkNewEnrollment(s, p, req)
		if err != nil {
			return err
		}
		next := req.next
		out = EnrollmentReview{
			Format: EnrollmentReviewFormat, Tenant: tenant, Node: node,
			Operation: req.Operation, Reason: req.Reason,
			RequestDigest: req.digest, DocumentDigest: storage.Hash(req.Document),
			ExpectedRevision: old.Revision, Revision: next.Revision,
			PreviousNotBefore: old.NotBefore, PreviousExpiresUnix: old.ExpiresUnix,
			NotBefore: next.NotBefore, ExpiresUnix: next.ExpiresUnix,
			Class: next.Class, Revoked: next.Revoked, Domains: next.Domains,
		}
		return nil
	})
	return out, err
}

// ApplyReviewedEnrollment rechecks a new operation at admission. Exact
// retries use the original intent and receipt even after revocation.
func (r *Registry) ApplyReviewedEnrollment(ctx context.Context, p Principal, tenant, node string, input SignedMutation) (Receipt, error) {
	req, err := r.reviewedEnrollmentRequest(p, tenant, node, input, true)
	if err != nil {
		return Receipt{}, err
	}
	return r.commitEnrollment(ctx, p, req)
}
