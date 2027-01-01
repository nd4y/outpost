package sourceagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
	"golang.org/x/sys/unix"
)

const ScheduleRenewalInputFormat = "outpost-source-schedule-renewal-input-1"
const ScheduleRenewalFormat = "outpost-source-schedule-renewal-review-1"

type ScheduleRenewalInput struct {
	Format             string `json:"format"`
	AuthorityFile      string `json:"authorityFile"`
	PreviousPolicyFile string `json:"previousPolicyFile"`
	PolicyFile         string `json:"policyFile"`
}

type ScheduleRenewal struct {
	ManualRenewal
	PreviousPolicy    string   `json:"previousPolicy"`
	Policy            string   `json:"policy"`
	PolicyRevision    uint64   `json:"policyRevision"`
	PolicyExpiresUnix int64    `json:"policyExpiresUnix"`
	Schedule          Schedule `json:"schedule"`
}

func PreviewScheduleRenewal(ctx context.Context, b Bootstrap, in ScheduleRenewalInput) (ScheduleRenewal, error) {
	return reviewScheduleRenewal(ctx, b, in, "")
}

func ApplyScheduleRenewal(ctx context.Context, b Bootstrap, in ScheduleRenewalInput, approval string) (ScheduleRenewal, error) {
	if !storage.ID(approval) {
		return ScheduleRenewal{}, ErrInvalid
	}
	return reviewScheduleRenewal(ctx, b, in, approval)
}

func (a *Agent) renewalPolicy(path string) (control.Config, string, error) {
	raw, err := worker.ReadPrivate(path, control.MaxConfig)
	if err != nil {
		return control.Config{}, "", err
	}
	cfg, err := control.Verify(raw, a.b.Local.Owner, a.anchor.Ingress)
	if err != nil || len(cfg.Domains) != 1 || len(cfg.Ingress) != 1 {
		return control.Config{}, "", ingress.ErrDenied
	}
	// Verify already binds the source, trust and placement to the embedded
	// grant. Only the original direct receiver and route are supported.
	node, ok := cfg.NodeByID(a.anchor.Ingress)
	if !ok || node.Class != "trusted" || node.Endpoint != a.b.Endpoint ||
		!cfg.Domains[0].Placement.HasEdge(a.anchor.Source, a.anchor.Ingress, "push") {
		return control.Config{}, "", ingress.ErrDenied
	}
	return cfg, storage.Hash(raw), nil
}

type scheduleRenewalPlan struct {
	review               ScheduleRenewal
	candidate, signature []byte
	until                int64
}

// The signed source head persists the grant. The caller must pin the two
// policy digests separately, including across restart after a lost reply.
func (a *Agent) scheduleRenewalPlan(ctx context.Context, in ScheduleRenewalInput, anchor, materials string) (scheduleRenewalPlan, error) {
	var zero scheduleRenewalPlan
	s, err := a.loadSchedule()
	if err != nil {
		return zero, err
	}
	if s.Config.managed() || s.Config.RelayAuthorityFile != "" || s.Config.RelayAuthoritySHA256 != "" {
		return zero, ErrUnsupported
	}
	plan, err := a.directRenewalPlan(ctx, in.AuthorityFile, anchor, materials)
	if err != nil {
		return zero, err
	}
	r := ScheduleRenewal{ManualRenewal: plan.review, Schedule: s.Config}
	r.Format = ScheduleRenewalFormat
	if !r.Applied && (s.Config.Enabled || s.Phase != "PAUSED" || s.Operation != "" || s.ErrorCode != "" || s.RetryUnix != 0) {
		return zero, ErrScheduleChanged
	}
	if s.LastSequence != r.Sequence || s.LastGeneration != r.Generation {
		// After installation a crash can leave a newly accepted capture
		// exactly one step ahead. Never use a pre-renewal receipt for it.
		if !r.Applied || r.Phase != "COMPLETE" || r.Sequence == 0 || r.Sequence-1 != s.LastSequence ||
			s.Operation == "" || s.LastGeneration == r.Generation {
			return zero, ErrScheduleChanged
		}
		head, err := a.load()
		if err != nil {
			return zero, err
		}
		intent, err := a.stateIntent(head)
		if err != nil || intent.Operation != s.Operation || intent.Parent != s.LastGeneration || intent.Authority != r.CurrentDigest {
			return zero, ErrScheduleChanged
		}
	}
	old, oldDigest, err := a.renewalPolicy(in.PreviousPolicyFile)
	if err != nil {
		return zero, err
	}
	next, digest, err := a.renewalPolicy(in.PolicyFile)
	if err != nil {
		return zero, err
	}
	prior, err := ingress.VerifyAuthorityDocument(old.Ingress[0], a.b.Local.Owner)
	if err != nil || !sameAuthorityScope(prior, a.anchor) || prior.Revision < a.anchor.Revision ||
		prior.Revision == a.anchor.Revision && storage.Hash(old.Ingress[0]) != anchor ||
		prior.Revision > a.anchor.Revision && (prior.NotBefore < a.anchor.NotBefore || prior.ExpiresUnix <= a.anchor.ExpiresUnix) ||
		!r.Applied && !bytes.Equal(old.Ingress[0], a.authority) || !bytes.Equal(next.Ingress[0], plan.candidate) ||
		prior.Revision >= r.CandidateRevision || prior.NotBefore > r.CandidateNotBefore || prior.ExpiresUnix >= r.CandidateExpiresUnix {
		return zero, ingress.ErrDenied
	}
	// Compare every other signed field, including the domain offline deadline.
	old.Ingress = next.Ingress
	if !samePolicyScope(old, next) || next.ExpiresUnix <= old.ExpiresUnix || !next.DomainActive(a.anchor.Trust.Domain, time.Now()) {
		return zero, ingress.ErrDenied
	}
	r.PreviousPolicy, r.Policy = oldDigest, digest
	r.PolicyRevision, r.PolicyExpiresUnix = next.Revision, next.ExpiresUnix
	if !r.Applied {
		// The inner approval binds the complete signed head and local material.
		// Include the entire signed schedule, not just its visible configuration.
		body, err := json.Marshal(struct {
			Review ScheduleRenewal
			State  scheduleState
		}{r, s})
		if err != nil {
			return zero, err
		}
		r.Approval = storage.Hash(body)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	return scheduleRenewalPlan{r, plan.candidate, plan.signature, next.DomainDeadlineUnix(a.anchor.Trust.Domain)}, nil
}

func reviewScheduleRenewal(ctx context.Context, b Bootstrap, in ScheduleRenewalInput, approval string) (ScheduleRenewal, error) {
	var result ScheduleRenewal
	if in.Format != ScheduleRenewalInputFormat || in.PreviousPolicyFile == in.PolicyFile || in.AuthorityFile == b.AuthorityFile {
		return result, ErrInvalid
	}
	for _, path := range []string{in.AuthorityFile, in.PreviousPolicyFile, in.PolicyFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 {
			return result, ErrInvalid
		}
	}
	materials, err := manualMaterials(b)
	if err != nil {
		return result, err
	}
	mode := unix.LOCK_SH
	if approval != "" {
		mode = unix.LOCK_EX
	}
	err = withDirectSource(ctx, b, mode, func(a *Agent) error {
		anchor := storage.Hash(a.authority)
		// Acquire nonblocking locks only. A loop holds the scheduler lease
		// even when paused. ConfigureSchedule creates the directory but the
		// first pass may not yet have created its lock file.
		dir, err := statefile.OpenAt(a.root, "scheduler", 4096, false)
		if err != nil {
			return err
		}
		defer dir.Close()
		scheduler, err := directLock(a.root, "scheduler/.lock", mode, false)
		if err == nil {
			defer scheduler.Close()
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		lock, err := directLock(a.root, "state/.lock", mode, false)
		if err != nil {
			return err
		}
		defer lock.Close()
		plan, err := a.scheduleRenewalPlan(ctx, in, anchor, materials)
		if err != nil {
			return err
		}
		if approval == "" {
			result = plan.review
			return nil
		}
		if plan.review.Approval != approval {
			return ingress.ErrConflict
		}
		if scheduler == nil {
			scheduler, err = directLock(a.root, "scheduler/.lock", unix.LOCK_EX, true)
			if err != nil {
				return err
			}
			defer scheduler.Close()
		}
		commit, cancel := context.WithDeadline(ctx, time.Unix(plan.until, 0))
		defer cancel()
		if err := a.admitDirectRenewal(commit); err != nil {
			return err
		}
		checked, err := a.scheduleRenewalPlan(commit, in, anchor, materials)
		if err != nil {
			return err
		}
		if checked.review.Approval != approval {
			return ingress.ErrConflict
		}
		if _, err := a.renewLocked(commit, checked.candidate, nil, nil, nil, checked.signature); err != nil {
			return err
		}
		readback, err := a.scheduleRenewalPlan(commit, in, anchor, materials)
		if err != nil {
			return err
		}
		want := checked.review
		want.CurrentDigest, want.CurrentRevision, want.CurrentExpiresUnix = want.CandidateDigest, want.CandidateRevision, want.CandidateExpiresUnix
		want.Applied, want.Approval = true, ""
		if readback.review != want {
			return ErrAuthorityChanged
		}
		result = readback.review
		return nil
	})
	return result, err
}
