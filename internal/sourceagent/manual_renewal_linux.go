package sourceagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
	"golang.org/x/sys/unix"
)

const ManualRenewalFormat = "outpost-source-renewal-review-1"

// ManualRenewal describes only the local signed head. No receiver admission
// or permission to resume a capture is implied by Applied.
type ManualRenewal struct {
	Format               string `json:"format"`
	Profile              string `json:"profile"`
	AnchorDigest         string `json:"anchorDigest"`
	CurrentDigest        string `json:"currentDigest"`
	CurrentRevision      uint64 `json:"currentRevision"`
	CurrentExpiresUnix   int64  `json:"currentExpiresUnix"`
	CandidateDigest      string `json:"candidateDigest"`
	CandidateRevision    uint64 `json:"candidateRevision"`
	CandidateNotBefore   int64  `json:"candidateNotBefore"`
	CandidateExpiresUnix int64  `json:"candidateExpiresUnix"`
	Phase                string `json:"phase"`
	Sequence             uint64 `json:"sequence"`
	Generation           string `json:"generation,omitempty"`
	Applied              bool   `json:"applied"`
	Approval             string `json:"approval,omitempty"`
}

func PreviewManualRenewal(ctx context.Context, b Bootstrap, path string) (ManualRenewal, error) {
	return reviewManualRenewal(ctx, b, path, "")
}

func ApplyManualRenewal(ctx context.Context, b Bootstrap, path, approval string) (ManualRenewal, error) {
	if !storage.ID(approval) {
		return ManualRenewal{}, ErrInvalid
	}
	return reviewManualRenewal(ctx, b, path, approval)
}

// Include the exact input files in addition to the signed runtime binding.
// The candidate may be staged under a different name for each invocation.
func manualMaterials(b Bootstrap) (string, error) {
	var hashes []string
	for _, file := range []struct {
		path  string
		limit int
	}{
		{b.AuthorityFile, ingress.MaxDocument}, {b.DataKeyFile, 4096}, {b.WriterKeyFile, 4096},
		{b.Local.CertificateFile, 65536}, {b.Local.PrivateKeyFile, 65536}, {b.Local.CAFile, 65536},
	} {
		raw, err := worker.ReadPrivate(file.path, file.limit)
		if err != nil {
			return "", err
		}
		hashes = append(hashes, storage.Hash(raw))
	}
	raw, err := json.Marshal(struct {
		Bootstrap Bootstrap
		Files     []string
	}{b, hashes})
	if err != nil {
		return "", err
	}
	return storage.Hash(raw), nil
}

type manualRenewalPlan struct {
	review               ManualRenewal
	candidate, signature []byte
}

func (a *Agent) manualPlan(ctx context.Context, path, anchor, materials string) (manualRenewalPlan, error) {
	if _, err := a.store.Read("schedule.json"); !errors.Is(err, os.ErrNotExist) {
		return manualRenewalPlan{}, ErrUnsupported
	}
	return a.directRenewalPlan(ctx, path, anchor, materials)
}

func (a *Agent) directRenewalPlan(ctx context.Context, path, anchor, materials string) (manualRenewalPlan, error) {
	var zero manualRenewalPlan
	head, err := a.directHead(true)
	if err != nil {
		return zero, err
	}
	if current, err := manualMaterials(a.b); err != nil || current != materials {
		return zero, ErrAuthorityChanged
	}
	if err := a.checkDirectBindings(ctx); err != nil {
		return zero, err
	}
	raw, err := worker.ReadPrivate(path, ingress.MaxDocument)
	if err != nil {
		return zero, err
	}
	next, err := ingress.VerifyAuthority(raw, a.b.Local.Owner, time.Now())
	if err != nil || !sameAuthorityScope(next, a.anchor) {
		return zero, ingress.ErrDenied
	}
	r := ManualRenewal{
		Format: ManualRenewalFormat, Profile: a.b.Profile.ID, AnchorDigest: anchor,
		CurrentDigest: storage.Hash(a.authority), CurrentRevision: a.grant.Revision, CurrentExpiresUnix: a.grant.ExpiresUnix,
		CandidateDigest: storage.Hash(raw), CandidateRevision: next.Revision, CandidateNotBefore: next.NotBefore, CandidateExpiresUnix: next.ExpiresUnix,
		Phase: head.Phase, Sequence: head.Sequence, Generation: head.Generation,
		Applied: head.Format == renewedFormat && bytes.Equal(raw, head.Authority),
	}
	if !r.Applied {
		if head.Phase != "IDLE" && head.Phase != "COMPLETE" ||
			next.Revision <= a.grant.Revision || next.ExpiresUnix <= a.grant.ExpiresUnix {
			return zero, ingress.ErrConflict
		}
		// decodeState already checked the exact canonical signed journal.
		body, err := json.Marshal(struct {
			Review    ManualRenewal
			Materials string
			Head      state
		}{r, materials, head})
		if err != nil {
			return zero, err
		}
		r.Approval = storage.Hash(body)
	}
	return manualRenewalPlan{r, raw, head.Signature}, nil
}

func (a *Agent) admitDirectRenewal(ctx context.Context) error {
	var err error
	a.budget, err = diskbudget.OpenAt(a.root, ctx, ".", a.b.Limits, false)
	if err != nil {
		return err
	}
	if err = a.budget.Reconcile(ctx, a.b.Limits); err != nil {
		return err
	}
	a.store.Admit = a.admission("state")
	return nil
}

func reviewManualRenewal(ctx context.Context, b Bootstrap, path, approval string) (ManualRenewal, error) {
	var result ManualRenewal
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return result, ErrInvalid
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
		// A never-scheduled source may not have a state lock yet. Avoid
		// creating one during preview or before matching the approval.
		lock, err := directLock(a.root, "state/.lock", mode, false)
		if err == nil {
			defer lock.Close()
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		plan, err := a.manualPlan(ctx, path, anchor, materials)
		if err != nil {
			return err
		}
		if approval == "" {
			result = plan.review
			return nil
		}
		if approval != plan.review.Approval {
			return ingress.ErrConflict
		}
		if lock == nil {
			lock, err = directLock(a.root, "state/.lock", unix.LOCK_EX, true)
			if err != nil {
				return err
			}
			defer lock.Close()
			if _, err := a.store.Read("schedule.json"); !errors.Is(err, os.ErrNotExist) {
				return ErrUnsupported
			}
		}
		if err = a.admitDirectRenewal(ctx); err != nil {
			return err
		}
		// Recheck after possible waits for admission, under both locks.
		checked, err := a.manualPlan(ctx, path, anchor, materials)
		if err != nil {
			return err
		}
		if checked.review.Approval != approval {
			return ingress.ErrConflict
		}
		if _, err := a.renewLocked(ctx, checked.candidate, nil, nil, nil, checked.signature); err != nil {
			return err
		}
		readback, err := a.manualPlan(ctx, path, anchor, materials)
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
