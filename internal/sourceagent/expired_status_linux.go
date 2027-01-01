package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"net/url"
	"os"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/source"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/volume"
	"github.com/nd4y/outpost/internal/worker"
	"golang.org/x/sys/unix"
)

// ExpiredStatus describes the signed local head only. It grants no authority
// to execute, retire or reconcile an operation.
type ExpiredStatus struct {
	Format          string `json:"format"`
	Profile         string `json:"profile"`
	AuthorityDigest string `json:"authorityDigest"`
	ExpiresUnix     int64  `json:"expiresUnix"`
	Phase           string `json:"phase"`
	Sequence        uint64 `json:"sequence"`
	Generation      string `json:"generation,omitempty"`
	Action          string `json:"action"`
}

// InspectExpired never opens a budget, journal, capture job or network client.
func InspectExpired(ctx context.Context, b Bootstrap) (ExpiredStatus, error) {
	return inspectExpiredAt(ctx, b, time.Now())
}

func inspectExpiredAt(ctx context.Context, b Bootstrap, now time.Time) (ExpiredStatus, error) {
	var out ExpiredStatus
	err := withDirectSource(ctx, b, unix.LOCK_SH, func(a *Agent) error {
		if now.Unix() < a.anchor.ExpiresUnix {
			return ingress.ErrDenied
		}
		s, err := a.directHead(false)
		if err != nil {
			return err
		}
		if err := a.checkDirectBindings(ctx); err != nil {
			return err
		}
		action := "RENEW_AUTHORITY"
		switch s.Phase {
		case "PREPARING":
			action = "RETIRE_UNSTARTED"
		case "ACTIVE":
			action = "RECONCILE_RECEIVER"
		}
		out = ExpiredStatus{Format: "outpost-source-expired-status-1", Profile: b.Profile.ID, AuthorityDigest: storage.Hash(a.authority),
			ExpiresUnix: a.anchor.ExpiresUnix, Phase: s.Phase, Sequence: s.Sequence, Generation: s.Generation, Action: action}
		return nil
	})
	return out, err
}

// withDirectSource checks a single direct receiver and takes the existing
// execution lease without creating a runtime or reconciling its budget.
func withDirectSource(ctx context.Context, b Bootstrap, mode int, fn func(*Agent) error) error {
	p, local := b.Profile, b.Local
	if b.Format != Format || p.Consistency != "best-effort" || p.MinimumCopies != 1 || len(p.CopyTargets) != 1 ||
		p.ReleasePolicy != "" || b.Prepared != nil || b.ActiveFailover || b.Standby || b.Companion != nil ||
		b.Reserve != nil || b.JournalCopy != nil || b.ObservationFile != "" || local.VolumeAuthority != "" ||
		local.ControlIdentity != "" || local.StorageCAFile != "" || len(local.ExternalRequestBudgets)+len(local.ExternalLinkBudgets) != 0 ||
		local.EnableRestoreControl || local.EnablePeerCapacityReport || local.EnableExternalHistoryReport {
		return ErrUnsupported
	}
	u, err := url.Parse(b.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || b.Endpoint != "https://"+u.Host ||
		b.Tree.Format != capture.TreeFormat || !storage.ID(b.Tree.Origin) || b.Limits.Validate() != nil ||
		p.MaxSourceBytes < 1 || p.MaxSourceBytes > 1<<60 || p.Selection.EntryLimit < 1 || p.Selection.EntryLimit > source.MaxEntries {
		return ErrInvalid
	}
	a, err := bindAgent(b, local.Directory, nil)
	if err != nil {
		return err
	}
	defer a.Close()
	if p.CopyTargets[0] != a.anchor.Ingress || len(p.Selection.Domains) != 1 || !p.Selection.Domains[a.anchor.Trust.Domain] ||
		policy.ValidateRules(p.Selection.Rules, p.Selection.Domains) != nil ||
		!bytes.Equal(a.writer, ed25519.NewKeyFromSeed(a.writer.Seed())) {
		return ErrInvalid
	}
	a.root, err = local.Volume.Open(ctx, local.Directory, false)
	if err != nil {
		return err
	}

	lock, err := directLock(a.root, "lease/.lock", mode, false)
	if err != nil {
		return err
	}
	defer lock.Close()
	a.store, err = statefile.OpenAt(a.root, "state", maxState, false)
	if err != nil {
		return err
	}
	raw, err := worker.ReadPrivate(b.AuthorityFile, ingress.MaxDocument)
	if err != nil || !bytes.Equal(raw, a.authority) {
		return ErrAuthorityChanged
	}
	if err = a.guard(ctx); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return fn(a)
}

// Recheck certificate validity and the enrolled source root even when a
// previously approved application waited for capacity admission.
func (a *Agent) checkDirectBindings(ctx context.Context) error {
	chain := x509.NewCertPool()
	for _, raw := range a.cert.Certificate[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return ErrInvalid
		}
		chain.AddCert(cert)
	}
	leaf, err := x509.ParseCertificate(a.cert.Certificate[0])
	if err != nil {
		return ErrInvalid
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: a.roots, Intermediates: chain, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return ErrInvalid
	}
	tree, err := localfs.OpenRoot(a.b.Tree.Path)
	if err != nil {
		return err
	}
	defer tree.Close()
	observed, err := volume.InspectRoot(ctx, tree)
	want := a.b.Tree.Observed
	if err != nil || observed.Filesystem != want.Filesystem || observed.FSID != want.FSID || observed.RootInode != want.RootInode ||
		localfs.Disjoint(ctx, tree, a.root) != nil {
		return ErrInvalid
	}
	if err := a.guard(ctx); err != nil {
		return err
	}
	return ctx.Err()
}

// The execution lease must already exist. Only an approved application may
// create the separate state lock, shared with ConfigureSchedule.
func directLock(root *os.Root, name string, mode int, create bool) (*os.File, error) {
	flags := os.O_RDONLY
	if create {
		flags = os.O_RDWR | os.O_CREATE
	}
	lock, err := localfs.OpenFile(root, name, flags|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		lock.Close()
		return nil, ErrInvalid
	}
	if err := unix.Flock(int(lock.Fd()), mode|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

func (a *Agent) directHead(adopt bool) (state, error) {
	var zero state
	s, err := a.loadScope(adopt)
	if err != nil {
		return zero, err
	}
	if !adopt && s.Format != Format {
		return zero, ErrAuthorityChanged
	}
	if len(s.WriterFence) != 0 {
		return zero, ErrWriterFenced
	}
	switch s.Phase {
	case "IDLE", "COMPLETE", "PREPARING", "ACTIVE":
	default:
		return zero, ErrInvalid
	}
	if s.Sequence > 0 {
		c, err := capture.VerifyCheckpoint(s.Checkpoint, a.anchor.Trust)
		if err != nil || c.View != c.Operation || c.Receipt.Tenant != a.anchor.Tenant || c.Receipt.Domain != a.anchor.Trust.Domain ||
			c.Receipt.Ingress != a.anchor.Ingress || c.Receipt.VerifiedAt < a.anchor.NotBefore || c.Receipt.VerifiedAt > s.ObservedUnix ||
			len(c.Copies) != 1 || c.Copies[0] != (capture.CopyReceipt{Target: a.anchor.Ingress, Generation: s.Generation,
			Verification: "ciphertext-readback", ObservedUnix: c.Receipt.VerifiedAt}) {
			return zero, ErrInvalid
		}
		if s.Phase == "COMPLETE" {
			intent, err := a.stateIntent(s)
			if err != nil || !ingress.VerifyReceipt(c.Receipt, intent, a.intentAuthority(s), s.Intent, a.b.Local.Owner) {
				return zero, ErrInvalid
			}
		}
	}
	return s, nil
}
