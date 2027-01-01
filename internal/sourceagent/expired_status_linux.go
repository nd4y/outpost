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
	var zero ExpiredStatus
	p, local := b.Profile, b.Local
	if b.Format != Format || p.Consistency != "best-effort" || p.MinimumCopies != 1 || len(p.CopyTargets) != 1 ||
		p.ReleasePolicy != "" || b.Prepared != nil || b.ActiveFailover || b.Standby || b.Companion != nil ||
		b.Reserve != nil || b.JournalCopy != nil || b.ObservationFile != "" || local.VolumeAuthority != "" ||
		local.ControlIdentity != "" || local.StorageCAFile != "" || len(local.ExternalRequestBudgets)+len(local.ExternalLinkBudgets) != 0 ||
		local.EnableRestoreControl || local.EnablePeerCapacityReport || local.EnableExternalHistoryReport {
		return zero, ErrUnsupported
	}
	u, err := url.Parse(b.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || b.Endpoint != "https://"+u.Host ||
		b.Tree.Format != capture.TreeFormat || !storage.ID(b.Tree.Origin) || b.Limits.Validate() != nil ||
		p.MaxSourceBytes < 1 || p.MaxSourceBytes > 1<<60 || p.Selection.EntryLimit < 1 || p.Selection.EntryLimit > source.MaxEntries {
		return zero, ErrInvalid
	}
	a, err := bindAgent(b, local.Directory, nil)
	if err != nil {
		return zero, err
	}
	defer a.Close()
	if now.Unix() < a.anchor.ExpiresUnix {
		return zero, ingress.ErrDenied
	}
	if p.CopyTargets[0] != a.anchor.Ingress || len(p.Selection.Domains) != 1 || !p.Selection.Domains[a.anchor.Trust.Domain] ||
		policy.ValidateRules(p.Selection.Rules, p.Selection.Domains) != nil ||
		!bytes.Equal(a.writer, ed25519.NewKeyFromSeed(a.writer.Seed())) {
		return zero, ErrInvalid
	}
	chain := x509.NewCertPool()
	for _, raw := range a.cert.Certificate[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return zero, ErrInvalid
		}
		chain.AddCert(cert)
	}
	leaf, err := x509.ParseCertificate(a.cert.Certificate[0])
	if err != nil {
		return zero, ErrInvalid
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: a.roots, Intermediates: chain, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return zero, ErrInvalid
	}
	a.root, err = local.Volume.Open(ctx, local.Directory, false)
	if err != nil {
		return zero, err
	}
	tree, err := localfs.OpenRoot(b.Tree.Path)
	if err != nil {
		return zero, err
	}
	defer tree.Close()
	observed, err := volume.InspectRoot(ctx, tree)
	want := b.Tree.Observed
	if err != nil || observed.Filesystem != want.Filesystem || observed.FSID != want.FSID || observed.RootInode != want.RootInode ||
		localfs.Disjoint(ctx, tree, a.root) != nil {
		return zero, ErrInvalid
	}

	// WithLock can create a missing lock file. Take a nonblocking shared
	// lock on the existing execution lease instead, including across renewals.
	lock, err := localfs.OpenFile(a.root, "lease/.lock", os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return zero, err
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return zero, ErrInvalid
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return zero, err
	}
	a.store, err = statefile.OpenAt(a.root, "state", maxState, false)
	if err != nil {
		return zero, err
	}
	s, err := a.load()
	if err != nil {
		return zero, err
	}
	if s.Format != Format {
		return zero, ErrAuthorityChanged
	}
	if len(s.WriterFence) != 0 {
		return zero, ErrWriterFenced
	}
	var action string
	switch s.Phase {
	case "IDLE", "COMPLETE":
		action = "RENEW_AUTHORITY"
	case "PREPARING":
		action = "RETIRE_UNSTARTED"
	case "ACTIVE":
		action = "RECONCILE_RECEIVER"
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
			if err != nil || !ingress.VerifyReceipt(c.Receipt, intent, a.authority, s.Intent, local.Owner) {
				return zero, ErrInvalid
			}
		}
	}
	raw, err := worker.ReadPrivate(b.AuthorityFile, ingress.MaxDocument)
	if err != nil || !bytes.Equal(raw, a.authority) {
		return zero, ErrAuthorityChanged
	}
	if err = a.guard(ctx); err != nil {
		return zero, err
	}
	return ExpiredStatus{Format: "outpost-source-expired-status-1", Profile: p.ID, AuthorityDigest: storage.Hash(raw),
		ExpiresUnix: a.anchor.ExpiresUnix, Phase: s.Phase, Sequence: s.Sequence, Generation: s.Generation, Action: action}, nil
}
