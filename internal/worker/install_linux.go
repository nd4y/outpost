package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/volume"
	"golang.org/x/sys/unix"
)

// Installation is a local first-enrollment plan. Only its digest crosses
// container launches. The applying process must plan again in its own namespace.
type Installation struct {
	store, templatePath, policyPath string
	template                        Bootstrap
	policy                          []byte
	revision                        uint64
	observation                     volume.Observation
	digest                          string

	mu       sync.Mutex
	enrolled volume.Binding
}

func (p *Installation) Digest() string   { return p.digest }
func (p *Installation) Revision() uint64 { return p.revision }

func PlanBootstrap(ctx context.Context, store, templatePath, policyPath, node string) (*Installation, error) {
	return inspectInstallation(ctx, store, templatePath, policyPath, node, false)
}

func inspectInstallation(ctx context.Context, store, templatePath, policyPath, node string, enrolled bool) (*Installation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(store) || filepath.Clean(store) != store || store == "/" {
		return nil, volume.ErrUnavailable
	}
	raw, err := ReadPrivate(templatePath, 65536)
	if err != nil {
		return nil, err
	}
	var b Bootstrap
	var fields struct {
		Volume *volume.Binding `json:"volume"`
	}
	if DecodeInput(raw, &b, 65536) != nil || json.Unmarshal(raw, &fields) != nil || fields.Volume == nil ||
		b.Volume != (volume.Binding{}) || b.VolumeAuthority != "" || b.Directory != filepath.Join(store, "worker") ||
		b.Node != node || len(b.Credentials) != 0 || b.StorageCAFile != "" || b.validateSettings() != nil {
		return nil, ErrDenied
	}
	policy, err := ReadPrivate(policyPath, control.MaxConfig)
	if err != nil {
		return nil, err
	}
	cfg, err := control.Verify(policy, b.Owner, node)
	if err != nil {
		return nil, err
	}
	cert, ca, err := installationIdentity(b, cfg)
	if err != nil {
		return nil, err
	}
	o, err := installationVolume(ctx, store, enrolled)
	if err != nil {
		return nil, err
	}
	if err := cfg.Active(time.Now()); err != nil {
		return nil, err
	}
	digest, err := installationDigest(store, node, raw, policy, cert, ca, o)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &Installation{store: store, templatePath: templatePath, policyPath: policyPath, template: b,
		policy: policy, revision: cfg.Revision, observation: o, digest: digest}, nil
}

// Mount IDs are local to the current namespace. Bind them only in the
// in-process comparison below. No private key bytes enter this document.
func installationDigest(store, node string, raw, policy []byte, cert, ca string, o volume.Observation) (string, error) {
	approval, err := json.Marshal(struct {
		Format, Store, Node, Template, Policy, Certificate, CA string
		Filesystem                                             int64
		FSID                                                   [2]int32
		RootInode                                              uint64
	}{"outpost-worker-install-1", store, node, storage.Hash(raw), storage.Hash(policy), cert, ca,
		o.Filesystem, o.FSID, o.RootInode})
	if err != nil {
		return "", err
	}
	return storage.Hash(approval), nil
}

func installationVolume(ctx context.Context, store string, enrolled bool) (volume.Observation, error) {
	o, err := volume.Probe(ctx, store)
	if err != nil {
		return volume.Observation{}, err
	}
	root, err := localfs.OpenRoot(store)
	if err != nil {
		return volume.Observation{}, volume.ErrUnavailable
	}
	defer root.Close()
	current, err := volume.InspectRoot(ctx, root)
	if err != nil || current != o || o.ReadOnly {
		return volume.Observation{}, volume.ErrUnavailable
	}
	dir, err := root.Open(".")
	if err != nil {
		return volume.Observation{}, volume.ErrUnavailable
	}
	defer dir.Close()
	if unix.Faccessat(int(dir.Fd()), ".", unix.W_OK|unix.X_OK, unix.AT_EACCESS) != nil {
		return volume.Observation{}, volume.ErrUnavailable
	}
	entries, err := dir.ReadDir(2)
	if enrolled {
		if err != nil || len(entries) != 1 || entries[0].Name() != volume.Sentinel {
			return volume.Observation{}, volume.ErrUnavailable
		}
	} else if err != io.EOF || len(entries) != 0 {
		return volume.Observation{}, volume.ErrUnavailable
	}
	return o, ctx.Err()
}

// Do not accept a bundle containing a private key as a public approval input.
func installationCertificates(raw []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for data := bytes.TrimSpace(raw); len(data) > 0; {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			!bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, ErrDenied
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrDenied
		}
		out = append(out, cert)
		data = bytes.TrimSpace(rest)
	}
	if len(out) == 0 {
		return nil, ErrDenied
	}
	return out, nil
}

func installationIdentity(b Bootstrap, cfg control.Config) (string, string, error) {
	cert, err := ReadPrivate(b.CertificateFile, 65536)
	if err != nil {
		return "", "", err
	}
	chain, err := installationCertificates(cert)
	if err != nil || chain[0].IsCA || peer.Identity(chain[0]) != b.Node {
		return "", "", ErrDenied
	}
	pub, ok := chain[0].PublicKey.(ed25519.PublicKey)
	if !ok || pub.Equal(b.Owner) {
		return "", "", ErrDenied
	}
	for _, d := range cfg.Domains {
		if pub.Equal(d.Trust.Writer) || pub.Equal(d.Trust.Maintenance) {
			return "", "", ErrDenied
		}
	}
	ca, err := ReadPrivate(b.CAFile, 65536)
	if err != nil {
		return "", "", err
	}
	anchors, err := installationCertificates(ca)
	if err != nil {
		return "", "", err
	}
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	for _, anchor := range anchors {
		if !anchor.IsCA {
			return "", "", ErrDenied
		}
		opts.Roots.AddCert(anchor)
	}
	for _, issuer := range chain[1:] {
		opts.Intermediates.AddCert(issuer)
	}
	if _, err := chain[0].Verify(opts); err != nil {
		return "", "", ErrDenied
	}
	if b.Listen != "" {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if _, err := chain[0].Verify(opts); err != nil {
			return "", "", ErrDenied
		}
	}
	key, err := ReadPrivate(b.PrivateKeyFile, 65536)
	if err != nil {
		return "", "", err
	}
	pair, err := tls.X509KeyPair(cert, key)
	clear(key)
	if err != nil {
		return "", "", ErrDenied
	}
	if b.ControlEndpoint != "" {
		// Validate the local fetcher settings without contacting the endpoint.
		fetcher, err := control.NewFetcher(b.ControlEndpoint, b.ControlIdentity, b.Node, pair, opts.Roots, 5*time.Second)
		if err != nil {
			return "", "", err
		}
		fetcher.Close()
	}
	return storage.Hash(cert), storage.Hash(ca), nil
}

func (p *Installation) recheck(ctx context.Context, enrolled bool) (*Installation, error) {
	current, err := inspectInstallation(ctx, p.store, p.templatePath, p.policyPath, p.template.Node, enrolled)
	if err != nil {
		return nil, err
	}
	if current.observation != p.observation {
		return nil, volume.ErrUnavailable
	}
	if current.digest != p.digest {
		return nil, ErrDenied
	}
	return current, nil
}

func (p *Installation) Enroll(ctx context.Context, approved string) (Bootstrap, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !storage.ID(approved) || approved != p.digest {
		return Bootstrap{}, ErrDenied
	}
	if p.enrolled != (volume.Binding{}) {
		return Bootstrap{}, volume.ErrUnavailable
	}
	// Serialize cooperating installers through the empty check and enrollment.
	// volume.Enroll alone also accepts a matching pre-existing sentinel.
	dir, err := localfs.OpenDirectory(p.store)
	if err != nil {
		return Bootstrap{}, volume.ErrUnavailable
	}
	defer dir.Close()
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return Bootstrap{}, volume.ErrUnavailable
	}
	current, err := p.recheck(ctx, false)
	if err != nil {
		return Bootstrap{}, err
	}
	b := current.template
	b.Volume, err = volume.Enroll(ctx, p.store, current.observation, b.Node, 1)
	if err != nil {
		return Bootstrap{}, err
	}
	p.enrolled = b.Volume
	return b, nil
}

func (p *Installation) Activate(ctx context.Context, b Bootstrap) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.enrolled == (volume.Binding{}) || b.Volume != p.enrolled {
		return ErrDenied
	}
	current, err := p.recheck(ctx, true)
	if err != nil {
		return err
	}
	current.template.Volume = p.enrolled
	if !reflect.DeepEqual(current.template, b) {
		return ErrDenied
	}
	w, closeWorker, err := current.template.Open(true)
	if err != nil {
		return err
	}
	defer closeWorker()
	return w.Accept(ctx, p.policy)
}
