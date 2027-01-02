package worker

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/volume"
)

type installFixture struct {
	store, template, policy string
	b                       Bootstrap
	cfg                     control.Config
	owner                   ed25519.PrivateKey
	issuer                  *testCA
	leaf                    *x509.Certificate
}

func installJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	must(t, err)
	return raw
}

func installCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (f *installFixture) signed(t *testing.T, cfg control.Config) []byte {
	t.Helper()
	raw, err := control.Sign(cfg, f.owner)
	must(t, err)
	return raw
}

func newInstallFixture(t *testing.T) *installFixture {
	t.Helper()
	base := teststore.Root(t)
	f := &installFixture{store: filepath.Join(base, "store"), template: filepath.Join(base, "template.json"),
		policy: filepath.Join(base, "policy.json"), issuer: ca(t)}
	must(t, os.Mkdir(f.store, 0700))
	cert, node := f.issuer.node(t)
	f.leaf = cert.Leaf
	pub, owner := key(t)
	f.owner = owner
	f.b = Bootstrap{Format: BootstrapFormat, Directory: filepath.Join(f.store, "worker"), Node: node, Owner: pub,
		CertificateFile: filepath.Join(base, "node.crt"), PrivateKeyFile: filepath.Join(base, "node.key"),
		CAFile: filepath.Join(base, "ca.crt"), Credentials: map[string]string{}}
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	must(t, err)
	must(t, os.WriteFile(f.b.PrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600))
	must(t, os.WriteFile(f.b.CertificateFile, installCert(f.leaf.Raw), 0600))
	must(t, os.WriteFile(f.b.CAFile, installCert(f.issuer.cert.Raw), 0600))
	must(t, os.WriteFile(f.template, installJSON(t, f.b), 0600))
	now := time.Now().Unix()
	f.cfg = control.Config{Format: control.Format, Node: node, Revision: 1, NotBefore: now - 60, ExpiresUnix: now + 3600,
		Nodes: []policy.Node{{ID: node, Class: "trusted"}},
		Limits: control.Limits{Parallel: 1, AttemptMillis: 1000, PollSeconds: 1, CapacityBytes: 128 << 20,
			ReserveBytes: 16 << 20, SpoolBytes: 16 << 20, TelemetryBytes: 1 << 20}}
	must(t, os.WriteFile(f.policy, f.signed(t, f.cfg), 0600))
	return f
}

// Preserve evidence of a replacement even if the new file has the same bytes.
type installStamp struct {
	mode     os.FileMode
	inode    uint64
	modified int64
	digest   string
}

func installState(t *testing.T, root string) map[string]installStamp {
	t.Helper()
	out := make(map[string]installStamp)
	must(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		entry := installStamp{mode: info.Mode(), inode: info.Sys().(*syscall.Stat_t).Ino, modified: info.ModTime().UnixNano()}
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entry.digest = storage.Hash(raw)
		}
		out[path] = entry
		return nil
	}))
	return out
}

func (f *installFixture) plan(t *testing.T) *Installation {
	t.Helper()
	before := installState(t, filepath.Dir(f.store))
	p, err := PlanBootstrap(t.Context(), f.store, f.template, f.policy, f.b.Node)
	must(t, err)
	if p == nil || !storage.ID(p.Digest()) || !maps.Equal(before, installState(t, filepath.Dir(f.store))) {
		t.Fatal("invalid plan or planning wrote local state")
	}
	return p
}

func (f *installFixture) reject(t *testing.T, reason string, attempt func() error) {
	t.Helper()
	before := installState(t, filepath.Dir(f.store))
	if attempt() == nil || !maps.Equal(before, installState(t, filepath.Dir(f.store))) {
		t.Fatal("bootstrap must refuse without writing", reason)
	}
}

func TestBootstrapPlanRejectsUntrustedInputsBeforeEnrollment(t *testing.T) {
	f := newInstallFixture(t)
	f.plan(t)
	reject := func(reason, store, node string) {
		t.Helper()
		f.reject(t, reason, func() error {
			_, err := PlanBootstrap(t.Context(), store, f.template, f.policy, node)
			return err
		})
	}
	other := storage.Hash([]byte("other node"))
	reject("wrong requested identity", f.store, other)
	must(t, os.Rename(f.store, f.store+"-offline"))
	reject("absent volume", f.store, f.b.Node)
	must(t, os.Rename(f.store+"-offline", f.store))
	for _, tc := range []struct {
		name   string
		change func(*Bootstrap)
	}{
		{"wrong format", func(b *Bootstrap) { b.Format = Format }},
		{"volume already supplied", func(b *Bootstrap) { b.Volume.Epoch = 1 }},
		{"volume authority", func(b *Bootstrap) { b.VolumeAuthority = f.template }},
		{"different directory", func(b *Bootstrap) { b.Directory = filepath.Join(f.store, "other") }},
		{"external credentials", func(b *Bootstrap) { b.Credentials = map[string]string{other: f.template} }},
		{"external storage CA", func(b *Bootstrap) { b.StorageCAFile = b.CAFile }},
		{"foreign identity", func(b *Bootstrap) { b.Node = other }},
	} {
		b := f.b
		tc.change(&b)
		must(t, os.WriteFile(f.template, installJSON(t, b), 0600))
		reject(tc.name, f.store, f.b.Node)
	}
	var fields map[string]json.RawMessage
	must(t, json.Unmarshal(installJSON(t, f.b), &fields))
	fields["volume"] = json.RawMessage(`{}`)
	must(t, os.WriteFile(f.template, installJSON(t, fields), 0600))
	f.plan(t)
	fields["volume"] = json.RawMessage(`null`)
	must(t, os.WriteFile(f.template, installJSON(t, fields), 0600))
	reject("null volume", f.store, f.b.Node)
	delete(fields, "volume")
	must(t, os.WriteFile(f.template, installJSON(t, fields), 0600))
	reject("missing explicit empty volume", f.store, f.b.Node)
	link := f.store + "-alias"
	must(t, os.Symlink(f.store, link))
	b := f.b
	b.Directory = filepath.Join(link, "worker")
	must(t, os.WriteFile(f.template, installJSON(t, b), 0600))
	reject("symlink to store", link, f.b.Node)
	must(t, os.WriteFile(f.template, installJSON(t, f.b), 0600))
	_, wrongSigner := key(t)
	forged, err := control.Sign(f.cfg, wrongSigner)
	must(t, err)
	must(t, os.WriteFile(f.policy, forged, 0600))
	reject("other policy signer", f.store, f.b.Node)
	cfg := f.cfg
	cfg.Node, cfg.Nodes = other, []policy.Node{{ID: other, Class: "trusted"}}
	must(t, os.WriteFile(f.policy, f.signed(t, cfg), 0600))
	reject("signed for another node", f.store, f.b.Node)
	cfg = f.cfg
	cfg.ExpiresUnix = cfg.NotBefore + 1
	must(t, os.WriteFile(f.policy, f.signed(t, cfg), 0600))
	reject("expired policy", f.store, f.b.Node)
	cfg = f.cfg
	cfg.NotBefore = cfg.ExpiresUnix - 1
	must(t, os.WriteFile(f.policy, f.signed(t, cfg), 0600))
	reject("future policy", f.store, f.b.Node)
	must(t, os.WriteFile(f.policy, f.signed(t, f.cfg), 0600))
	must(t, os.WriteFile(f.b.CAFile, installCert(ca(t).cert.Raw), 0600))
	reject("untrusted TLS certificate", f.store, f.b.Node)
	extra := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic")})
	must(t, os.WriteFile(f.b.CAFile, append(installCert(f.issuer.cert.Raw), extra...), 0600))
	reject("non-certificate material in the public CA bundle", f.store, f.b.Node)
	must(t, os.WriteFile(f.b.CAFile, installCert(f.issuer.cert.Raw), 0600))
	cert, _ := f.issuer.node(t)
	must(t, os.WriteFile(f.b.CertificateFile, installCert(cert.Certificate[0]), 0600))
	reject("TLS key mismatch", f.store, f.b.Node)
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	must(t, err)
	must(t, os.WriteFile(f.b.PrivateKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600))
	reject("trusted TLS pair for a different identity", f.store, f.b.Node)
}

func TestBootstrapEnrollmentRequiresUnchangedApprovedPlan(t *testing.T) {
	f := newInstallFixture(t)
	approved := f.plan(t).Digest()
	p := f.plan(t)
	if p.Digest() != approved || p.Revision() != f.cfg.Revision {
		t.Fatal("fresh plan did not reproduce approved scope")
	}
	refuse := func(reason string, plan *Installation, digest string) {
		t.Helper()
		f.reject(t, reason, func() error {
			_, err := plan.Enroll(t.Context(), digest)
			return err
		})
	}
	refuse("missing approval", p, "")
	refuse("wrong approval", p, storage.Hash([]byte("other plan")))
	// A new container may have a different mount ID. The worker must still
	// reject a change since the plan in its own mount namespace was built.
	digest := func(o volume.Observation) string {
		t.Helper()
		result, err := installationDigest(f.store, f.b.Node, installJSON(t, f.b), f.signed(t, f.cfg),
			storage.Hash(installCert(f.leaf.Raw)), storage.Hash(installCert(f.issuer.cert.Raw)), o)
		must(t, err)
		return result
	}
	stale := f.plan(t)
	stale.observation.MountID++
	if digest(stale.observation) != approved {
		t.Fatal("namespace-local mount ID entered the portable approval")
	}
	refuse("mount changed during enrollment", stale, approved)
	otherFS, otherType := p.observation, p.observation
	otherFS.FSID[0] ^= 1
	otherType.Filesystem++
	if digest(otherFS) == approved || digest(otherType) == approved {
		t.Fatal("approval omitted stable filesystem identity")
	}
	changed := func(reason string) {
		t.Helper()
		next := f.plan(t)
		if next.Digest() == approved {
			t.Fatal("changed input kept its approval", reason)
		}
		refuse(reason+" after planning", p, approved)
		refuse(reason+" before replanning", next, approved)
	}
	cfg := f.cfg
	cfg.Revision++
	must(t, os.WriteFile(f.policy, f.signed(t, cfg), 0600))
	changed("signed policy")
	must(t, os.WriteFile(f.policy, f.signed(t, f.cfg), 0600))
	must(t, os.WriteFile(f.template, append(installJSON(t, f.b), '\n'), 0600))
	changed("template bytes")
	must(t, os.WriteFile(f.template, installJSON(t, f.b), 0600))

	// A valid reissue preserves both the node ID and its private key.
	leaf := *f.leaf
	leaf.SerialNumber = big.NewInt(99)
	der, err := x509.CreateCertificate(rand.Reader, &leaf, f.issuer.cert, leaf.PublicKey, f.issuer.key)
	must(t, err)
	must(t, os.WriteFile(f.b.CertificateFile, installCert(der), 0600))
	changed("reissued certificate")
	must(t, os.WriteFile(f.b.CertificateFile, installCert(f.leaf.Raw), 0600))
	roots := installCert(f.issuer.cert.Raw)
	must(t, os.WriteFile(f.b.CAFile, append(roots, installCert(ca(t).cert.Raw)...), 0600))
	changed("expanded CA bundle")
	must(t, os.WriteFile(f.b.CAFile, roots, 0600))
	if f.plan(t).Digest() != approved {
		t.Fatal("restored inputs did not reproduce original digest")
	}

	// Keep the original root alive so that its inode cannot be reused.
	must(t, os.Rename(f.store, f.store+"-held"))
	must(t, os.Mkdir(f.store, 0700))
	changed("new inode at approved path")
	p = f.plan(t)
	must(t, os.WriteFile(filepath.Join(f.store, "existing"), []byte("keep"), 0600))
	refuse("store populated after approval", p, p.Digest())
	f.reject(t, "nonempty store", func() error {
		_, err := PlanBootstrap(t.Context(), f.store, f.template, f.policy, f.b.Node)
		return err
	})
}

func TestBootstrapActivationPreservesEnrolledState(t *testing.T) {
	f := newInstallFixture(t)
	ctx := t.Context()
	previous := f.plan(t)
	approved := previous.Digest()
	p := f.plan(t)
	before, err := volume.Probe(ctx, f.store)
	must(t, err)
	b, err := p.Enroll(ctx, approved)
	must(t, err)
	want := f.b
	want.Volume = b.Volume
	if !bytes.Equal(installJSON(t, b), installJSON(t, want)) || b.Volume.Format != volume.Format ||
		b.Volume.Scope != f.b.Node || b.Volume.Root != f.store || b.Volume.Epoch != 1 ||
		b.Volume.Filesystem != before.Filesystem || b.Volume.FSID != before.FSID || b.Volume.RootInode != before.RootInode {
		t.Fatal("enrollment changed the approved bootstrap or volume identity")
	}
	must(t, b.Volume.Check(ctx, b.Directory, true))
	entries, err := os.ReadDir(f.store)
	must(t, err)
	if len(entries) != 1 || entries[0].Name() != volume.Sentinel {
		t.Fatal("enrollment did not stop at the volume marker")
	}
	rejectDuplicate := func() {
		t.Helper()
		f.reject(t, "duplicate enrollment", func() error {
			_, err := p.Enroll(ctx, approved)
			return err
		})
		f.reject(t, "second installer from the same empty volume", func() error {
			_, err := previous.Enroll(ctx, approved)
			return err
		})
		f.reject(t, "planning an enrolled volume", func() error {
			_, err := PlanBootstrap(ctx, f.store, f.template, f.policy, f.b.Node)
			return err
		})
	}
	rejectDuplicate()
	other := b
	other.Directory = filepath.Join(f.store, "other")
	f.reject(t, "changed runtime", func() error { return p.Activate(ctx, other) })
	cfg := f.cfg
	cfg.Revision++
	must(t, os.WriteFile(f.policy, f.signed(t, cfg), 0600))
	f.reject(t, "changed policy before activation", func() error { return p.Activate(ctx, b) })
	raw := f.signed(t, f.cfg)
	must(t, os.WriteFile(f.policy, raw, 0600))
	must(t, p.Activate(ctx, b))
	must(t, b.Volume.Check(ctx, b.Directory, false))
	rejectDuplicate()
	f.reject(t, "duplicate activation", func() error { return p.Activate(ctx, b) })
	w, closeWorker, err := b.Open(false)
	must(t, err)
	defer closeWorker()
	status, err := w.Status(ctx)
	must(t, err)
	cached, err := w.cache.Raw(ctx)
	must(t, err)
	current, err := w.cache.Verify(cached)
	must(t, err)
	if status.Node != b.Node || current.Node != b.Node || current.Revision != p.Revision() || !bytes.Equal(cached, raw) {
		t.Fatal("activated worker did not retain the approved policy on reopen")
	}
}
