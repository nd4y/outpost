package sourceagent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
)

// LoadVersionContext authenticates the envelope before requesting its parts.
// Even a subsequent attempt to read a payload pack through this store must fail.
type ingressDescriptorParts struct {
	parts map[filekit.Object]bool
	read  filekit.ObjectReader
}

func (b ingressDescriptorParts) Read(ctx context.Context, ref filekit.Object) ([]byte, error) {
	if !b.parts[ref] {
		return nil, filekit.ErrInvalid
	}
	return b.read(ctx, ref)
}

func (ingressDescriptorParts) Write(context.Context, filekit.Object, []byte) (bool, error) {
	return false, filekit.ErrRemoteMaintenance
}

func (ingressDescriptorParts) Check(context.Context, filekit.Object) error {
	return filekit.ErrRemoteMaintenance
}

// ingressReadDescriptor is a metadata-only observation of one signed single-file
// capture. The caller pins generation.Hash(raw) to the observed checkpoint.
// Keep the decrypted descriptor private and report only aggregate block counts.
func ingressReadDescriptor(ctx context.Context, parent string, owner filekit.Owner, raw []byte, trust generation.Trust, read filekit.ObjectReader) (catalog generation.Catalog, descriptor filekit.Descriptor, err error) {
	reject := func() (generation.Catalog, filekit.Descriptor, error) {
		return generation.Catalog{}, filekit.Descriptor{}, generation.ErrInvalid
	}
	c, err := generation.VerifyCatalog(raw, trust)
	if err != nil || len(c.Kits) != 1 || c.KitFormat != filekit.Format || c.Domain != owner.Domain || read == nil || ctx.Err() != nil {
		return reject()
	}
	reader, err := owner.RecoveryMaterial()
	if err != nil {
		return reject()
	}
	kit := c.Kits[0]
	root, err := read(ctx, filekit.Object(kit.Root))
	if err != nil || len(root) != kit.Root.Bytes || generation.Hash(root) != kit.Root.ID {
		return reject()
	}
	var envelope filekit.Envelope
	if json.Unmarshal(root, &envelope) != nil || envelope.Format != c.KitFormat || envelope.Domain != c.Domain ||
		envelope.File != kit.File || envelope.Version != kit.Version {
		return reject()
	}
	used := make(map[filekit.Object]bool, len(kit.Objects))
	for _, ref := range kit.Objects {
		used[filekit.Object(ref)] = false
	}
	backend := ingressDescriptorParts{parts: make(map[filekit.Object]bool), read: read}
	for _, part := range envelope.Parts {
		if _, ok := used[part]; !ok {
			return reject()
		}
		backend.parts[part] = true
		used[part] = true
	}

	// Only the signed root needs a local file. Keep all temporary entries
	// below a fresh private child of the caller's held scratch directory.
	dir, err := localfs.OpenRoot(parent)
	if err != nil {
		return reject()
	}
	defer dir.Close()
	name := "ingress-descriptor-" + rand.Text()
	if dir.Mkdir(name, 0700) != nil {
		return reject()
	}
	defer func() {
		if dir.RemoveAll(name) != nil {
			catalog, descriptor, err = reject()
		}
	}()
	store, err := filekit.OpenStreamingStoreAt(dir, name, reader, true, backend)
	if err != nil {
		return reject()
	}
	defer func() {
		if store.Close() != nil {
			catalog, descriptor, err = reject()
		}
	}()
	f, err := localfs.OpenFile(dir, name+"/versions/"+kit.Version+".json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return reject()
	}
	_, err = f.Write(root)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return reject()
	}
	_, d, err := store.LoadVersionContext(ctx, kit.Version)
	if err != nil || d.File != kit.File || d.Domain != c.Domain || d.Format != c.KitFormat || d.Kind != "" || len(d.Blocks) == 0 {
		return reject()
	}
	for _, block := range d.Blocks {
		if _, ok := used[block.Object]; !ok || backend.parts[block.Object] {
			return reject()
		}
		used[block.Object] = true
	}
	for _, referenced := range used {
		if !referenced {
			return reject()
		}
	}
	if ctx.Err() != nil {
		return reject()
	}
	return c, d, nil
}

func TestIngressReadDescriptorVerifiesMetadataWithoutPayload(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	must(t, f.a.Next(ctx))
	must(t, f.a.Run(ctx))
	status, err := f.a.Status(ctx)
	must(t, err)
	raw, err := f.replica.Catalog(ctx, status.Generation)
	must(t, err)
	trust := f.grant.Trust
	c, err := generation.VerifyCatalog(raw, trust)
	must(t, err)
	if len(c.Kits) != 1 || generation.Hash(raw) != status.Generation {
		t.Fatal("expected one committed file")
	}
	root := c.Kits[0].Root
	data, err := f.replica.ReadObject(ctx, status.Generation, root)
	must(t, err)
	var envelope filekit.Envelope
	if json.Unmarshal(data, &envelope) != nil || len(envelope.Parts) != 1 || len(c.Kits[0].Objects) < 2 {
		t.Fatal("fixture requires separate metadata and payload")
	}
	part := envelope.Parts[0]
	owner, err := f.owner.RecoveryMaterial()
	must(t, err)
	parent := t.TempDir()
	for _, mode := range []string{"valid", "missing", "changed", "omitted-payload"} {
		input := raw
		if mode == "omitted-payload" {
			// A valid catalog signature does not establish a complete object list.
			c.Kits[0].Objects = []generation.Object{generation.Object(part)}
			input, err = generation.SignCatalog(c, f.writer)
			must(t, err)
		}
		calls := 0
		read := func(ctx context.Context, ref filekit.Object) ([]byte, error) {
			calls++
			if calls == 1 && ref == filekit.Object(root) {
				return data, nil
			}
			if calls != 2 || ref != part {
				t.Fatal("unexpected object read during descriptor measurement")
			}
			if mode == "missing" {
				return nil, os.ErrNotExist
			}
			buf, e := f.replica.ReadObject(ctx, status.Generation, generation.Object(ref))
			if e == nil && mode == "changed" {
				buf[0] ^= 1
			}
			return buf, e
		}
		got, d, e := ingressReadDescriptor(ctx, parent, owner, input, trust, read)
		if calls != 2 {
			t.Fatal("expected only the signed root and descriptor part", mode)
		}
		if mode == "valid" {
			if e != nil || len(got.Kits) != 1 || got.Kits[0].Version != envelope.Version ||
				d.File != envelope.File || d.Size != 6*65536 || len(d.Blocks) == 0 {
				t.Fatal("valid ingress descriptor could not be measured")
			}
		} else if e == nil || len(got.Kits) != 0 || len(d.Blocks) != 0 {
			t.Fatal("unverified descriptor returned", mode)
		}
		if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
			t.Fatal("temporary metadata remained after measurement", mode)
		}
	}
}
