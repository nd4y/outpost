package upload

import (
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
)

// Count the signed input of one materialized holder. Catalogs live separately
// from objects. The source receipt and fresh reads still have to establish
// the plaintext sizes, mutation and actual bytes on disk.
func externalScaleHistory(catalogs [][]byte, source externalScaleInput) (closureBytes uint64, entries uint64, err error) {
	ids := [...]string{source.Base, source.Patched, source.Unchanged}
	if len(catalogs) != len(ids) || ids[0] == ids[1] || ids[0] == ids[2] || ids[1] == ids[2] {
		return 0, 0, generation.ErrInvalid
	}
	sizes := make(map[string]int)
	var previous generation.Kit
	var parent string
	for phase, raw := range catalogs {
		if generation.Hash(raw) != ids[phase] {
			return 0, 0, generation.ErrInvalid
		}
		c, err := generation.VerifyCatalog(raw, source.Trust)
		if err != nil {
			return 0, 0, err
		}
		// The capture intent carries the previous Checkpoint.Generation.
		if c.Sequence != uint64(phase+1) || c.Parent != parent || c.KitFormat != generation.KitFormat || len(c.Kits) != 1 {
			return 0, 0, generation.ErrInvalid
		}
		kit := c.Kits[0]
		if phase > 0 && kit.File != previous.File {
			return 0, 0, generation.ErrInvalid
		}
		if phase == 1 && (kit.Version == previous.Version || kit.Root.ID == previous.Root.ID) {
			return 0, 0, generation.ErrInvalid
		}
		if phase == 2 && (kit.Version != previous.Version || kit.Root != previous.Root || !slices.Equal(kit.Objects, previous.Objects)) {
			return 0, 0, generation.ErrInvalid
		}
		refs, err := generation.Dependencies(raw, source.Trust)
		if err != nil {
			return 0, 0, err
		}
		newDependency := false
		for _, ref := range refs {
			if size, exists := sizes[ref.ID]; exists {
				if size != ref.Bytes {
					return 0, 0, generation.ErrInvalid
				}
				continue
			}
			sizes[ref.ID] = ref.Bytes
			closureBytes += uint64(ref.Bytes)
			if ref.ID != kit.Root.ID {
				newDependency = true
			}
		}
		if phase == 1 && !newDependency {
			return 0, 0, generation.ErrInvalid
		}
		closureBytes += uint64(len(raw))
		previous, parent = kit, ids[phase]
	}
	// Three bounded catalogs and at most 3 * MaxObjects bounded references
	// fit in uint64. Even a catalog referenced as an object must agree in size.
	for i, id := range ids {
		if size, exists := sizes[id]; exists && size != len(catalogs[i]) {
			return 0, 0, generation.ErrInvalid
		}
	}
	return closureBytes, uint64(len(sizes) + len(ids)), nil
}

func TestExternalScaleHistory(t *testing.T) {
	writer, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	maintenance, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	id := func(digit string) string { return strings.Repeat(digit, 64) }
	trust := generation.Trust{Domain: id("d"), Repository: id("e"), Epoch: 1, Writer: writer, Maintenance: maintenance}
	makeHistory := func(change func(*generation.Catalog)) ([][]byte, externalScaleInput) {
		t.Helper()
		source := externalScaleInput{Format: "outpost-external-scale-input-1", SourceBytes: 128 << 20, Trust: trust}
		var catalogs [][]byte
		parent := ""
		for i, checkpoint := range []*string{&source.Base, &source.Patched, &source.Unchanged} {
			kit := generation.Kit{File: id("f"), Version: id("b"), Root: generation.Object{ID: id("4"), Bytes: 4},
				Objects: []generation.Object{{ID: id("1"), Bytes: 1}, {ID: id("5"), Bytes: 5}}}
			if i == 0 {
				kit.Version = id("a")
				kit.Root = generation.Object{ID: id("2"), Bytes: 2}
				kit.Objects[1] = generation.Object{ID: id("3"), Bytes: 3}
			}
			c := generation.Catalog{Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
				Sequence: uint64(i + 1), Parent: parent, SnapshotUnix: 1, Policy: 1, KitFormat: generation.KitFormat, Kits: []generation.Kit{kit}}
			if change != nil {
				change(&c)
			}
			raw, err := generation.SignCatalog(c, key)
			must(t, err)
			catalogs = append(catalogs, raw)
			parent = generation.Hash(raw)
			*checkpoint = parent
		}
		return catalogs, source
	}
	history, source := makeHistory(nil)
	size, entries, err := externalScaleHistory(history, source)
	must(t, err)
	if size != uint64(15+len(history[0])+len(history[1])+len(history[2])) || entries != 8 {
		t.Fatal("expected five distinct objects and three signed catalogs")
	}
	reject := func(raw [][]byte, input externalScaleInput) {
		t.Helper()
		if bytes, count, err := externalScaleHistory(raw, input); err == nil || bytes != 0 || count != 0 {
			t.Fatal("invalid history returned a usable reserve")
		}
	}
	reject(history[:2], source)
	reject([][]byte{history[1], history[0], history[2]}, source)
	duplicate := source
	duplicate.Unchanged = duplicate.Patched
	reject([][]byte{history[0], history[1], history[1]}, duplicate)
	damaged := slices.Clone(history)
	damaged[2] = slices.Clone(history[2])
	damaged[2][len(damaged[2])-6] ^= 1
	changed := source
	changed.Unchanged = generation.Hash(damaged[2])
	reject(damaged, changed)
	// Change both later kits together so an invalid patch (including a
	// conflicting length) cannot be caught solely by the unchanged check.
	for _, change := range []func(*generation.Catalog){
		func(c *generation.Catalog) { c.Parent = id("9") },
		func(c *generation.Catalog) { c.Sequence++ },
		func(c *generation.Catalog) { c.Kits[0].File = id("7") },
		func(c *generation.Catalog) { c.Kits[0].Version = id("a") },
		func(c *generation.Catalog) { c.Kits[0].Root = generation.Object{ID: id("2"), Bytes: 2} },
		func(c *generation.Catalog) { c.Kits[0].Objects[0].Bytes++ },
		func(c *generation.Catalog) { c.Kits[0].Objects[1] = generation.Object{ID: id("3"), Bytes: 3} },
	} {
		reject(makeHistory(func(c *generation.Catalog) {
			if c.Sequence >= 2 {
				change(c)
			}
		}))
	}
	reject(makeHistory(func(c *generation.Catalog) {
		if c.Sequence == 3 {
			c.Kits[0].Objects[1].ID = id("6")
		}
	}))
}
