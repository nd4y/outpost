package sourceagent

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestIngressBlockHistoryFollowsSixGenerations(t *testing.T) {
	const size = 2 << 20
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("block history fixture failed (%T)", err)
		}
	}
	data := make([]byte, size)
	_, err := rand.Read(data)
	check(err)
	f := newFixtureWithOptions(t, 1800, nil, nil, fixtureOptions{
		InitialSource: func(t *testing.T, tree string) {
			path := filepath.Join(tree, "private.bin")
			check(os.WriteFile(path, data, 0600))
			check(os.Link(path, filepath.Join(tree, "alias.bin")))
		},
	})
	selection := ingressBlockSelection{Format: "outpost-at03-blocks-1", SourceBytes: size}
	path := filepath.Join(f.tree, "private.bin")
	var previous, file string
	for i, phase := range []string{"base", "patched", "unchanged", "renamed", "scattered", "inserted"} {
		switch phase {
		case "patched":
			data[size/2] ^= 0xff
			check(os.WriteFile(path, data, 0600))
		case "renamed":
			next := filepath.Join(f.tree, "renamed.bin")
			check(os.Rename(path, next))
			path = next
		case "scattered":
			for _, pos := range []int{723, size / 3, size - 43} {
				data[pos] ^= 0xff
			}
			check(os.WriteFile(path, data, 0600))
		case "inserted":
			insert := make([]byte, ingressAT03Insertion)
			_, err := rand.Read(insert)
			check(err)
			data = slices.Insert(data, size/2, insert...)
			check(os.WriteFile(path, data, 0600))
		}
		// Read through the other name independently of the mutable source buffer.
		observed, err := os.ReadFile(filepath.Join(f.tree, "alias.bin"))
		check(err)
		if !slices.Equal(observed, data) {
			t.Fatal("source mutation did not reach the hard link")
		}
		check(f.a.Next(ctx))
		check(f.a.Run(ctx))
		status, err := f.a.Status(ctx)
		check(err)
		if status.Phase != "COMPLETE" {
			t.Fatal("capture did not complete")
		}
		raw, err := f.replica.Catalog(ctx, status.Generation)
		check(err)
		c, err := generation.VerifyCatalog(raw, f.grant.Trust)
		check(err)
		if generation.Hash(raw) != status.Generation || c.Sequence != uint64(i+1) || c.Parent != previous ||
			len(c.Kits) != 1 || (i != 0 && c.Kits[0].File != file) {
			t.Fatal("capture did not extend the same single-file history")
		}
		file, previous = c.Kits[0].File, status.Generation
		selection.Points = append(selection.Points, ingressBlockPoint{
			Phase: phase, Generation: previous, Version: c.Kits[0].Version, SHA256: generation.Hash(observed),
		})
	}

	input, err := filepath.Abs(f.replicaPath)
	check(err)
	parent, err := filepath.Abs(teststore.Root(t))
	check(err)
	reader := filepath.Join(input, "reader")
	check(os.Mkdir(reader, 0700))
	writeJSON := func(path string, value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		check(err)
		check(os.WriteFile(path, raw, 0600))
		return generation.Hash(raw)
	}
	owner, err := f.owner.RecoveryMaterial()
	check(err)
	writeJSON(filepath.Join(reader, "recovery-owner.json"), owner)
	writeJSON(filepath.Join(reader, "trust.json"), f.grant.Trust)
	raw, err := f.a.Checkpoint(ctx)
	check(err)
	check(os.WriteFile(filepath.Join(reader, "checkpoint.json"), raw, 0600))
	selectionPath := filepath.Join(input, "selection.json")
	pin := writeJSON(selectionPath, selection)
	counts, err := ingressMeasureBlocks(ctx, input, parent, pin, true)
	check(err)
	if len(counts) != 6 {
		t.Fatal("missing block measurements")
	}
	var prior ingressBlockCounts
	for i, n := range counts {
		phase := selection.Points[i].Phase
		want := int64(size)
		if phase == "inserted" {
			want += ingressAT03Insertion
		}
		if n.Bytes != want || n.Blocks <= 0 ||
			n.Blocks != n.AddedBlocks+n.ReusedBlocks+n.RepackedBlocks ||
			n.Bytes != n.AddedBytes+n.ReusedBytes+n.RepackedBytes ||
			prior.Blocks != n.RemovedBlocks+n.ReusedBlocks+n.RepackedBlocks ||
			prior.Bytes != n.RemovedBytes+n.ReusedBytes+n.RepackedBytes {
			t.Fatal("block totals do not reconcile", phase)
		}
		if phase == "unchanged" || phase == "renamed" {
			if n != (ingressBlockCounts{Blocks: prior.Blocks, Bytes: prior.Bytes, ReusedBlocks: prior.Blocks, ReusedBytes: prior.Bytes}) {
				t.Fatal("unchanged content did not reuse every block", phase)
			}
		} else if n.AddedBlocks <= 0 || n.AddedBytes <= 0 {
			t.Fatal("new content contributed no new blocks", phase)
		}
		prior = n
	}

	reject := func(digest string) {
		t.Helper()
		if rows, err := ingressMeasureBlocks(ctx, input, parent, digest, true); err == nil || len(rows) != 0 {
			t.Fatal("invalid block selection yielded evidence")
		}
	}
	reject(generation.Hash(raw))
	// Pin each modified selection independently so a stale digest cannot mask
	// a broken association with signed metadata or the phase sequence.
	for _, change := range []func(*ingressBlockSelection){
		func(s *ingressBlockSelection) { s.Points[4].Version = s.Points[0].Version },
		func(s *ingressBlockSelection) { s.Points[4].SHA256 = s.Points[0].SHA256 },
		func(s *ingressBlockSelection) { s.Points[2], s.Points[3] = s.Points[3], s.Points[2] },
		func(s *ingressBlockSelection) { s.Points = s.Points[:5] },
		func(s *ingressBlockSelection) { s.Points[5].SHA256 = generation.Hash([]byte("unrelated data")) },
		func(s *ingressBlockSelection) { s.Points[5].Version = generation.Hash([]byte("another version")) },
		func(s *ingressBlockSelection) { s.Points[5].Generation = generation.Hash([]byte("different history")) },
	} {
		other := selection
		other.Points = slices.Clone(selection.Points)
		change(&other)
		reject(writeJSON(selectionPath, other))
	}
}
