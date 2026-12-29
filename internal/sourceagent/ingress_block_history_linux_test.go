package sourceagent

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

// The verifier receives only the completed history and recovery material.
// The caller fixes the ordered selection from the capture and restore logs.
type ingressBlockSelection struct {
	Format      string              `json:"format"`
	SourceBytes int64               `json:"sourceBytes"`
	Points      []ingressBlockPoint `json:"points"`
}

type ingressBlockPoint struct {
	Phase      string `json:"phase"`
	Generation string `json:"generation"`
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
}

var ingressBlockPhases = [...]string{"base", "patched", "unchanged", "renamed", "scattered", "inserted"}

func ingressBlockFile(dir *os.Root, name string, limit int) ([]byte, error) {
	f, err := localfs.OpenFile(dir, name, os.O_RDONLY, 0)
	if err != nil {
		return nil, generation.ErrInvalid
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > int64(limit) {
		return nil, generation.ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || int64(len(b)) != info.Size() {
		return nil, generation.ErrInvalid
	}
	return b, nil
}

func (s ingressBlockSelection) valid(small bool) bool {
	if s.Format != "outpost-at03-blocks-1" || len(s.Points) != len(ingressBlockPhases) {
		return false
	}
	if small && s.SourceBytes != 2<<20 || !small && s.SourceBytes != 128<<20 && s.SourceBytes != 100<<30 {
		return false
	}
	generations, versions, digests := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, p := range s.Points {
		if p.Phase != ingressBlockPhases[i] || !storage.ID(p.Generation) || !storage.ID(p.Version) || !storage.ID(p.SHA256) || generations[p.Generation] {
			return false
		}
		repeated := p.Phase == "unchanged"
		sameContent := repeated || p.Phase == "renamed"
		if versions[p.Version] != repeated || repeated && p.Version != s.Points[1].Version ||
			digests[p.SHA256] != sameContent || sameContent && p.SHA256 != s.Points[1].SHA256 {
			return false
		}
		generations[p.Generation], versions[p.Version], digests[p.SHA256] = true, true, true
	}
	return true
}

// Allow separate read-only mounts for the input directories. In
// particular, never open a writable replica or ask one to mark damage.
func ingressMeasureBlocks(ctx context.Context, input, parent, selectionSHA256 string, small bool) ([]ingressBlockCounts, error) {
	if !storage.ID(selectionSHA256) || !filepath.IsAbs(input) || filepath.Clean(input) != input || ctx.Err() != nil {
		return nil, generation.ErrInvalid
	}
	root, err := localfs.OpenRoot(input)
	if err != nil {
		return nil, generation.ErrInvalid
	}
	defer root.Close()
	var s ingressBlockSelection
	b, err := ingressBlockFile(root, "selection.json", 4096)
	if err != nil || generation.Hash(b) != selectionSHA256 || storage.Decode(b, &s, 4096) != nil || !s.valid(small) {
		return nil, generation.ErrInvalid
	}

	reader, err := localfs.OpenRoot(filepath.Join(input, "reader"))
	if err != nil {
		return nil, generation.ErrInvalid
	}
	defer reader.Close()
	var trust generation.Trust
	b, err = ingressBlockFile(reader, "trust.json", 4096)
	if err != nil || storage.Decode(b, &trust, 4096) != nil {
		return nil, generation.ErrInvalid
	}
	b, err = ingressBlockFile(reader, "checkpoint.json", 65536)
	if err != nil {
		return nil, generation.ErrInvalid
	}
	last, err := capture.VerifyCheckpoint(b, trust)
	if err != nil || last.Sequence != uint64(len(s.Points)) || last.Generation != s.Points[len(s.Points)-1].Generation {
		return nil, generation.ErrInvalid
	}
	owner, err := filekit.ReadOwner(filepath.Join(input, "reader", "recovery-owner.json"))
	if err != nil || len(owner.SigningKey) != 0 || owner.Domain != trust.Domain {
		return nil, generation.ErrInvalid
	}

	catalogs, err := localfs.OpenRoot(filepath.Join(input, "catalogs"))
	if err != nil {
		return nil, generation.ErrInvalid
	}
	defer catalogs.Close()
	objects, err := localfs.OpenRoot(filepath.Join(input, "objects"))
	if err != nil {
		return nil, generation.ErrInvalid
	}
	defer objects.Close()
	read := func(ctx context.Context, ref filekit.Object) ([]byte, error) {
		if ctx.Err() != nil || !storage.ID(ref.ID) || ref.Bytes <= 0 || ref.Bytes > generation.MaxObject {
			return nil, generation.ErrInvalid
		}
		return ingressBlockFile(objects, ref.ID, ref.Bytes)
	}
	var rows []ingressBlockCounts
	var previous filekit.Descriptor
	var prior generation.Kit
	prevID := ""
	for i, p := range s.Points {
		raw, err := ingressBlockFile(catalogs, p.Generation, generation.MaxCatalog)
		if err != nil || generation.Hash(raw) != p.Generation {
			return nil, generation.ErrInvalid
		}
		c, d, err := ingressReadDescriptor(ctx, parent, owner, raw, trust, read)
		if err != nil || c.Sequence != uint64(i+1) || c.Parent != prevID || len(c.Kits) != 1 {
			return nil, generation.ErrInvalid
		}
		kit := c.Kits[0]
		size := s.SourceBytes
		if p.Phase == "inserted" {
			size += ingressAT03Insertion
		}
		name := "private.bin"
		if i >= 3 {
			name = "renamed.bin"
		}
		if kit.Version != p.Version || i > 0 && kit.File != prior.File || d.Size != size || d.SHA256 != p.SHA256 ||
			len(d.Names) != 2 || !slices.Contains(d.Names, name) || !slices.Contains(d.Names, "alias.bin") {
			return nil, generation.ErrInvalid
		}
		if p.Phase == "unchanged" && (kit.Root != prior.Root || !slices.Equal(kit.Objects, prior.Objects)) {
			return nil, generation.ErrInvalid
		}
		counts := ingressBlockDelta(previous.Blocks, d.Blocks)
		if counts.Bytes != size || counts.Blocks == 0 ||
			counts.Blocks != counts.AddedBlocks+counts.RepackedBlocks+counts.ReusedBlocks ||
			int64(len(previous.Blocks)) != counts.RemovedBlocks+counts.RepackedBlocks+counts.ReusedBlocks ||
			counts.Bytes-counts.AddedBytes != previous.Size-counts.RemovedBytes {
			return nil, generation.ErrInvalid
		}
		if p.Phase == "unchanged" || p.Phase == "renamed" {
			if !slices.Equal(previous.Blocks, d.Blocks) || counts.ReusedBlocks != counts.Blocks {
				return nil, generation.ErrInvalid
			}
		} else if counts.AddedBlocks == 0 {
			return nil, generation.ErrInvalid
		}
		rows = append(rows, counts)
		previous, prior, prevID = d, kit, p.Generation
	}
	if ctx.Err() != nil {
		return nil, generation.ErrInvalid
	}
	return rows, nil
}

func TestIngressAT03RetainedBlockMeasurements(t *testing.T) {
	input := os.Getenv("OUTPOST_AT03_BLOCK_INPUT")
	seal := os.Getenv("OUTPOST_AT03_BLOCK_SELECTION_SHA256")
	if input == "" && seal == "" {
		t.Skip("requires a completed retained AT-03 history")
	}
	if input == "" || seal == "" || os.Getenv("OUTPOST_TEST_ROOT") == "" {
		t.Fatal("missing AT-03 selection or scratch area")
	}
	rows, err := ingressMeasureBlocks(t.Context(), input, teststore.Root(t), seal, false)
	if err != nil || len(rows) != len(ingressBlockPhases) {
		t.Fatal("AT-03 retained history verification failed")
	}
	for i, row := range rows {
		b, err := json.Marshal(row)
		must(t, err)
		t.Logf("INGRESS_AT03_BLOCKS phase=%s counts=%s", ingressBlockPhases[i], b)
	}
	t.Log("INGRESS_AT03_BLOCKS_PASS phases=6")
}
