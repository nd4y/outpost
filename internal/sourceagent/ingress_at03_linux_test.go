package sourceagent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
)

const ingressAT03Insertion = 1 << 20

type ingressAT03Version struct {
	generation string
	file       string
	version    string
}

type ingressAT03History struct {
	currentPhase   *atomic.Value
	versions       map[string]ingressAT03Version
	lastGeneration string
	lastObjects    map[string]bool
}

func (h *ingressAT03History) record(t *testing.T, ctx context.Context, f *fixture, phase string, checkpoint capture.Checkpoint, catalog generation.Catalog, descriptors map[string]bool, traffic ingressScaleResult, baselineBytes int64) {
	t.Helper()
	if len(catalog.Kits) != 1 || checkpoint.Sequence != uint64(len(h.versions)+1) || catalog.Sequence != checkpoint.Sequence ||
		catalog.Parent != h.lastGeneration || traffic.Generation != checkpoint.Generation {
		t.Fatal("AT-03 must measure one retained history on the authenticated receiver")
	}
	kit := catalog.Kits[0]
	old, ok := h.versions["base"]
	if ok && (old.file != kit.File || old.generation == checkpoint.Generation) {
		t.Fatal("AT-03 same-domain physical file lost its authenticated lineage")
	}
	h.versions[phase] = ingressAT03Version{generation: checkpoint.Generation, file: kit.File, version: kit.Version}
	expectedBytes := baselineBytes
	if phase == "inserted" {
		expectedBytes += ingressAT03Insertion
	}
	status, err := f.a.StatusWithCaptureMeasurements(ctx)
	must(t, err)
	stats := status.CaptureMeasurements
	if status.Generation != checkpoint.Generation || stats == nil || stats.IncludedEntries != 1 || stats.SourceReadBytes != expectedBytes {
		t.Fatal("AT-03 capture did not measure the exact committed file length", phase, stats)
	}
	objects := make(map[string]bool, len(kit.Objects))
	newReferences := 0
	for _, object := range kit.Objects {
		if !descriptors[object.ID] && !objects[object.ID] {
			objects[object.ID] = true
			if !h.lastObjects[object.ID] {
				newReferences++
			}
		}
	}
	switch phase {
	case "unchanged", "renamed":
		previous := h.versions["patched"]
		if traffic.FilePayloadBytes != 0 || stats.NewPayloadBytes != 0 || newReferences != 0 ||
			len(objects) != len(h.lastObjects) || (phase == "unchanged") != (previous.version == kit.Version) {
			t.Fatal("AT-03 repeat or rename changed payload or version unexpectedly", phase)
		}
	case "scattered", "inserted":
		previous := h.versions["renamed"]
		if phase == "inserted" {
			previous = h.versions["scattered"]
		}
		if traffic.FilePayloadBytes <= 0 || stats.NewPayloadBytes <= 0 || newReferences == 0 || previous.version == kit.Version {
			t.Fatal("AT-03 changed phase has no independently measured new payload", phase)
		}
	}
	h.lastObjects = objects
	h.lastGeneration = checkpoint.Generation
	t.Logf("INGRESS_AT03_CAPTURE phase=%s generation=%s version=%s source-bytes=%d new-source-objects=%d payload-reference-objects=%d new-payload-reference-objects=%d received-file-payload-bytes=%d received-descriptor-bytes=%d received-other-put-body-bytes=%d",
		phase, checkpoint.Generation, kit.Version, stats.SourceReadBytes, stats.NewObjects, len(objects), newReferences, traffic.FilePayloadBytes, traffic.DescriptorBytes, traffic.MetadataBytes)
}

func (h *ingressAT03History) captureChanges(t *testing.T, f *fixture, oracle func(string, string, string, string) []byte, captureOne func(string) capture.Checkpoint) {
	t.Helper()
	original := filepath.Join(f.tree, "private.bin")
	renamed := filepath.Join(f.tree, "renamed.bin")
	before, err := os.Lstat(original)
	must(t, err)
	must(t, os.Rename(original, renamed))
	after, err := os.Lstat(renamed)
	must(t, err)
	if !os.SameFile(before, after) {
		t.Fatal("AT-03 rename replaced the owned file")
	}
	captureOne("renamed")
	t.Logf("INGRESS_AT03_MUTATION phase=scattered oracle=%s", oracle("mutate", renamed, "scattered", ""))
	captureOne("scattered")
	t.Logf("INGRESS_AT03_MUTATION phase=inserted oracle=%s", oracle("mutate", renamed, "inserted", ""))
	captureOne("inserted")
}

func (h *ingressAT03History) exportKits(t *testing.T, ctx context.Context, base string, export func(context.Context, string, string, string) error) {
	t.Helper()
	for _, phase := range []string{"base", "renamed"} {
		point := h.versions[phase]
		h.currentPhase.Store("export-kit-" + phase)
		must(t, export(ctx, point.generation, point.version, filepath.Join(base, "at03-kit-"+phase)))
	}
}

func (h *ingressAT03History) restore(t testing.TB, f *fixture, reader, unpacked string, run func(string, ...string) []byte, oracle func(string, string, string, string) []byte) {
	t.Helper()
	for _, item := range []struct {
		phase, oraclePhase, name, absentName string
		detached                             bool
	}{
		{"base", "base", "private.bin", "renamed.bin", true},
		{"patched", "patched", "private.bin", "renamed.bin", false},
		{"renamed", "patched", "renamed.bin", "private.bin", true},
		{"scattered", "scattered", "renamed.bin", "private.bin", false},
		{"inserted", "inserted", "renamed.bin", "private.bin", false},
	} {
		point := h.versions[item.phase]
		out := filepath.Join(f.base, "at03-restore-"+item.phase)
		key := filepath.Join(unpacked, "recovery-owner.json")
		mode := "replica"
		h.currentPhase.Store("restore-" + item.phase)
		if item.detached {
			mode = "file-kit"
			run(reader, "restore-kit", "--key", key, "--store", filepath.Join(f.base, "at03-kit-"+item.phase), "--version", point.version, "--output", out)
		} else {
			run(reader, "restore-replica", "--key", key, "--trust", filepath.Join(unpacked, "trust.json"), "--store", f.replicaPath, "--generation", point.generation, "--output", out)
		}
		h.currentPhase.Store("verify-" + item.phase)
		if _, err := os.Lstat(filepath.Join(out, item.absentName)); !os.IsNotExist(err) {
			t.Fatal("AT-03 recovery exposed a name from a different version", item.phase, err)
		}
		checked := oracle("verify", filepath.Join(out, item.name), item.oraclePhase, filepath.Join(out, "alias.bin"))
		t.Logf("INGRESS_AT03_RESTORED phase=%s mode=%s generation=%s version=%s oracle=%s", item.phase, mode, point.generation, point.version, checked)
	}
}

// Keep the dry run below out of the retained recovery evidence stream.
type ingressAT03ProgressOnly struct{ testing.TB }

func (ingressAT03ProgressOnly) Logf(string, ...any) {}

func TestIngressAT03RecoveryProgress(t *testing.T) {
	f := &fixture{base: t.TempDir()}
	h := &ingressAT03History{currentPhase: &atomic.Value{}}
	h.currentPhase.Store("capture-inserted")
	var got []string
	observe := func(action string) {
		got = append(got, h.currentPhase.Load().(string)+" "+action)
	}
	h.exportKits(t, t.Context(), f.base, func(_ context.Context, _, _, dest string) error {
		observe(filepath.Base(dest))
		return nil
	})
	h.restore(ingressAT03ProgressOnly{t}, f, "reader", "unpacked", func(_ string, args ...string) []byte {
		observe(args[0] + " " + filepath.Base(args[len(args)-1]))
		return nil
	}, func(op, _, phase, _ string) []byte {
		observe(op + " " + phase)
		return nil
	})
	want := []string{
		"export-kit-base at03-kit-base", "export-kit-renamed at03-kit-renamed",
		"restore-base restore-kit at03-restore-base", "verify-base verify base",
		"restore-patched restore-replica at03-restore-patched", "verify-patched verify patched",
		"restore-renamed restore-kit at03-restore-renamed", "verify-renamed verify patched",
		"restore-scattered restore-replica at03-restore-scattered", "verify-scattered verify scattered",
		"restore-inserted restore-replica at03-restore-inserted", "verify-inserted verify inserted",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("AT-03 recovery observations = %q, want %q", got, want)
	}
}
