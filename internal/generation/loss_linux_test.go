package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"
	"time"
)

func TestAssessMaterializedLossAcrossDeclaredViews(t *testing.T) {
	trust, writer, _ := trust(t)
	data := map[Object][]byte{}
	object := func(label string) Object {
		raw := []byte(label)
		ref := Object{ID: Hash(raw), Bytes: len(raw)}
		data[ref] = raw
		return ref
	}
	shared := object("ciphertext shared by two versions")
	firstOnly := object("ciphertext for the first version")
	secondOnly := object("ciphertext for the second version")
	one := Kit{File: Hash([]byte("first file")), Version: Hash([]byte("first version")), Root: object("first kit root"), Objects: []Object{shared, firstOnly}}
	two := Kit{File: Hash([]byte("second file")), Version: Hash([]byte("second version")), Root: object("second kit root"), Objects: []Object{shared, secondOnly}}
	three := Kit{File: Hash([]byte("third file")), Version: Hash([]byte("third version")), Root: object("unaffected kit root"), Objects: []Object{object("ciphertext for the unaffected version")}}
	kits := []Kit{one, two, three}
	for _, kit := range kits {
		sort.Slice(kit.Objects, func(i, j int) bool { return kit.Objects[i].ID < kit.Objects[j].ID })
	}
	sort.Slice(kits, func(i, j int) bool { return kits[i].File < kits[j].File })
	catalog, err := SignCatalog(Catalog{
		Format: Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
		Sequence: 1, SnapshotUnix: 1, Policy: 1, KitFormat: KitFormat, Kits: kits,
	}, writer)
	ok(t, err)
	checkpoint := Hash(catalog)
	versions := func(affected ...Kit) []RecordedDamageVersion {
		out := []RecordedDamageVersion{}
		for _, kit := range kits {
			for _, wanted := range affected {
				if kit.Version == wanted.Version {
					out = append(out, RecordedDamageVersion{File: kit.File, Version: kit.Version})
				}
			}
		}
		return out
	}
	viewPair := func(t *testing.T) []LossView {
		t.Helper()
		dir := temp(t)
		views := []LossView{
			{Holder: Hash([]byte("left holder")), Directory: filepath.Join(dir, "private-left")},
			{Holder: Hash([]byte("right holder")), Directory: filepath.Join(dir, "private-right")},
		}
		for _, view := range views {
			ok(t, os.MkdirAll(filepath.Join(view.Directory, "objects"), 0700))
			ok(t, os.Mkdir(filepath.Join(view.Directory, "catalogs"), 0700))
			ok(t, os.WriteFile(filepath.Join(view.Directory, "catalogs", checkpoint), catalog, 0600))
			for ref, raw := range data {
				ok(t, os.WriteFile(filepath.Join(view.Directory, "objects", ref.ID), raw, 0600))
			}
		}
		return views
	}
	locate := func(view LossView, ref Object) string { return filepath.Join(view.Directory, "objects", ref.ID) }
	assess := func(t *testing.T, views []LossView, want string, affected, unknown []RecordedDamageVersion) LossAssessment {
		t.Helper()
		result, err := AssessMaterializedLoss(context.Background(), checkpoint, catalog, trust, views)
		ok(t, err)
		if result.Format != LossAssessmentFormat || result.Scope != "DECLARED_MATERIALIZED_VIEWS" ||
			result.Generation != checkpoint || result.Domain != trust.Domain || result.Repository != trust.Repository ||
			result.Epoch != trust.Epoch || result.State != want || len(result.Views) != len(views) ||
			!slices.Equal(result.Affected, affected) || !slices.Equal(result.UnknownVersions, unknown) {
			t.Fatalf("unexpected loss assessment: %+v", result)
		}
		raw, err := json.Marshal(result)
		ok(t, err)
		if bytes.Contains(raw, []byte("private-left")) || bytes.Contains(raw, []byte("private-right")) ||
			bytes.Contains(raw, []byte("ciphertext")) {
			t.Fatal("loss report exposed a path or contents")
		}
		return result
	}

	t.Run("same-object-absence-and-corruption", func(t *testing.T) {
		views := viewPair(t)
		ok(t, os.Remove(locate(views[0], shared)))
		ok(t, os.WriteFile(locate(views[1], shared), bytes.Repeat([]byte{0xff}, shared.Bytes), 0600))
		got := assess(t, views, "LOSS_CONFIRMED_IN_DECLARED_SCOPE", versions(one, two), nil)
		for _, view := range got.Views {
			if view.State != "CHECKPOINT_ADMITTED" {
				t.Fatal(view)
			}
		}
	})
	t.Run("different-missing-objects-still-survive", func(t *testing.T) {
		views := viewPair(t)
		ok(t, os.Remove(locate(views[0], firstOnly)))
		ok(t, os.Remove(locate(views[1], one.Root)))
		assess(t, views, "ALL_REQUIRED_OBJECTS_FOUND", nil, nil)
	})
	t.Run("empty-and-short-regular-files", func(t *testing.T) {
		views := viewPair(t)
		ok(t, os.WriteFile(locate(views[0], one.Root), nil, 0600))
		ok(t, os.WriteFile(locate(views[1], one.Root), []byte("short"), 0600))
		assess(t, views, "LOSS_CONFIRMED_IN_DECLARED_SCOPE", versions(one), nil)
	})
	t.Run("declared-unavailable-holder", func(t *testing.T) {
		views := viewPair(t)
		ok(t, os.Remove(locate(views[0], shared)))
		views[1].Directory = ""
		got := assess(t, views, "UNKNOWN", nil, versions(one, two))
		if got.Views[1].State != "UNAVAILABLE" {
			t.Fatal(got.Views)
		}
	})
	t.Run("unproven-checkpoint-and-objects-root", func(t *testing.T) {
		views := viewPair(t)
		ok(t, os.Remove(locate(views[0], firstOnly)))
		wrongCatalog := filepath.Join(views[1].Directory, "catalogs", checkpoint)
		ok(t, os.WriteFile(wrongCatalog, []byte("foreign catalog"), 0600))
		assess(t, views, "UNKNOWN", nil, versions(one))
		ok(t, os.WriteFile(wrongCatalog, catalog, 0600))
		objects := filepath.Join(views[1].Directory, "objects")
		ok(t, os.Rename(objects, objects+"-previous"))
		ok(t, os.Symlink(objects+"-previous", objects))
		got := assess(t, views, "UNKNOWN", nil, versions(one))
		if got.Views[1].State != "UNAVAILABLE" {
			t.Fatal(got.Views)
		}
	})
	t.Run("unsafe-object-path-is-unknown", func(t *testing.T) {
		views := viewPair(t)
		ok(t, os.Remove(locate(views[0], firstOnly)))
		ok(t, os.Remove(locate(views[1], firstOnly)))
		ok(t, os.Symlink("missing-object-symlink", locate(views[1], firstOnly)))
		assess(t, views, "UNKNOWN", nil, versions(one))
	})
	t.Run("oversized-object-is-unknown", func(t *testing.T) {
		views := viewPair(t)
		ok(t, os.Remove(locate(views[0], firstOnly)))
		ok(t, os.Truncate(locate(views[1], firstOnly), MaxObject+1))
		assess(t, views, "UNKNOWN", nil, versions(one))
	})
	t.Run("directory-identity-change-refuses-stamp", func(t *testing.T) {
		views := viewPair(t)
		held, err := openLossView(views[0].Directory, checkpoint, catalog)
		ok(t, err)
		defer held.close()
		if !held.current(views[0].Directory, checkpoint, catalog) {
			t.Fatal("untouched materialized view failed repeated admission")
		}
		objects := filepath.Join(views[0].Directory, "objects")
		ok(t, os.Rename(objects, objects+"-previous"))
		ok(t, os.Mkdir(objects, 0700))
		if held.current(views[0].Directory, checkpoint, catalog) {
			t.Fatal("substituted objects directory remained admitted")
		}
	})
	t.Run("in-place-repair-invalidates-negative-evidence", func(t *testing.T) {
		views := viewPair(t)
		path := locate(views[0], firstOnly)
		ok(t, os.WriteFile(path, bytes.Repeat([]byte{0xff}, firstOnly.Bytes), 0600))
		ok(t, os.Remove(locate(views[1], firstOnly)))
		held, err := openLossView(views[0].Directory, checkpoint, catalog)
		ok(t, err)
		defer held.close()
		ctx := context.Background()
		probe, stamp := probeLossObject(ctx, held.objects, firstOnly, make([]byte, 64<<10))
		held.probes = []lossProbe{probe}
		held.damaged = map[int]catalogStamp{0: stamp}
		if probe != lossDamaged || !held.confirmsNegative(0, firstOnly.ID) {
			t.Fatal("initial corruption did not produce a stable negative")
		}
		ok(t, os.WriteFile(path, data[firstOnly], 0600))
		changed := time.Unix(stamp.Mtime.Sec+2, int64(stamp.Mtime.Nsec))
		ok(t, os.Chtimes(path, changed, changed))
		if !held.currentDirectories(views[0].Directory) {
			t.Fatal("in-place repair unexpectedly changed a directory stamp")
		}
		if held.confirmsNegative(0, firstOnly.ID) {
			t.Fatal("final stamp pass accepted an object repaired after its first read")
		}
		assess(t, views, "ALL_REQUIRED_OBJECTS_FOUND", nil, nil)
	})
	t.Run("invalid-scope-and-cancellation", func(t *testing.T) {
		views := viewPair(t)
		duplicatePath := []LossView{views[0], {Holder: views[1].Holder, Directory: views[0].Directory}}
		duplicateHolder := []LossView{views[0], {Holder: views[0].Holder, Directory: views[1].Directory}}
		for _, invalid := range [][]LossView{nil, make([]LossView, MaxLossViews+1), duplicatePath, duplicateHolder} {
			result, err := AssessMaterializedLoss(context.Background(), checkpoint, catalog, trust, invalid)
			if !errors.Is(err, ErrInvalid) || result.Format != "" {
				t.Fatal("invalid loss scope produced a report", result, err)
			}
		}
		result, err := AssessMaterializedLoss(context.Background(), Hash([]byte("wrong checkpoint")), catalog, trust, views)
		if !errors.Is(err, ErrInvalid) || result.Format != "" {
			t.Fatal("wrong checkpoint produced a report", result, err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		result, err = AssessMaterializedLoss(ctx, checkpoint, catalog, trust, views)
		if !errors.Is(err, context.Canceled) || result.Format != "" {
			t.Fatal("cancellation produced a report", result, err)
		}
	})
}
