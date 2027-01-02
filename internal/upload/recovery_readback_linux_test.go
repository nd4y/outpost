package upload

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestExternalRecoverReusesVerifiedPayloadAcrossGenerations(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			checkExternalRecoverReusesVerifiedPayload(t, kind)
		})
	}
	if !t.Failed() {
		t.Log("RECOVERY_REUSE_PASS")
	}
}

func checkExternalRecoverReusesVerifiedPayload(t *testing.T, kind string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	f := fixtureBytes(t, 16<<10)
	trust := f.authority.Generation
	var mu sync.Mutex
	var reads map[string]int
	var blocked string
	var mutations int
	server := f.server(t, kind, 0, func(w http.ResponseWriter, r *http.Request, _, key string, _ []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if reads == nil {
			return false
		}
		if r.Method != http.MethodGet {
			mutations++
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		reads[key]++
		if key == blocked {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	})
	backend := f.backend(t, server, 0)
	// Give each Recover call one HTTP attempt per part so an injected failure
	// reaches the caller immediately. A later Recover retries the reception.
	readerProfile := profile(server)
	readerProfile.Attempts = 1
	worker := f.workers[0].ID
	reader, err := storage.New(readerProfile, storage.Credentials{
		Access: worker, Secret: server.Options.Logins[worker].Secret, ExpiresUnix: f.expiresUnix(),
	}, server.Roots)
	must(t, err)
	defer reader.Close()

	secondInput := filepath.Join(f.base, "changing")
	const changedName = "dataset/changing.txt"
	oldData := bytes.Repeat([]byte("original fixture bytes "), 257)
	newData := bytes.Repeat([]byte("modified fixture bytes "), 379)
	must(t, os.WriteFile(secondInput, oldData, 0600))
	oldVersion, err := f.store.Backup(ctx, secondInput, filekit.BackupOptions{Names: []string{changedName}})
	must(t, err)
	must(t, os.WriteFile(secondInput, newData, 0600))
	newVersion, err := f.store.Backup(ctx, secondInput, filekit.BackupOptions{
		File: oldVersion.File, Previous: oldVersion.Version, Names: []string{changedName},
	})
	must(t, err)
	if oldVersion.Version == newVersion.Version {
		t.Fatal("fixture did not create an actual file change")
	}

	type checkpoint struct {
		id    string
		refs  []generation.Object
		parts map[string]bool
	}
	var points [3]checkpoint
	partsByObject := map[string][]string{}
	stageDir := filepath.Join(f.base, "publication-source")
	must(t, os.Mkdir(stageDir, 0700))
	func() {
		source, err := generation.Open(stageDir, trust, true)
		must(t, err)
		defer source.Close()
		parent := ""
		for i, version := range []string{oldVersion.Version, newVersion.Version, newVersion.Version} {
			p := &points[i]
			p.id, err = generation.Seal(ctx, f.store, []string{f.version, version}, source, generation.Catalog{
				Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
				Sequence: uint64(i + 1), SnapshotUnix: int64(i + 1), Parent: parent, Policy: 1, KitFormat: generation.KitFormat,
			}, f.writer)
			must(t, err)
			catalog, err := source.Catalog(ctx, p.id)
			must(t, err)
			p.refs, err = generation.Dependencies(catalog, trust)
			must(t, err)
			p.parts = map[string]bool{}
			for _, ref := range p.refs {
				if partsByObject[ref.ID] == nil {
					data, err := source.ReadObject(ctx, p.id, ref)
					must(t, err)
					must(t, backend.PutBlob(ctx, ref, data))
					blob, err := storage.Describe(ref, data, readerProfile.MaxObjectBytes)
					must(t, err)
					for _, part := range blob.Parts {
						partsByObject[ref.ID] = append(partsByObject[ref.ID], "part-"+part.ID)
					}
				}
				for _, part := range partsByObject[ref.ID] {
					p.parts[part] = true
				}
			}
			must(t, backend.Publish(ctx, catalog, trust))
			parent = p.id
		}
	}()
	must(t, os.RemoveAll(stageDir))
	if !slices.Equal(points[1].refs, points[2].refs) || points[1].id == points[2].id {
		t.Fatal("unchanged generation did not retain the exact closure in a new catalog")
	}
	known := map[string]bool{}
	for _, ref := range points[0].refs {
		known[ref.ID] = true
	}
	var delta []generation.Object
	var shared int
	for _, ref := range points[1].refs {
		if known[ref.ID] {
			shared++
		} else {
			delta = append(delta, ref)
		}
	}
	if shared == 0 || len(delta) < 2 ||
		len(partsByObject[delta[0].ID]) != 1 || len(partsByObject[delta[1].ID]) != 1 {
		t.Fatal("fixture needs reused objects and at least two independently fetched changes")
	}
	firstPart, faultPart := partsByObject[delta[0].ID][0], partsByObject[delta[1].ID][0]

	dst := filepath.Join(f.base, "recovery-replica")
	must(t, os.Mkdir(dst, 0700))
	replica, err := generation.Open(dst, trust, true)
	must(t, err)
	defer func() {
		if replica != nil {
			must(t, replica.Close())
		}
	}()
	writes := server.Snapshot().Writes
	run := func(p checkpoint, fault string) (map[string]int, error) {
		t.Helper()
		mu.Lock()
		reads, blocked, mutations = map[string]int{}, fault, 0
		mu.Unlock()
		err := reader.Recover(ctx, p.id, replica)
		mu.Lock()
		defer mu.Unlock()
		observed, attemptedWrites := reads, mutations
		reads = nil
		if attemptedWrites != 0 || !maps.Equal(writes, server.Snapshot().Writes) {
			t.Fatal("external recovery tried to modify storage")
		}
		if observed["complete-"+p.id] == 0 {
			t.Fatal("recovery skipped the selected generation marker")
		}
		return observed, err
	}
	wantParts := func(observed map[string]int, want map[string]bool) {
		t.Helper()
		allParts := maps.Clone(points[0].parts)
		maps.Copy(allParts, points[1].parts)
		for part := range allParts {
			count := 0
			if want[part] {
				count = 1
			}
			if observed[part] != count {
				t.Fatalf("dependency read count = %d, want %d", observed[part], count)
			}
		}
	}

	observed, err := run(points[0], "")
	must(t, err)
	wantParts(observed, points[0].parts)
	observed, err = run(points[1], faultPart)
	if !errors.Is(err, storage.ErrUnavailable) {
		t.Fatalf("expected the injected read failure, got %v", err)
	}
	wantParts(observed, map[string]bool{firstPart: true, faultPart: true})
	partial, err := replica.Status(ctx)
	must(t, err)
	if partial.LatestComplete != points[0].id || !slices.Equal(partial.Complete, []string{points[0].id}) ||
		!slices.Equal(partial.Receiving, []string{points[1].id}) {
		t.Fatal("interrupted recovery changed the complete head or lost its pending generation")
	}
	saved, err := os.ReadFile(filepath.Join(dst, "objects", delta[0].ID))
	must(t, err)
	if storage.Hash(saved) != delta[0].ID {
		t.Fatal("the already fetched object was not stored intact before interruption")
	}
	must(t, replica.Close())
	replica, err = generation.Open(dst, trust, false)
	must(t, err)
	observed, err = run(points[1], "")
	must(t, err)
	remainder := maps.Clone(points[1].parts)
	for part := range points[0].parts {
		delete(remainder, part)
	}
	delete(remainder, firstPart)
	wantParts(observed, remainder)
	observed, err = run(points[2], "")
	must(t, err)
	wantParts(observed, nil)

	final, err := replica.Status(ctx)
	must(t, err)
	if final.LatestComplete != points[2].id || len(final.Complete) != 3 || len(final.Receiving) != 0 {
		t.Fatal("recovery did not preserve all three complete generations")
	}
	server.HTTP.Close()
	owner, err := f.owner.RecoveryMaterial()
	must(t, err)
	for i, p := range points {
		out := filepath.Join(f.base, "offline-output-"+strconv.Itoa(i))
		got, err := generation.RecoverMaterialized(ctx, dst, p.id, trust, owner, generation.RecoverySelection{}, out)
		must(t, err)
		if !got.CheckpointMatch || got.Generation != p.id || got.Restored.Files != 2 {
			t.Fatal("offline reader did not recover the whole historical generation")
		}
		stable, err := os.ReadFile(filepath.Join(out, "do-not-export-private-name.bin"))
		must(t, err)
		changed, err := os.ReadFile(filepath.Join(out, changedName))
		must(t, err)
		want := newData
		if i == 0 {
			want = oldData
		}
		if !bytes.Equal(stable, f.data) || !bytes.Equal(changed, want) {
			t.Fatal("recovered tree did not match its original generation")
		}
	}
}
