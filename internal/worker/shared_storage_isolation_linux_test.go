package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/upload"
)

// This exercises domain/repository data-plane isolation. Tenant roles and quotas
// are outside the upload and recovery APIs used here.
func TestSharedEndpointSeparatesFullGenerations(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			checkSharedEndpointFullGenerations(t, kind)
		})
	}
	if !t.Failed() {
		t.Log("SHARED_STORAGE_ISOLATION_PASS protocols=2 domainsPerEndpoint=2 generations=4 restores=4 scope=domain-repository")
	}
}

func checkSharedEndpointFullGenerations(t *testing.T, kind string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	root, objects := teststore.Root(t), teststore.Root(t)
	const name = "same/fixture-private-73821.bin"
	const plaintext = "identical private fixture contents"
	content := bytes.Repeat([]byte(plaintext), 4096)
	input := filepath.Join(root, "identical-input")
	must(t, os.WriteFile(input, content, 0600))
	fileID := storage.Hash([]byte("identical opaque file identity"))
	repository := storage.Hash([]byte("shared repository identity"))
	expires := time.Now().Add(5 * time.Minute).Unix()

	type domain struct {
		label         string
		owner         filekit.Owner
		trust         generation.Trust
		target        *teststore.Server
		profile       storage.Profile
		reader        storage.Credentials
		writer        storage.Credentials
		generation    string
		catalog       []byte
		physicalNames map[string]bool
		plan          upload.Plan
		planID        string
	}
	domains := [2]domain{{label: "left"}, {label: "right"}}
	credential := func(actor string) storage.Credentials {
		return storage.Credentials{Access: actor, Secret: storage.Hash([]byte("test-only/" + actor)), ExpiresUnix: expires}
	}
	var revokeLeftReader atomic.Bool
	for i := range domains {
		d := &domains[i]
		d.reader, d.writer = credential(d.label+"-reader"), credential(d.label+"-writer")
		owner, err := filekit.NewOwner()
		must(t, err)
		d.owner = owner
		maintenance, _ := key(t)
		d.trust = generation.Trust{Domain: owner.Domain, Repository: repository, Epoch: 1, Maintenance: maintenance}
	}

	var providers [2]*teststore.Server
	for i := range domains {
		d := &domains[i]
		namespace := storage.Hash([]byte(d.trust.Domain + "/" + repository))
		reader := d.reader.Access
		d.target = teststore.New(t, teststore.Options{
			Kind: kind, Directory: objects, Namespace: namespace,
			Logins: map[string]teststore.Login{
				d.writer.Access: {Secret: d.writer.Secret},
				d.reader.Access: {Secret: d.reader.Secret},
			},
			Before: func(w http.ResponseWriter, r *http.Request, actor, _ string, _ []byte) bool {
				if actor == reader && (r.Method != http.MethodGet || i == 0 && revokeLeftReader.Load()) {
					w.WriteHeader(http.StatusForbidden)
					return true
				}
				return false
			},
		})
		providers[i] = d.target
	}

	var requests atomic.Int64
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		for _, target := range providers {
			if strings.HasPrefix(r.URL.Path, "/objects/"+target.Options.Namespace+"-") {
				// Dispatch without rewriting the signed S3 path or host.
				target.HTTP.Config.Handler.ServeHTTP(w, r)
				return
			}
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(front.Close)
	roots := x509.NewCertPool()
	roots.AddCert(front.Certificate())
	for i := range domains {
		d := &domains[i]
		namespace := d.target.Options.Namespace
		d.profile = storage.Profile{Kind: kind, Endpoint: front.URL + "/objects", Namespace: namespace,
			MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 1000, Attempts: 1,
			TimeoutMillis: 15000, CredentialScope: "namespace", NoDelete: true}
		if kind == "s3" {
			d.profile.Region = d.target.Options.Region
		}
	}
	connect := func(profile storage.Profile, credentials storage.Credentials) *storage.Backend {
		t.Helper()
		backend, err := storage.New(profile, credentials, roots)
		must(t, err)
		return backend
	}

	publish := func(d, other *domain) {
		t.Helper()
		writer, writerKey := key(t)
		d.trust.Writer = writer
		planner, plannerKey := key(t)
		worker, workerKey := key(t)
		node := upload.Identity(worker)
		sourcePath := filepath.Join(root, d.label+"-source")
		replicaPath := filepath.Join(root, d.label+"-replica")
		journalPath := filepath.Join(root, d.label+"-journal")
		func() {
			source, err := filekit.OpenStore(sourcePath, d.owner, true)
			must(t, err)
			defer source.Close()
			version, err := source.Backup(ctx, input, filekit.BackupOptions{File: fileID, Names: []string{name}})
			must(t, err)
			_, descriptor, err := source.LoadVersionContext(ctx, version.Version)
			must(t, err)
			if descriptor.File != fileID || len(descriptor.Names) != 1 || descriptor.Names[0] != name ||
				descriptor.SHA256 != storage.Hash(content) || descriptor.Domain != d.trust.Domain {
				t.Fatal("fixture changed file identity, name, or contents")
			}
			must(t, os.Mkdir(replicaPath, 0700))
			replica, err := generation.Open(replicaPath, d.trust, true)
			must(t, err)
			defer replica.Close()
			d.generation, err = generation.Seal(ctx, source, []string{version.Version}, replica, generation.Catalog{
				Format: generation.Format, Domain: d.trust.Domain, Repository: repository, Epoch: 1,
				Sequence: 1, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat,
			}, writerKey)
			must(t, err)
			template := upload.Plan{Format: upload.Format, Operation: storage.Hash([]byte("publish/" + d.label)),
				Profile: d.profile, AllowExternal: true, AllowedClasses: []string{"trusted"},
				Workers:     []upload.Worker{{ID: node, Class: "trusted", PublicKey: worker}},
				StartMillis: time.Now().Add(-time.Second).UnixMilli(), ExpiresUnix: expires, SlotMillis: 30000}
			raw, err := upload.Build(ctx, replica, d.generation, template, plannerKey)
			must(t, err)
			authority := upload.Authority{Generation: d.trust, Planner: planner}
			plan, err := upload.Verify(raw, authority)
			must(t, err)
			d.catalog = plan.Catalog
			d.plan, d.planID = plan, storage.Hash(raw)
			catalog, err := storage.Describe(generation.Object{ID: d.generation, Bytes: len(d.catalog)}, d.catalog, d.profile.MaxObjectBytes)
			must(t, err)
			d.physicalNames = map[string]bool{"complete-" + d.generation: true}
			for _, blob := range append(plan.Blobs, catalog) {
				d.physicalNames["blob-"+blob.Object.ID] = true
				for _, part := range blob.Parts {
					d.physicalNames["part-"+part.ID] = true
				}
			}
			must(t, os.Mkdir(journalPath, 0700))
			journal, err := upload.Open(journalPath, raw, node, authority, true)
			must(t, err)
			defer journal.Close()
			backend := connect(d.profile, d.writer)
			defer backend.Close()
			foreign := connect(other.profile, other.writer)
			defer foreign.Close()
			before := requests.Load()
			if _, err := journal.Run(ctx, replica, foreign, workerKey); !errors.Is(err, upload.ErrDenied) || requests.Load() != before {
				t.Fatal("foreign target accepted a signed upload plan or reached the provider")
			}
			result, err := journal.Run(ctx, replica, backend, workerKey)
			must(t, err)
			if result.Receipt.Generation != d.generation || result.Receipt.Target != d.profile.ID() ||
				result.Receipt.Operation != template.Operation || result.Receipt.Executor != node {
				t.Fatal("upload did not bind the exact domains, plans and workers")
			}
		}()
		must(t, os.RemoveAll(sourcePath))
		must(t, os.RemoveAll(replicaPath))
		must(t, os.RemoveAll(journalPath))
		reader, err := d.owner.RecoveryMaterial()
		must(t, err)
		d.owner = reader
	}

	for i := range domains {
		publish(&domains[i], &domains[1-i])
	}
	must(t, os.Remove(input))

	var writes [2]map[string]int
	for i, d := range domains {
		other := domains[1-i]
		writes[i] = d.target.Snapshot().Writes
		bindingName := "plan-" + d.plan.Operation
		binding, err := os.ReadFile(d.target.Path(bindingName))
		must(t, err)
		var fields map[string]string
		if json.Unmarshal(binding, &fields) != nil || !maps.Equal(fields, map[string]string{"plan": d.planID, "operation": d.plan.Operation, "generation": d.generation, "target": d.profile.ID()}) {
			t.Fatal("plan binding differs from the signed scope")
		}
		d.physicalNames[bindingName] = true
		probe := sha256.Sum256([]byte("outpost-storage-probe-1\x00" + d.profile.Namespace))
		probeName := "probe-" + storage.Hash(probe[:])
		probeBytes, err := os.ReadFile(d.target.Path(probeName))
		must(t, err)
		if !bytes.Equal(probeBytes, probe[:]) {
			t.Fatal("probe does not match the namespace")
		}
		d.physicalNames[probeName] = true
		layout, err := os.ReadFile(d.target.Path("layout"))
		must(t, err)
		var spec struct {
			Format       string
			MaxPartBytes int
		}
		if json.Unmarshal(layout, &spec) != nil || spec.Format != storage.BlobFormat || spec.MaxPartBytes != d.profile.MaxObjectBytes || writes[i]["layout"] != 1 {
			t.Fatal("layout does not match the signed fragmentation policy")
		}
		localInfo, err := os.Stat(d.target.Path("layout"))
		must(t, err)
		foreignInfo, err := os.Stat(other.target.Path("layout"))
		must(t, err)
		if !localInfo.Mode().IsRegular() || os.SameFile(localInfo, foreignInfo) {
			t.Fatal("layout object shared between namespaces")
		}
		claims := 0
		for object := range writes[i] {
			if strings.HasPrefix(object, "claim-") && storage.ID(strings.TrimPrefix(object, "claim-")) {
				body, err := os.ReadFile(d.target.Path(object))
				must(t, err)
				must(t, upload.VerifyClaim(body, d.plan, d.planID))
				if upload.VerifyClaim(body, other.plan, other.planID) == nil {
					t.Fatal("claim was valid for another domain")
				}
				d.physicalNames[object] = true
				claims++
			}
		}
		if claims == 0 || len(writes[i]) != len(d.physicalNames)+1 {
			t.Fatalf("unexpected object outside the planned encrypted closure: writes=%d expected=%d claims=%d", len(writes[i]), len(d.physicalNames)+1, claims)
		}
		for object := range d.physicalNames {
			raw, err := os.ReadFile(d.target.Path(object))
			must(t, err)
			for _, marker := range []string{plaintext, name, filepath.Base(name)} {
				if strings.Contains(object, marker) || bytes.Contains(raw, []byte(marker)) {
					t.Fatal("external object exposed private fixture data")
				}
			}
			if other.physicalNames[object] || writes[i][object] != 1 {
				t.Fatal("published generation reused or omitted an object across domains")
			}
			info, err := os.Stat(d.target.Path(object))
			must(t, err)
			if !info.Mode().IsRegular() {
				t.Fatal("external generation object is not a regular file")
			}
			if _, err := os.Lstat(other.target.Path(object)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a generation object appeared under the foreign prefix")
			}
		}
	}

	recover := func(b *storage.Backend, d domain, owner filekit.Owner, output string) error {
		t.Helper()
		raw, err := b.Catalog(ctx, d.generation, d.trust)
		if err != nil {
			return err
		}
		if !bytes.Equal(raw, d.catalog) {
			t.Fatal("external catalog does not match the published generation")
		}
		got, err := generation.RecoverCatalog(ctx, d.generation, raw, d.trust, owner, generation.RecoverySelection{}, b.ReadBlob, output)
		if err != nil {
			return err
		}
		if !got.CheckpointMatch || got.Generation != d.generation || got.Restored.Files != 1 {
			t.Fatal("offline recovery did not verify the full generation")
		}
		data, err := os.ReadFile(filepath.Join(output, name))
		must(t, err)
		if !bytes.Equal(data, content) {
			t.Fatal("offline recovery changed the original bytes")
		}
		return nil
	}
	denied := func(b *storage.Backend, d domain, owner filekit.Owner, suffix string, want error) {
		t.Helper()
		out := filepath.Join(root, d.label+"-"+suffix)
		err := recover(b, d, owner, out)
		if err == nil || want != nil && !errors.Is(err, want) {
			t.Fatalf("%s crossed the domain boundary: %v", suffix, err)
		}
		if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("denied recovery left an output tree")
		}
	}
	var readers [2]*storage.Backend
	for i, d := range domains {
		other := domains[1-i]
		reader := connect(d.profile, d.reader)
		readers[i] = reader
		defer reader.Close()
		start := requests.Load()
		denied(reader, other, other.owner, "foreign-scope", storage.ErrDenied)
		if requests.Load() != start {
			t.Fatal("wrong namespace and trust reached the provider")
		}
		if _, err := reader.Catalog(ctx, other.generation, d.trust); !errors.Is(err, storage.ErrNotFound) {
			t.Fatal("another generation ID bypassed the selected prefix")
		}
		crossed := connect(d.profile, other.reader)
		defer crossed.Close()
		start = requests.Load()
		denied(crossed, d, d.owner, "foreign-credential", storage.ErrDenied)
		if requests.Load() != start+1 {
			t.Fatal("foreign credentials triggered a retry or fallback")
		}
		denied(reader, d, other.owner, "foreign-owner", generation.ErrInvalid)
		foreignKey := d.owner
		foreignKey.Master = other.owner.Master
		denied(reader, d, foreignKey, "foreign-data-key", nil)
	}
	left, right := domains[0], domains[1]
	must(t, recover(readers[0], left, left.owner, filepath.Join(root, "left-restored")))
	revokeLeftReader.Store(true)
	denied(readers[0], left, left.owner, "revoked-credential", storage.ErrDenied)
	must(t, recover(readers[1], right, right.owner, filepath.Join(root, "right-restored")))
	stages, err := filepath.Glob(filepath.Join(root, ".outpost-restore-*"))
	must(t, err)
	if len(stages) != 0 {
		t.Fatal("cross-domain recovery left plaintext staging")
	}
	for i, d := range domains {
		if !maps.Equal(writes[i], d.target.Snapshot().Writes) {
			t.Fatal("readback or cross-domain refusal changed external bytes")
		}
	}
}
