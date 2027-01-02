package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestCLIReplicaSurvivorsAcrossExternalTargets(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			checkCLIReplicaSurvivorsAcrossExternalTargets(t, kind)
		})
	}
	if !t.Failed() {
		t.Log("EXTERNAL_SURVIVORS_PASS protocols=2 localOnly=no-http union=complete missing=unknown corrupt=unknown marker=unknown readOnly=true")
	}
}

const externalLossSelectedPath = "private/renamed"
const externalLossSelectedBytes = "private first payload"

type externalLossFixtureReader struct {
	Target  string `json:"target"`
	Profile string `json:"profile"`
	SHA256  string `json:"sha256"`
}

type externalLossFixtureScope struct {
	Format     string                      `json:"format"`
	Exhaustive bool                        `json:"exhaustive"`
	Catalog    string                      `json:"catalog"`
	Holders    []generation.LossView       `json:"holders"`
	Readers    []externalLossFixtureReader `json:"readers"`
}

type externalLossTestFixture struct {
	root, evidence, id, trustFile     string
	sharedID, sharedPart              string
	selectedVersion, selectedRootPart string
	owner                             filekit.Owner
	trust                             generation.Trust
	profile                           storage.Profile
	cloud, empty                      *teststore.Server
	scope                             externalLossFixtureScope
	second                            externalLossFixtureReader
	readerGET, readerWrites           *atomic.Int64
	versions                          []generation.RecordedDamageVersion
}

func (f externalLossTestFixture) writeJSON(t *testing.T, name string, value any) (string, string) {
	t.Helper()
	raw, err := json.Marshal(value)
	containerMust(t, err)
	path := filepath.Join(f.root, name)
	containerMust(t, writeNew(path, raw))
	return path, storage.Hash(raw)
}

func newExternalLossTestFixture(t *testing.T, ctx context.Context, kind string) externalLossTestFixture {
	t.Helper()
	root := teststore.Root(t)
	must := func(err error) {
		t.Helper()
		containerMust(t, err)
	}
	fixture := externalLossTestFixture{root: root}
	write := func(name string, value any) (string, string) {
		return fixture.writeJSON(t, name, value)
	}

	owner, err := filekit.NewOwner()
	must(err)
	writer, signer := containerKey(t)
	maintenance, _ := containerKey(t)
	trust := generation.Trust{Domain: owner.Domain, Repository: storage.Hash([]byte("external survivor repository")),
		Epoch: 1, Writer: writer, Maintenance: maintenance}
	trustFile, _ := write("trust.json", trust)
	namespace := storage.Hash([]byte(trust.Domain + "/" + trust.Repository))
	const writerName, writerSecret = "survivor-writer", "synthetic-writer-only"
	const readerName, readerSecret = "survivor-reader", "synthetic-reader-only"
	expires := time.Now().Add(5 * time.Minute).Unix()
	credentialFile, _ := write("reader-credentials.json", map[string]any{
		"access": readerName, "secret": readerSecret, "expiresUnix": expires,
	})
	var readerGET, readerWrites atomic.Int64
	target := func(label string) (*teststore.Server, storage.Profile, externalLossFixtureReader) {
		t.Helper()
		server := teststore.New(t, teststore.Options{Kind: kind, Namespace: namespace,
			Logins: map[string]teststore.Login{writerName: {Secret: writerSecret}, readerName: {Secret: readerSecret}},
			Before: func(w http.ResponseWriter, r *http.Request, actor, _ string, _ []byte) bool {
				if actor != readerName {
					return false
				}
				if r.Method == http.MethodGet {
					readerGET.Add(1)
					return false
				}
				readerWrites.Add(1)
				w.WriteHeader(http.StatusForbidden)
				return true
			},
		})
		profile := storage.Profile{Kind: kind, Endpoint: server.Endpoint(), Namespace: namespace, MaxObjectBytes: 64 << 10,
			Concurrency: 1, RequestsPerSecond: 1000, Attempts: 1, TimeoutMillis: 3000, CredentialScope: "namespace", NoDelete: true}
		if kind == "s3" {
			profile.Region = server.Options.Region
		}
		ca := filepath.Join(root, label+"-ca.pem")
		must(writeNew(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.HTTP.Certificate().Raw})))
		path, digest := write(label+"-profile.json", externalRecoveryProfile{Format: externalRecoveryFormat,
			Target: profile.ID(), Profile: profile, CredentialFile: credentialFile, CAFile: ca})
		return server, profile, externalLossFixtureReader{Target: profile.ID(), Profile: path, SHA256: digest}
	}
	cloud, profile, reader := target("first")
	empty, _, second := target("second")

	evidence := filepath.Join(root, "frozen-holder")
	input := filepath.Join(root, "synthetic-input")
	sourcePath := filepath.Join(root, "source")
	must(os.Mkdir(evidence, 0700))
	id, sharedID, sharedPart, otherPart, selectedVersion, selectedRootPart, versions := func() (string, string, string, string, string, string, []generation.RecordedDamageVersion) {
		source, err := filekit.OpenStore(sourcePath, owner, true)
		must(err)
		defer source.Close()
		must(os.WriteFile(input, []byte(externalLossSelectedBytes), 0600))
		first, err := source.Backup(ctx, input, filekit.BackupOptions{Names: []string{"private/original"}})
		must(err)
		renamed, err := source.Backup(ctx, input, filekit.BackupOptions{
			File: first.File, Previous: first.Version, Names: []string{externalLossSelectedPath},
		})
		must(err)
		must(os.WriteFile(input, []byte("private independent payload"), 0600))
		other, err := source.Backup(ctx, input, filekit.BackupOptions{Names: []string{"private/independent"}})
		must(err)
		payload := func(version string) generation.Object {
			t.Helper()
			descriptor, err := source.VerifyVersion(ctx, version)
			must(err)
			if len(descriptor.Blocks) != 1 {
				t.Fatal("expected one payload block")
			}
			return generation.Object(descriptor.Blocks[0].Object)
		}
		shared, independent := payload(first.Version), payload(other.Version)
		if first.File != renamed.File || first.Version == renamed.Version ||
			payload(renamed.Version) != shared || shared.ID == independent.ID {
			t.Fatal("fixture requires two distinct versions sharing one object and one independent object")
		}
		replica, err := generation.Open(evidence, trust, true)
		must(err)
		defer replica.Close()
		id, err := generation.Seal(ctx, source, []string{first.Version, renamed.Version, other.Version}, replica,
			generation.Catalog{Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch,
				Sequence: 1, SnapshotUnix: 1, Policy: 1}, signer)
		must(err)
		catalog, err := replica.Catalog(ctx, id)
		must(err)
		dependencies, err := generation.Dependencies(catalog, trust)
		must(err)
		backend, err := storage.New(profile, storage.Credentials{Access: writerName, Secret: writerSecret, ExpiresUnix: expires}, cloud.Roots)
		must(err)
		defer backend.Close()
		for _, ref := range dependencies {
			body, err := replica.ReadObject(ctx, id, ref)
			must(err)
			must(backend.PutBlob(ctx, ref, body))
		}
		must(backend.Publish(ctx, catalog, trust))
		part := func(ref generation.Object) string {
			t.Helper()
			blob, err := backend.Descriptor(ctx, ref)
			must(err)
			if len(blob.Parts) != 1 {
				t.Fatal("expected one external part for the fixture object")
			}
			return cloud.Path("part-" + blob.Parts[0].ID)
		}
		versions := []generation.RecordedDamageVersion{{File: first.File, Version: first.Version}, {File: renamed.File, Version: renamed.Version}}
		if versions[0].Version > versions[1].Version {
			slices.Reverse(versions)
		}
		checked, err := generation.VerifyCatalog(catalog, trust)
		must(err)
		for _, kit := range checked.Kits {
			if kit.Version == renamed.Version {
				return id, shared.ID, part(shared), part(independent), renamed.Version, part(kit.Root), versions
			}
		}
		t.Fatal("selected version is absent from the published catalog")
		return "", "", "", "", "", "", nil
	}()
	if sharedPart == otherPart || cloud.Snapshot().Writes["complete-"+id] != 1 {
		t.Fatal("fixture did not publish independent parts and the signed catalog marker")
	}
	must(os.RemoveAll(sourcePath))
	must(os.Remove(input))
	must(os.Remove(otherPart))
	holder := storage.Hash([]byte("frozen local holder"))
	fixture.evidence, fixture.id, fixture.trustFile = evidence, id, trustFile
	fixture.sharedID, fixture.sharedPart = sharedID, sharedPart
	fixture.selectedVersion, fixture.selectedRootPart = selectedVersion, selectedRootPart
	fixture.owner, fixture.trust, fixture.profile = owner, trust, profile
	fixture.cloud, fixture.empty, fixture.second = cloud, empty, second
	fixture.readerGET, fixture.readerWrites = &readerGET, &readerWrites
	fixture.versions = versions
	fixture.scope = externalLossFixtureScope{Format: "outpost-external-loss-input-1", Exhaustive: true,
		Catalog: filepath.Join(evidence, "catalogs", id),
		Holders: []generation.LossView{{Holder: holder, Directory: evidence}}, Readers: []externalLossFixtureReader{reader}}
	return fixture
}

func checkCLIReplicaSurvivorsAcrossExternalTargets(t *testing.T, kind string) {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 60*time.Second)
	defer stop()
	f := newExternalLossTestFixture(t, ctx, kind)
	must := func(err error) {
		t.Helper()
		containerMust(t, err)
	}
	write := func(name string, value any) (string, string) {
		return f.writeJSON(t, name, value)
	}
	root, evidence, id, trustFile := f.root, f.evidence, f.id, f.trustFile
	trust, profile := f.trust, f.profile
	cloud, empty, second := f.cloud, f.empty, f.second
	readerGET, readerWrites := f.readerGET, f.readerWrites
	sharedID, sharedPart, versions := f.sharedID, f.sharedPart, f.versions
	scope := f.scope
	holder, reader := scope.Holders[0].Holder, scope.Readers[0]
	wantCloudWrites := cloud.Snapshot().Writes
	wantEmptyWrites := empty.Snapshot().Writes
	command := func(name, cli string) ([]string, string, string) {
		t.Helper()
		path, digest := write(name+"-scope.json", scope)
		report := filepath.Join(root, name+"-report.json")
		return []string{cli, "--input", path, "--sha256", digest, "--trust", trustFile,
			"--generation", id, "--output", report}, report, digest
	}
	assess := func(name, state, remoteState string, unknown []generation.RecordedDamageVersion) {
		t.Helper()
		args, report, digest := command(name, "replica-loss-check-external")
		before := lossEvidenceSnapshot(t, evidence)
		requests := cloud.Snapshot().Requests + empty.Snapshot().Requests
		gets := readerGET.Load()
		value, err := run(ctx, args)
		if state == "UNKNOWN" {
			code, status := failure(err)
			if code != "INCOMPLETE_OR_CORRUPT" || status != 4 {
				t.Fatalf("%s returned %s/%d instead of an indeterminate assessment", name, code, status)
			}
		} else {
			must(err)
		}
		if !maps.Equal(before, lossEvidenceSnapshot(t, evidence)) || readerWrites.Load() != 0 ||
			!maps.Equal(cloud.Snapshot().Writes, wantCloudWrites) || !maps.Equal(empty.Snapshot().Writes, wantEmptyWrites) {
			t.Fatal(name, "assessment changed local or external evidence")
		}
		seen := readerGET.Load() - gets
		if (seen == 0) != (remoteState == "NOT_NEEDED") ||
			int64(cloud.Snapshot().Requests+empty.Snapshot().Requests-requests) != seen {
			t.Fatal(name, "unexpected external read or use of a method other than authenticated GET")
		}
		saved, err := os.ReadFile(report)
		must(err)
		encoded, err := json.Marshal(value)
		must(err)
		if !bytes.Equal(saved, encoded) {
			t.Fatal(name, "saved report differs from the CLI result")
		}
		for _, private := range []string{root, "private/", "private first payload", "synthetic-reader-only", "synthetic-writer-only", profile.Endpoint} {
			if bytes.Contains(saved, []byte(private)) {
				t.Fatal(name, "assessment disclosed private evidence")
			}
		}
		var got struct {
			generation.LossAssessment
			ScopeSHA256 string    `json:"scopeSHA256"`
			ObservedAt  time.Time `json:"observedAt"`
		}
		must(json.Unmarshal(saved, &got))
		remote := generation.LossViewAssessment{Holder: reader.Target, State: remoteState, External: true}
		if state == "ALL_REQUIRED_OBJECTS_FOUND" && remoteState == "CHECKPOINT_ADMITTED" {
			remote.ObjectsRead = 1
		}
		views := []generation.LossViewAssessment{{Holder: holder, State: "CHECKPOINT_ADMITTED"}, remote}
		if len(scope.Readers) == 2 {
			views = append(views, generation.LossViewAssessment{Holder: second.Target, State: "NOT_NEEDED", External: true})
		}
		if got.Format != "outpost-external-loss-assessment-1" || got.Scope != "DECLARED_VIEWS_AND_EXTERNAL_READBACK" ||
			got.Generation != id || got.Domain != trust.Domain || got.Repository != trust.Repository || got.Epoch != trust.Epoch ||
			got.State != state || got.ScopeSHA256 != digest || got.ObservedAt.IsZero() || !slices.Equal(got.Views, views) ||
			len(got.Affected) != 0 || !slices.Equal(got.UnknownVersions, unknown) {
			t.Fatal(name, "assessment misidentified checkpoint admission, survivors, or affected versions")
		}
	}
	reject := func(name, cli string) {
		t.Helper()
		args, report, _ := command(name, cli)
		a, b := cloud.Snapshot().Requests, empty.Snapshot().Requests
		value, err := run(ctx, args)
		if err == nil || value != nil || cloud.Snapshot().Requests != a || empty.Snapshot().Requests != b {
			t.Fatal(name, "invalid scope returned a result or contacted a target")
		}
		if _, err := os.Lstat(report); !errors.Is(err, os.ErrNotExist) {
			t.Fatal(name, "invalid scope wrote a report")
		}
	}

	reject("old-cli", "replica-loss-assess")
	assess("local-only", "ALL_REQUIRED_OBJECTS_FOUND", "NOT_NEEDED", nil)
	must(os.Remove(filepath.Join(evidence, "objects", sharedID)))
	assess("union", "ALL_REQUIRED_OBJECTS_FOUND", "CHECKPOINT_ADMITTED", nil)
	scope.Readers = append(scope.Readers, second)
	assess("union-with-empty-target", "ALL_REQUIRED_OBJECTS_FOUND", "CHECKPOINT_ADMITTED", nil)
	scope.Readers[1].SHA256 = storage.Hash([]byte("not the exact second profile"))
	reject("bad-second-digest", "replica-loss-check-external")
	scope.Readers = scope.Readers[:1]

	original, err := os.ReadFile(sharedPart)
	must(err)
	if len(original) == 0 {
		t.Fatal("fixture shared part is empty")
	}
	must(os.Remove(sharedPart))
	assess("neither-has-shared-part", "UNKNOWN", "CHECKPOINT_ADMITTED", versions)
	broken := bytes.Clone(original)
	broken[0] ^= 1
	must(os.WriteFile(sharedPart, broken, 0600))
	assess("corrupt-shared-part", "UNKNOWN", "CHECKPOINT_ADMITTED", versions)
	must(os.WriteFile(sharedPart, original, 0600))
	must(os.Remove(cloud.Path("complete-" + id)))
	assess("missing-marker", "UNKNOWN", "UNAVAILABLE", versions)
}
