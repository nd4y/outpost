package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestBootstrapSameEndpointSeparatesNamespaceCredentials(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			checkNamespaceCredentials(t, kind)
		})
	}
}

func checkNamespaceCredentials(t *testing.T, kind string) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	files, objects := teststore.Root(t), teststore.Root(t)
	trust := func(domain string) generation.Trust {
		writer, _ := key(t)
		maintenance, _ := key(t)
		return generation.Trust{Domain: storage.Hash([]byte(domain)), Repository: storage.Hash([]byte("shared-name")),
			Epoch: 1, Writer: writer, Maintenance: maintenance}
	}
	trustA, trustB := trust("first"), trust("second")
	ns := func(g generation.Trust) string { return storage.Hash([]byte(g.Domain + "/" + g.Repository)) }
	login := func(actor string) teststore.Login {
		return teststore.Login{Secret: storage.Hash([]byte("synthetic/" + actor))}
	}
	var rotated atomic.Bool
	first := teststore.New(t, teststore.Options{
		Kind: kind, Directory: objects, Namespace: ns(trustA),
		Logins: map[string]teststore.Login{"first": login("first"), "renewed": login("renewed")},
		Before: func(w http.ResponseWriter, _ *http.Request, actor, _ string, _ []byte) bool {
			if (actor == "renewed") != rotated.Load() {
				w.WriteHeader(http.StatusForbidden)
				return true
			}
			return false
		},
	})
	second := teststore.New(t, teststore.Options{
		Kind: kind, Directory: objects, Namespace: ns(trustB),
		Logins: map[string]teststore.Login{"second": login("second")},
	})

	// Keep the signed host, path and headers intact. Both ACLs protect the
	// same collection, including when both parts have exactly the same hash.
	var requests atomic.Int32
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		for _, target := range []*teststore.Server{first, second} {
			if strings.HasPrefix(r.URL.Path, "/objects/"+target.Options.Namespace+"-") {
				target.HTTP.Config.Handler.ServeHTTP(w, r)
				return
			}
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(front.Close)
	profile := func(target *teststore.Server) storage.Profile {
		p := storage.Profile{Kind: kind, Endpoint: front.URL + "/objects", Namespace: target.Options.Namespace,
			MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 1000, Attempts: 1,
			TimeoutMillis: 3000, CredentialScope: "namespace", NoDelete: true}
		if kind == "s3" {
			p.Region = target.Options.Region
		}
		return p
	}
	a, b := profile(first), profile(second)
	fileA, fileB := filepath.Join(files, "first.json"), filepath.Join(files, "second.json")
	bootstrap := Bootstrap{StorageCAFile: filepath.Join(files, "ca.pem"),
		Credentials:            map[string]string{a.ID(): fileA, b.ID(): fileB},
		ExternalRequestBudgets: []ExternalRequestBudget{{Targets: []string{a.ID(), b.ID()}, Concurrency: 1, RequestsPerSecond: 1000}}}
	must(t, os.WriteFile(bootstrap.StorageCAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw}), 0600))
	save := func(file, actor string, expiry int64) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"access": actor, "secret": login(actor).Secret, "expiresUnix": expiry})
		must(t, err)
		must(t, os.WriteFile(file, raw, 0600))
	}
	expiry := time.Now().Add(time.Minute).Unix()
	save(fileA, "first", expiry)
	save(fileB, "second", expiry)
	resolve, err := bootstrap.storageResolver()
	must(t, err)
	open := func(p storage.Profile) *storage.Backend {
		t.Helper()
		client, err := resolve(ctx, p)
		if err != nil || client == nil || client.Profile() != p {
			t.Fatal("resolver did not preserve the requested namespace profile")
		}
		t.Cleanup(client.Close)
		return client
	}
	left, right := open(a), open(b)
	data := []byte("identical fixture part")
	ref := generation.Object{ID: storage.Hash(data), Bytes: len(data)}
	read := func(client *storage.Backend) {
		t.Helper()
		got, err := client.ReadPart(ctx, ref)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatal("authorized namespace lost the original part")
		}
	}
	if left.PutPart(ctx, ref, data) != nil {
		t.Fatal("first namespace write failed")
	}
	if got, err := right.ReadPart(ctx, ref); !errors.Is(err, storage.ErrNotFound) || got != nil {
		t.Fatal("the second namespace found an unassigned part by its hash")
	}
	if right.PutPart(ctx, ref, data) != nil {
		t.Fatal("second namespace write failed")
	}
	read(left)
	read(right)
	before := requests.Load()
	if _, err := left.Catalog(ctx, ref.ID, trustB); !errors.Is(err, storage.ErrDenied) || requests.Load() != before {
		t.Fatal("foreign catalog scope was not rejected before HTTP")
	}
	refuseLocal := func(want error) {
		t.Helper()
		start := requests.Load()
		if client, err := resolve(ctx, a); client != nil || !errors.Is(err, want) || requests.Load() != start {
			t.Fatal("unusable local credentials were not refused before HTTP")
		}
		read(open(b))
	}
	must(t, os.Remove(fileA))
	refuseLocal(ErrDenied)
	save(fileA, "first", time.Now().Unix()-1)
	refuseLocal(storage.ErrCredentialsExpired)

	// A misplaced but valid credential is denied by the provider. The worker
	// must not switch to the credential's namespace or retry as another actor.
	refuseRemote := func(client *storage.Backend) {
		t.Helper()
		start, firstRequests := requests.Load(), first.Snapshot().Requests
		if got, err := client.ReadPart(ctx, ref); !errors.Is(err, storage.ErrDenied) || errors.Is(err, storage.ErrCredentialsExpired) || got != nil ||
			requests.Load() != start+1 || first.Snapshot().Requests != firstRequests+1 {
			t.Fatal("remote refusal did not stay confined to the first namespace")
		}
		read(right)
	}
	save(fileA, "second", expiry)
	refuseRemote(open(a))
	rotated.Store(true)
	refuseRemote(left)
	save(fileA, "renewed", expiry)
	read(open(a))
	read(open(b))
	for _, target := range []*teststore.Server{first, second} {
		writes := target.Snapshot().Writes
		if len(writes) != 1 || writes["part-"+ref.ID] != 1 {
			t.Fatal("credential changes rewrote or merged namespace objects")
		}
	}
}
