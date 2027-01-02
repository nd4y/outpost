package peer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
)

func TestPeerNewerCatalogRequiresUpgradePreservesComplete(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	head, version := f.seal(t, 1, "")
	raw, err := f.b.replica.Catalog(ctx, head)
	must(t, err)
	next, err := generation.VerifyCatalog(raw, f.trust)
	must(t, err)
	next.Format, next.Parent, next.Sequence = "outpost-generation-2", head, 2
	sign := func(c generation.Catalog, key ed25519.PrivateKey) []byte {
		t.Helper()
		c.Signature = nil
		unsigned, err := json.Marshal(c)
		must(t, err)
		c.Signature = ed25519.Sign(key, append([]byte(c.Format+"\x00catalog\x00"), unsigned...))
		signed, err := json.Marshal(c)
		must(t, err)
		return signed
	}
	future := sign(next, f.writer)
	id := generation.Hash(future)
	foreign := next
	foreign.Domain = generation.Hash([]byte("other domain"))

	var offers atomic.Int64
	server := f.endpoint(t, f.a, f.policy(f.a, f.b), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/catalog") {
				offers.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	})
	client := f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	op := generation.Hash([]byte("first accepted push"))
	accepted, err := client.Push(ctx, op, head, f.b.replica)
	must(t, err)
	if accepted.TargetReceipt == nil {
		t.Fatal("baseline generation lacks a receiver receipt")
	}
	journalDir := filepath.Join(f.a.dir, "journal")
	replicaDir := filepath.Join(f.a.dir, "replica")
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		must(t, err)
		return data
	}
	journalPath, indexPath := filepath.Join(journalDir, "jobs.json"), filepath.Join(replicaDir, "state.json")
	savedJournal, savedIndex := read(journalPath), read(indexPath)
	// Offer a future catalog through the authenticated transport. This version
	// cannot create a sender replica containing an unsupported catalog.
	offerOp := generation.Hash([]byte("future offer"))
	offer := func(requested string, data []byte, want error) {
		t.Helper()
		before := offers.Load()
		_, err := client.request(ctx, offerOp, requested, "push", http.MethodPut, "catalog", data, 1024, nil)
		if !errors.Is(err, want) || offers.Load() != before+1 {
			t.Fatal("wrong catalog refusal or retried PUT", err)
		}
	}
	offer(head, future, ErrProtocol)
	for _, invalid := range [][]byte{sign(next, f.maintenance), sign(foreign, f.writer)} {
		offer(generation.Hash(invalid), invalid, ErrProtocol)
	}
	offer(id, future, generation.ErrUpgradeRequired)
	client.Close()
	server.Close()
	if !bytes.Equal(savedJournal, read(journalPath)) || !bytes.Equal(savedIndex, read(indexPath)) {
		t.Fatal("rejected offer changed the receiver journal or replica index")
	}

	// Simulate the future sender's lease and catalog responses only. The real
	// Pull must compare the requested digest before inspecting the new format.
	refusedID := generation.Hash([]byte("remote refusal"))
	var leases, catalogs, unexpected atomic.Int64
	origin := f.endpoint(t, f.b, f.policy(f.b, f.a), func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/lease"):
				leases.Add(1)
				requested := strings.TrimSuffix(r.URL.Path, "/lease")
				requested = requested[strings.LastIndexByte(requested, '/')+1:]
				respond(w, map[string]string{"generation": requested, "state": "PINNED"})
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/catalog"):
				catalogs.Add(1)
				if strings.HasSuffix(r.URL.Path, "/"+refusedID+"/catalog") {
					failCatalog(w, generation.ErrUpgradeRequired)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(future)
			default:
				unexpected.Add(1)
				w.WriteHeader(http.StatusBadRequest)
			}
		})
	})
	reader := f.client(t, f.a, f.b, origin.URL, f.policy(f.a, f.b))
	pull := func(requested string, want error) Binding {
		t.Helper()
		operation := generation.Hash([]byte("pull " + requested))
		result, err := reader.Pull(ctx, operation, requested, f.a.replica)
		if !errors.Is(err, want) || result.TargetReceipt != nil || result.Receipt != (Receipt{}) || result.Counters != (Counters{}) {
			t.Fatal("wrong PULL refusal, receipt or transfer", err)
		}
		return reader.binding(operation, requested, "pull")
	}
	wrongDigest := pull(generation.Hash([]byte("mismatched digest")), ErrProtocol)
	unsupported := pull(id, generation.ErrUpgradeRequired)
	refused := pull(refusedID, generation.ErrUpgradeRequired)
	reader.Close()
	origin.Close()
	if leases.Load() != 3 || catalogs.Load() != 3 || unexpected.Load() != 0 || !bytes.Equal(savedIndex, read(indexPath)) {
		t.Fatal("rejected PULL retried, accessed dependencies or changed admitted state")
	}

	must(t, f.a.replica.Close())
	must(t, f.a.journal.Close())
	replica, err := generation.Open(replicaDir, f.trust, false)
	must(t, err)
	f.a.replica = replica
	journal, err := OpenJournal(journalDir, f.a.id, f.trust, false)
	must(t, err)
	f.a.journal = journal
	for _, binding := range []Binding{wrongDigest, unsupported, refused} {
		job, err := journal.Read(ctx, binding)
		must(t, err)
		if job.Attempt != 1 || job.LastReceipt != nil || job.Phase == "COMPLETE" {
			t.Fatal("rejected pull has a durable receipt or more than one attempt")
		}
	}
	first := client.binding(op, head, "push")
	first.Kind, first.Peer, first.Executor = "receive", f.b.id, f.a.id
	job, err := journal.Read(ctx, first)
	must(t, err)
	if job.Phase != "COMPLETE" || job.Attempt != 1 || job.LastReceipt == nil || *job.LastReceipt != *accepted.TargetReceipt {
		t.Fatal("previous receipt changed")
	}
	status, err := replica.Status(ctx)
	must(t, err)
	if status.Conflict != nil || status.HighestSequence != 1 || status.LatestComplete != head ||
		len(status.Complete) != 1 || status.Complete[0] != head || len(status.Receiving) != 0 || len(status.Corrupt) != 0 {
		t.Fatal("unsupported catalog displaced the accepted generation")
	}
	must(t, replica.VerifyComplete(ctx, head))
	restore(t, f, f.a, head, version, f.old)
}

func TestPeerUpgradeStatusRequiresExactCatalogResponse(t *testing.T) {
	const header = "Outpost-Catalog-Status"
	const upgrade = "UPGRADE_REQUIRED"
	w := httptest.NewRecorder()
	failCatalog(w, errors.Join(generation.ErrUpgradeRequired, errors.New("private diagnostic")))
	if values := w.Header().Values(header); w.Code != 422 || len(values) != 1 || values[0] != upgrade ||
		w.Body.String() != http.StatusText(422)+"\n" {
		t.Fatal("server did not return the exact opaque catalog status")
	}

	f := newFixture(t)
	exact := []string{upgrade}
	tests := []struct {
		name, mode, method, resource string
		status                       int
		values                       []string
		want                         error
	}{
		{"push", "push", http.MethodPut, "catalog", 422, exact, generation.ErrUpgradeRequired},
		{"pull", "pull", http.MethodGet, "catalog", 422, exact, generation.ErrUpgradeRequired},
		{"absent", "push", http.MethodPut, "catalog", 422, nil, ErrProtocol},
		{"other", "pull", http.MethodGet, "catalog", 422, []string{"INVALID"}, ErrProtocol},
		{"case", "push", http.MethodPut, "catalog", 422, []string{"upgrade_required"}, ErrProtocol},
		{"duplicate", "pull", http.MethodGet, "catalog", 422, []string{upgrade, upgrade}, ErrProtocol},
		{"combined", "push", http.MethodPut, "catalog", 422, []string{upgrade + ", INVALID"}, ErrProtocol},
		{"wrong status", "pull", http.MethodGet, "catalog", 400, exact, ErrProtocol},
		{"lease", "pull", http.MethodPost, "lease", 422, exact, ErrProtocol},
		{"object", "pull", http.MethodGet, "objects/" + generation.Hash([]byte("object")), 422, exact, ErrProtocol},
		{"wrong method", "push", http.MethodPost, "catalog", 422, exact, ErrProtocol},
	}
	byOperation := make(map[string]int)
	for i, tc := range tests {
		byOperation[generation.Hash([]byte(tc.name))] = i
	}
	var calls atomic.Int64
	server := f.endpoint(t, f.a, f.policy(f.a, f.b), func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			i, ok := byOperation[r.Header.Get("Outpost-Operation")]
			if !ok {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			tc := tests[i]
			for _, value := range tc.values {
				w.Header().Add(header, value)
			}
			w.WriteHeader(tc.status)
		})
	})
	c := f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	for _, tc := range tests {
		before := calls.Load()
		_, err := c.request(t.Context(), generation.Hash([]byte(tc.name)), generation.Hash([]byte("requested")),
			tc.mode, tc.method, tc.resource, nil, 1024, nil)
		if !errors.Is(err, tc.want) || calls.Load() != before+1 {
			t.Fatal(tc.name, "incorrect catalog status or repeated request", err)
		}
	}
}
