package peer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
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
)

type recoveryTestFetch = func(context.Context, generation.Object) ([]byte, error)

func recoveryTestPolicy(f *fixture, from, to *node) Policy {
	p := f.policy(from, to)
	g := p.Peers[to.id]
	g.Push = false
	p.Peers[to.id] = g
	return p
}

func recoveryTestBindings(c *Client, operation, id string) (Binding, Binding) {
	local := c.binding(operation, id, "recover")
	remote := local
	remote.Kind, remote.Peer, remote.Executor = "serve", local.Executor, local.Peer
	return local, remote
}

func checkRecoveryTestPins(t *testing.T, f *fixture, remote Binding, other string, active bool) {
	t.Helper()
	state, err := f.b.replica.Status(t.Context())
	must(t, err)
	want := 0
	if other != "" {
		want++
		if pin := state.Pins[other]; pin.Kind != "restore" || pin.Generation != remote.Generation {
			t.Fatal("unrelated restore pin changed")
		}
	}
	if active {
		want++
		if pin := state.Pins[leasePin(remote)]; pin.Kind != "generation" || pin.Generation != remote.Generation {
			t.Fatal("reader does not hold its own generation lease")
		}
	}
	if len(state.Pins) != want {
		t.Fatal("unexpected recovery lease count", len(state.Pins))
	}
}

func TestPeerRecoveryReadSelectedVersionAndReplay(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	want, err := f.source.Backup(ctx, f.input, filekit.BackupOptions{Names: []string{"chosen.bin"}})
	must(t, err)
	other := filepath.Join(f.base, "unrelated-input")
	payload := make([]byte, 256<<10)
	_, err = rand.Read(payload)
	must(t, err)
	must(t, os.WriteFile(other, payload, 0600))
	skip, err := f.source.Backup(ctx, other, filekit.BackupOptions{Names: []string{"other.bin"}})
	must(t, err)
	id, err := generation.Seal(ctx, f.source, []string{want.Version, skip.Version}, f.b.replica, generation.Catalog{
		Format: generation.Format, Domain: f.trust.Domain, Repository: f.trust.Repository, Epoch: 1,
		Sequence: 1, SnapshotUnix: time.Now().Unix(), Policy: 1, KitFormat: generation.KitFormat,
	}, f.writer)
	must(t, err)
	raw, err := f.b.replica.Catalog(ctx, id)
	must(t, err)
	catalog, err := generation.VerifyCatalog(raw, f.trust)
	must(t, err)
	if len(catalog.Kits) != 2 {
		t.Fatal("expected two independent file versions")
	}
	chosen, excluded := catalog.Kits[0], catalog.Kits[1]
	if chosen.Version != want.Version {
		chosen, excluded = excluded, chosen
	}
	allowed := map[string]int{chosen.Root.ID: chosen.Root.Bytes}
	for _, ref := range chosen.Objects {
		allowed[ref.ID] = ref.Bytes
	}
	if chosen.Version != want.Version || excluded.Version != skip.Version || len(chosen.Objects) == 0 ||
		len(excluded.Objects) == 0 || allowed[excluded.Root.ID] != 0 {
		t.Fatal("invalid selection fixture")
	}
	for _, ref := range excluded.Objects {
		if allowed[ref.ID] != 0 {
			t.Fatal("test needs disjoint payloads")
		}
	}
	must(t, os.Remove(f.input))
	must(t, os.Remove(other))
	op := generation.Hash([]byte("selected recovery"))
	prefix := "/v1/" + f.trust.Domain + "/generations/" + id + "/"
	var leases, catalogs, releases, requests atomic.Int32
	var objectBytes atomic.Int64
	ts := f.endpoint(t, f.b, recoveryTestPolicy(f, f.b, f.a), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 ||
				Identity(r.TLS.PeerCertificates[0]) != f.a.id || r.Header.Get("Outpost-Mode") != "pull" ||
				r.Header.Get("Outpost-Operation") != op || r.Header.Get("Outpost-Repair") != "" ||
				r.Header.Get("Outpost-History") != "" || !strings.HasPrefix(r.URL.Path, prefix) {
				t.Error("recovery escaped the authenticated PULL scope")
			}
			resource := strings.TrimPrefix(r.URL.Path, prefix)
			switch {
			case r.Method == http.MethodPost && resource == "lease":
				leases.Add(1)
			case r.Method == http.MethodDelete && resource == "lease":
				releases.Add(1)
			case r.Method == http.MethodGet && resource == "catalog":
				catalogs.Add(1)
			case r.Method == http.MethodGet && strings.HasPrefix(resource, "objects/"):
				n := allowed[strings.TrimPrefix(resource, "objects/")]
				if n == 0 {
					t.Error("downloaded a reference outside the selected kit")
				}
				objectBytes.Add(int64(n))
			default:
				t.Error("unexpected recovery request")
			}
			next.ServeHTTP(w, r)
		})
	})
	client := f.client(t, f.a, f.b, ts.URL, recoveryTestPolicy(f, f.a, f.b))
	local, remote := recoveryTestBindings(client, op, id)
	otherPin := generation.Hash([]byte("unrelated restore"))
	must(t, f.b.replica.Pin(ctx, otherPin, id, "restore"))
	owner := f.owner
	owner.SigningKey = nil
	var stale recoveryTestFetch
	for i, name := range []string{"first", "reopened"} {
		dest := filepath.Join(f.base, name)
		before := objectBytes.Load()
		result, err := client.ReadForRecovery(ctx, op, id, func(call context.Context, data []byte, fetch recoveryTestFetch) error {
			checkRecoveryTestPins(t, f, remote, otherPin, true)
			if !bytes.Equal(data, raw) {
				t.Fatal("unexpected catalog")
			}
			if stale != nil {
				at := requests.Load()
				if _, err := stale(call, chosen.Root); !errors.Is(err, ErrDenied) || requests.Load() != at {
					t.Fatal("a new lease revived an old callback", err)
				}
			}
			stale = fetch
			receipt, err := generation.RecoverCatalog(call, id, data, f.trust, owner,
				generation.RecoverySelection{Versions: []string{want.Version}}, fetch, dest)
			if err == nil && (!receipt.CheckpointMatch || receipt.Generation != id || receipt.Restored.Files != 1 ||
				receipt.Restored.Bytes != int64(len(f.old))) {
				t.Fatal("wrong selected recovery receipt")
			}
			return err
		})
		must(t, err)
		if result.CleanupPending || result.ObjectBytesReceived <= 0 || result.ObjectBytesReceived != objectBytes.Load()-before ||
			leases.Load() != int32(i+1) || catalogs.Load() != int32(i+1) || releases.Load() != int32(i+1) {
			t.Fatal("unexpected recovery traffic or cleanup", result)
		}
		got, err := os.ReadFile(filepath.Join(dest, "chosen.bin"))
		must(t, err)
		entries, err := os.ReadDir(dest)
		must(t, err)
		if !bytes.Equal(got, f.old) || len(entries) != 1 {
			t.Fatal("restored bytes or selection differ")
		}
		checkRecoveryTestPins(t, f, remote, otherPin, false)
		for journal, binding := range map[*Journal]Binding{f.a.journal: local, f.b.journal: remote} {
			job, err := journal.Read(ctx, binding)
			must(t, err)
			if job.Phase != "RELEASED" || job.LastReceipt != nil || job.Attempt != uint64(i+1) {
				t.Fatal("expected a released read without a replication receipt", job.Phase)
			}
		}
		at := requests.Load()
		if _, err := stale(ctx, chosen.Root); !errors.Is(err, ErrDenied) || requests.Load() != at {
			t.Fatal("used the callback outside its lease", err)
		}
	}
	reader, err := f.a.replica.Status(ctx)
	must(t, err)
	if len(reader.Complete)+len(reader.Receiving)+len(reader.Pins) != 0 {
		t.Fatal("selected read created a local replica or hold")
	}
}

func TestPeerRecoveryReadRejectsUnboundObjectsAndReleasesOnError(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	var objectGets, releases atomic.Int32
	ts := f.endpoint(t, f.b, recoveryTestPolicy(f, f.b, f.a), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/objects/") {
				objectGets.Add(1)
			}
			if r.Method == http.MethodDelete {
				releases.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	})
	c := f.client(t, f.a, f.b, ts.URL, recoveryTestPolicy(f, f.a, f.b))
	for i, failure := range []error{errors.New("reader refused catalog"), context.Canceled} {
		op := generation.Hash([]byte(failure.Error()))
		_, remote := recoveryTestBindings(c, op, id)
		work, cancel := context.WithCancel(ctx)
		result, err := c.ReadForRecovery(work, op, id, func(call context.Context, data []byte, fetch recoveryTestFetch) error {
			checkRecoveryTestPins(t, f, remote, "", true)
			refs, err := generation.Dependencies(data, f.trust)
			must(t, err)
			wrong := refs[0]
			wrong.Bytes++
			for _, ref := range []generation.Object{wrong, {ID: generation.Hash([]byte("absent")), Bytes: 5}} {
				if b, err := fetch(call, ref); !errors.Is(err, ErrDenied) || len(b) != 0 {
					t.Fatal("unbound catalog reference was not denied", err)
				}
			}
			if failure == context.Canceled {
				cancel()
			}
			return failure
		})
		cancel()
		if !errors.Is(err, failure) || result.CleanupPending || result.ObjectBytesReceived != 0 ||
			objectGets.Load() != 0 || releases.Load() != int32(i+1) {
			t.Fatal("callback failure lost, unrelated GET sent, or cleanup skipped", result, err)
		}
		checkRecoveryTestPins(t, f, remote, "", false)
	}
}

func TestPeerRecoveryReadRequiresExplicitPull(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	var requests atomic.Int32
	ts := f.endpoint(t, f.b, recoveryTestPolicy(f, f.b, f.a), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			next.ServeHTTP(w, r)
		})
	})
	unexpected := func(context.Context, []byte, recoveryTestFetch) error {
		t.Fatal("unauthorized recovery reached the consumer")
		return nil
	}
	for _, mode := range []string{"no pull", "push", "history", "repair", "expired", "untrusted reader"} {
		p := recoveryTestPolicy(f, f.a, f.b)
		g := p.Peers[f.b.id]
		switch mode {
		case "no pull":
			g.Pull, g.Push = false, true
		case "push":
			g.Push = true
		case "history":
			g.History = true
		case "repair":
			g.Repair = true
		case "expired":
			g.ExpiresUnix = time.Now().Add(-time.Minute).Unix()
		case "untrusted reader":
			p.Class, p.AllowedClasses = "untrusted", []string{"trusted", "untrusted"}
		}
		p.Peers[f.b.id] = g
		client := f.client(t, f.a, f.b, ts.URL, p)
		op := generation.Hash([]byte(mode))
		if _, err := client.ReadForRecovery(ctx, op, id, unexpected); !errors.Is(err, ErrDenied) {
			t.Fatal(mode, "read authorization", err)
		}
		if err := client.ReleaseRecovery(ctx, op, id); !errors.Is(err, ErrDenied) || requests.Load() != 0 {
			t.Fatal(mode, "release authorization", err)
		}
	}
	// The local reader grant cannot stand in for the holder's permission.
	denied := f.endpoint(t, f.b, f.policy(f.b, f.c), nil)
	client := f.client(t, f.a, f.b, denied.URL, recoveryTestPolicy(f, f.a, f.b))
	op := generation.Hash([]byte("no holder grant"))
	if _, err := client.ReadForRecovery(ctx, op, id, unexpected); !errors.Is(err, ErrDenied) {
		t.Fatal("server without the reader edge accepted a lease", err)
	}
	_, remote := recoveryTestBindings(client, op, id)
	checkRecoveryTestPins(t, f, remote, "", false)
}

type recoveryTestRequests struct {
	posts, gets, deletes atomic.Int32
}

func (counts *recoveryTestRequests) client(t *testing.T, f *fixture, dropFirstPost bool) *Client {
	t.Helper()
	ts := f.endpoint(t, f.b, recoveryTestPolicy(f, f.b, f.a), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPost:
				if counts.posts.Add(1) == 1 && dropFirstPost {
					// The holder never receives this request. Its subsequent
					// unbound DELETE must not synthesize a journal entry.
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			case http.MethodGet:
				counts.gets.Add(1)
			case http.MethodDelete:
				counts.deletes.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	})
	c := f.client(t, f.a, f.b, ts.URL, recoveryTestPolicy(f, f.a, f.b))
	c.limits.Attempts = 1
	return c
}

func TestPeerRecoveryReadRetriesUndeliveredLeasePOST(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	op := generation.Hash([]byte("undelivered recovery lease"))
	var counts recoveryTestRequests
	client := counts.client(t, f, true)
	local, remote := recoveryTestBindings(client, op, id)
	calls := 0
	use := func(call context.Context, data []byte, fetch recoveryTestFetch) error {
		calls++
		checkRecoveryTestPins(t, f, remote, "", true)
		refs, err := generation.Dependencies(data, f.trust)
		must(t, err)
		_, err = fetch(call, refs[0])
		return err
	}
	first, err := client.ReadForRecovery(ctx, op, id, use)
	if !errors.Is(err, ErrUnavailable) || !first.CleanupPending || first.ObjectBytesReceived != 0 ||
		counts.posts.Load() != 1 || counts.deletes.Load() != 1 || counts.gets.Load() != 0 || calls != 0 {
		t.Fatal("unconfirmed POST did not stop before the first GET", first, err)
	}
	pending, err := f.a.journal.Read(ctx, local)
	must(t, err)
	if pending.Phase != "PENDING" || pending.Attempt != 1 || pending.LastReceipt != nil {
		t.Fatal("undelivered POST advanced the local session")
	}
	if _, err := f.b.journal.Read(ctx, remote); !errors.Is(err, ErrUnavailable) {
		t.Fatal("holder has a job for an undelivered POST", err)
	}
	checkRecoveryTestPins(t, f, remote, "", false)
	if _, err := client.ReadForRecovery(ctx, op, generation.Hash([]byte("another generation")), use); !errors.Is(err, ErrConflict) {
		t.Fatal("rebound a pending recovery", err)
	}
	retry, err := client.ReadForRecovery(ctx, op, id, use)
	must(t, err)
	if retry.CleanupPending || retry.ObjectBytesReceived <= 0 || calls != 1 ||
		counts.posts.Load() != 2 || counts.gets.Load() != 2 || counts.deletes.Load() != 2 {
		t.Fatal("explicit retry did not read one catalog and one object", retry)
	}
	a, err := f.a.journal.Read(ctx, local)
	must(t, err)
	b, err := f.b.journal.Read(ctx, remote)
	must(t, err)
	if a.Phase != "RELEASED" || b.Phase != "RELEASED" || a.Attempt != 2 || b.Attempt != 1 {
		t.Fatal("local and remote journals did not retain the exact retry")
	}
	checkRecoveryTestPins(t, f, remote, "", false)
}

func TestPeerRecoveryReadRequiresDurableTransferBeforeGet(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	op := generation.Hash([]byte("recovery transfer write failure"))
	var counts recoveryTestRequests
	client := counts.client(t, f, false)
	local, remote := recoveryTestBindings(client, op, id)
	fault := errors.New("cannot persist confirmed recovery lease")
	writes := 0
	f.a.journal.Admit = func(string, int) (func(bool) error, error) {
		writes++
		if writes == 2 { // PENDING succeeded, TRANSFERRING fails, RELEASED may still commit.
			return nil, fault
		}
		return func(bool) error { return nil }, nil
	}
	result, err := client.ReadForRecovery(ctx, op, id, func(context.Context, []byte, recoveryTestFetch) error {
		t.Fatal("reader ran before TRANSFERRING was durable")
		return nil
	})
	if !errors.Is(err, fault) || result.CleanupPending || result.ObjectBytesReceived != 0 ||
		counts.posts.Load() != 1 || counts.gets.Load() != 0 || counts.deletes.Load() != 1 {
		t.Fatal("journal failure allowed a read or prevented cleanup", result, err)
	}
	for journal, binding := range map[*Journal]Binding{f.a.journal: local, f.b.journal: remote} {
		job, err := journal.Read(ctx, binding)
		must(t, err)
		if job.Phase != "RELEASED" || job.LastReceipt != nil {
			t.Fatal("unread lease was not released")
		}
	}
	checkRecoveryTestPins(t, f, remote, "", false)
}

func TestPeerRecoveryReadLostDeleteRetryOnlyReleasesBoundLease(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	op := generation.Hash([]byte("lost lease response"))
	var requests, deletes atomic.Int32
	ts := f.endpoint(t, f.b, recoveryTestPolicy(f, f.b, f.a), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/lease") && deletes.Add(1) == 1 {
				rec := httptest.NewRecorder()
				next.ServeHTTP(rec, r)
				if rec.Code != http.StatusOK {
					t.Error("holder did not commit the first release")
				}
				w.Header().Set("Content-Length", "2")
				_, _ = w.Write([]byte("{"))
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	p := recoveryTestPolicy(f, f.a, f.b)
	client := f.client(t, f.a, f.b, ts.URL, p)
	client.limits.Attempts = 1
	local, remote := recoveryTestBindings(client, op, id)
	calls := 0
	use := func(call context.Context, raw []byte, fetch recoveryTestFetch) error {
		calls++
		refs, err := generation.Dependencies(raw, f.trust)
		must(t, err)
		_, err = fetch(call, refs[0])
		return err
	}
	result, err := client.ReadForRecovery(ctx, op, id, use)
	must(t, err)
	if !result.CleanupPending || result.ObjectBytesReceived <= 0 || deletes.Load() != 1 {
		t.Fatal("lost DELETE response was credited as a confirmed release", result)
	}
	saved, err := f.b.journal.Read(ctx, remote)
	must(t, err)
	if saved.Phase != "RELEASED" {
		t.Fatal("lost reply did not follow a durable remote release")
	}
	checkRecoveryTestPins(t, f, remote, "", false)
	before := requests.Load()
	client.Close()
	must(t, f.a.journal.Close())
	f.a.journal, err = OpenJournal(filepath.Join(f.a.dir, "journal"), f.a.id, f.trust, false)
	must(t, err)
	client = f.client(t, f.a, f.b, ts.URL, p)
	uncertain, err := f.a.journal.Read(ctx, local)
	must(t, err)
	if uncertain.Phase != "TRANSFERRING" || uncertain.LastReceipt != nil {
		t.Fatal("lost DELETE response did not preserve the confirmed read barrier")
	}
	other := generation.Hash([]byte("not the recovery"))
	if err := client.ReleaseRecovery(ctx, other, id); !errors.Is(err, ErrUnavailable) {
		t.Fatal("release without a journal entry", err)
	}
	if err := client.ReleaseRecovery(ctx, op, other); !errors.Is(err, ErrConflict) {
		t.Fatal("changed generation", err)
	}
	if _, err := client.ReadForRecovery(ctx, op, other, use); !errors.Is(err, ErrConflict) {
		t.Fatal("rebound a recovery to another generation", err)
	}
	_, err = f.a.journal.Begin(ctx, client.binding(other, id, "pull"))
	must(t, err)
	if err := client.ReleaseRecovery(ctx, other, id); !errors.Is(err, ErrConflict) {
		t.Fatal("recovery cleanup accepted an ordinary PULL", err)
	}
	if _, err := client.ReadForRecovery(ctx, other, id, use); !errors.Is(err, ErrConflict) {
		t.Fatal("recovery replaced an ordinary PULL", err)
	}
	if pending, err := client.ReadForRecovery(ctx, op, id, use); !errors.Is(err, ErrConflict) || !pending.CleanupPending {
		t.Fatal("read resumed before cleanup was confirmed", pending, err)
	}
	if calls != 1 || requests.Load() != before {
		t.Fatal("unbound or pending read contacted the holder")
	}
	must(t, client.ReleaseRecovery(ctx, op, id))
	must(t, client.ReleaseRecovery(ctx, op, id))
	released, err := f.a.journal.Read(ctx, local)
	must(t, err)
	if released.Phase != "RELEASED" || released.LastReceipt != nil || requests.Load() != before+1 || deletes.Load() != 2 {
		t.Fatal("cleanup replay did more than one DELETE or produced a copy receipt")
	}
}
