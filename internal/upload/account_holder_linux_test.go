package upload

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/teststore"
)

// C is the same local-only identity and directory in both rounds. It receives
// closed catalogs directly from A in this fixture, without an external login.
type restrictedCloudHolder struct {
	dir      string
	key      ed25519.PrivateKey
	versions []string
}

func (c *restrictedCloudHolder) check(t *testing.T, f *fixture, s *teststore.Server, raw []byte) {
	t.Helper()
	before := s.Snapshot()
	if c.dir == "" {
		c.dir = teststore.Root(t)
		_, key, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		c.key = key
	}
	holder := Identity(c.key.Public().(ed25519.PublicKey))
	if _, ok := s.Options.Logins[holder]; holder == "" || ok {
		t.Fatal("restricted holder needs a distinct identity without a login")
	}
	for _, worker := range f.workers {
		if holder == worker.ID {
			t.Fatal("restricted holder is an upload worker")
		}
	}
	var parent string
	if n := len(c.versions); n > 0 {
		parent = c.versions[n-1]
	}
	if f.id != parent {
		ctx := t.Context()
		a := f.replicas[0]
		catalog, err := a.Catalog(ctx, f.id)
		must(t, err)
		verified, err := generation.VerifyCatalog(catalog, f.authority.Generation)
		must(t, err)
		if verified.Parent != parent {
			t.Fatal("unexpected predecessor on holder A")
		}
		receiver, err := generation.OpenWorkerAt(nil, c.dir, f.authority.Generation, parent == "", c.key)
		must(t, err)
		got, err := receiver.Receive(ctx, catalog, func(ref generation.Object) ([]byte, error) {
			return a.ReadObject(ctx, f.id, ref)
		})
		must(t, receiver.Close())
		must(t, err)
		if got != f.id {
			t.Fatal("restricted holder received the wrong generation")
		}
		c.versions = append(c.versions, f.id)
	}
	ids := slices.Clone(c.versions)
	replica, err := generation.OpenWorkerAt(nil, c.dir, f.authority.Generation, false, c.key)
	must(t, err)
	defer func() { must(t, replica.Close()) }()
	status, err := replica.Status(t.Context())
	must(t, err)
	slices.Sort(ids)
	if status.LatestComplete != f.id || !slices.Equal(status.Complete, ids) ||
		status.Conflict != nil || len(status.Receiving)+len(status.Corrupt) != 0 {
		t.Fatal("restricted holder lost complete history on reopen")
	}
	for _, id := range ids {
		must(t, replica.VerifyComplete(t.Context(), id))
	}

	plan, err := Verify(raw, f.authority)
	must(t, err)
	if plan.Generation != f.id || plan.Profile.Endpoint != s.Endpoint() ||
		plan.Profile.Kind != s.Options.Kind || plan.Profile.Namespace != s.Options.Namespace {
		t.Fatal("restricted holder checked against the wrong generation or account")
	}
	for _, worker := range plan.Workers {
		if worker.ID == holder {
			t.Fatal("signed plan admits the restricted holder")
		}
	}
	journalDir := teststore.Root(t)
	journal, err := Open(journalDir, raw, holder, f.authority, true)
	if journal != nil {
		journal.Close()
		t.Fatal("restricted holder opened an upload journal")
	}
	if !errors.Is(err, ErrDenied) {
		t.Fatal("restricted holder did not receive an admission refusal")
	}
	entries, err := os.ReadDir(journalDir)
	must(t, err)
	after := s.Snapshot()
	if len(entries) != 0 || after.Requests != before.Requests ||
		len(after.Events) != len(before.Events) || !maps.Equal(after.Writes, before.Writes) {
		t.Fatal("restricted holder changed the journal or contacted the account")
	}

}
