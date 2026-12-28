package generation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
)

// Simulate a newer writer with the same local index layout. The reader under
// test must never admit the new envelope through its own receive APIs.
func nextDiskCatalog(t *testing.T, tr Trust, writer ed25519.PrivateKey, parent string) ([]byte, map[string][]byte) {
	t.Helper()
	raw, objects := synthetic(t, tr, writer, 2, "next writer")
	c, err := VerifyCatalog(raw, tr)
	ok(t, err)
	c.Format, c.Parent, c.Signature = "outpost-generation-2", parent, nil
	unsigned, err := json.Marshal(c)
	ok(t, err)
	return signUpgradeTestBody(writer, c.Format, string(unsigned[:len(unsigned)-1])), objects
}

func indexSecondDiskCatalog(t *testing.T, r *Replica, raw []byte) string {
	t.Helper()
	id := Hash(raw)
	ok(t, r.locked(ctx, func(s *state) error {
		s.Generations[id] = entry{Sequence: 2, Bytes: len(raw), Complete: true}
		s.HighestSequence, s.HighestID, s.Latest = 2, id, id
		s.Revision++
		return r.save(*s)
	}))
	return id
}

func TestDiskCatalogUpgradePreservesHistory(t *testing.T) {
	tr, writer, maintenance := trust(t)
	owner, err := filekit.NewOwner()
	ok(t, err)
	tr.Domain = owner.Domain
	base := temp(t)
	dir := filepath.Join(base, "replica")
	r := openTest(t, dir, tr)
	first, data := synthetic(t, tr, writer, 1, "retained")
	previous, err := r.Receive(ctx, first, fetch(data))
	ok(t, err)
	ok(t, r.Pin(ctx, Hash([]byte("retained pin")), previous, "restore"))
	raw, objects := nextDiskCatalog(t, tr, writer, previous)
	for key, payload := range objects {
		ok(t, r.write("objects/"+key, payload))
	}
	ok(t, r.putCatalog(Hash(raw), raw))
	id := indexSecondDiskCatalog(t, r, raw)
	permission := permit(t, r, maintenance)
	before := publicationFiles(t, dir)
	requireUpgrade := func(err error) {
		t.Helper()
		if err != ErrUpgradeRequired {
			t.Fatalf("expected upgrade without damage or conflict, got %v", err)
		}
	}
	reopened, err := Open(dir, tr, false)
	requireUpgrade(err)
	if reopened != nil {
		t.Fatal("returned a partially opened replica")
	}
	if fresh, err := Open(dir, tr, true); fresh != nil || !errors.Is(err, ErrInvalid) {
		t.Fatal("reinitialized a nonempty replica", err)
	}

	// An already open reader sees another process's committed generation.
	b, err := r.Catalog(ctx, id)
	requireUpgrade(err)
	if len(b) != 0 {
		t.Fatal("returned unsupported catalog bytes")
	}
	requireUpgrade(r.VerifyComplete(ctx, id))
	_, err = r.RepairMissing(ctx, id)
	requireUpgrade(err)
	_, err = r.Recorded(ctx)
	requireUpgrade(err)
	_, node, err := ed25519.GenerateKey(rand.Reader)
	ok(t, err)
	_, err = ReadRecordedDamageAt(ctx, nil, dir, tr, node, id)
	requireUpgrade(err)
	v1, _ := synthetic(t, tr, writer, 2, "other offer")
	requireUpgrade(r.ObserveCatalogPair(ctx, raw, v1))
	requireUpgrade(r.ObserveCatalogPair(ctx, v1, raw))
	removed, err := r.Maintain(ctx, permission)
	requireUpgrade(err)
	if removed != 0 {
		t.Fatal("maintenance deleted objects")
	}
	output := filepath.Join(base, "restore")
	_, err = RecoverMaterialized(ctx, dir, id, tr, owner, RecoverySelection{}, output)
	requireUpgrade(err)
	if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created recovery output", err)
	}
	s, err := r.load()
	ok(t, err)
	if len(s.Damage)+len(s.CatalogDamage) != 0 || s.Generations[id].Damaged || s.Conflict != nil {
		t.Fatal("unexpected damage or conflict")
	}
	b, err = r.Catalog(ctx, previous)
	ok(t, err)
	ok(t, r.VerifyComplete(ctx, previous))
	if !bytes.Equal(b, first) || !reflect.DeepEqual(before, publicationFiles(t, dir)) {
		t.Fatal("history, payload or ledger changed")
	}
}

func TestDiskCatalogUpgradeBeforeDeferredDiagnosis(t *testing.T) {
	tr, writer, _ := trust(t)
	_, node, err := ed25519.GenerateKey(rand.Reader)
	ok(t, err)
	dir := filepath.Join(temp(t), "replica")
	ok(t, os.Mkdir(dir, 0700))
	r, err := OpenWorkerAt(nil, dir, tr, true, node)
	ok(t, err)
	defer r.Close()
	first, data := synthetic(t, tr, writer, 1, "deferred")
	previous, err := r.Receive(ctx, first, fetch(data))
	ok(t, err)
	ok(t, r.EnableIndexCopy(ctx))
	raw, _ := nextDiskCatalog(t, tr, writer, previous)
	id := indexSecondDiskCatalog(t, r, raw)
	// The catalog is missing during Open but becomes available before
	// deferred diagnosis. The signed index and its anchor must not move.
	other, err := OpenWorkerAt(nil, dir, tr, false, node)
	ok(t, err)
	defer other.Close()
	ok(t, r.putCatalog(id, raw))
	before := publicationFiles(t, dir)
	if _, err = other.Status(ctx); err != ErrUpgradeRequired {
		t.Fatal("deferred diagnosis mistook an upgrade for damage", err)
	}
	if reopened, err := OpenWorkerAt(nil, dir, tr, false, node); reopened != nil || err != ErrUpgradeRequired {
		t.Fatal("unexpected signed index reopen", err)
	}
	if !reflect.DeepEqual(before, publicationFiles(t, dir)) {
		t.Fatal("deferred diagnosis changed signed state")
	}
}

func TestDiskCatalogUpgradeBlocksUnindexedGC(t *testing.T) {
	for _, stage := range []string{"new", "replay"} {
		t.Run(stage, func(t *testing.T) {
			tr, writer, maintenance := trust(t)
			dir := filepath.Join(temp(t), "replica")
			r := openTest(t, dir, tr)
			first, data := synthetic(t, tr, writer, 1, "kept")
			previous, err := r.Receive(ctx, first, fetch(data))
			ok(t, err)
			raw, objects := nextDiskCatalog(t, tr, writer, previous)
			for key, payload := range objects {
				ok(t, r.write("objects/"+key, payload))
			}
			permission := permit(t, r, maintenance)
			if stage == "replay" {
				stop := errors.New("after freezing candidates")
				r.Fault = func(point string) error {
					if point == "retirement-durable" {
						return stop
					}
					return nil
				}
				if removed, err := r.Maintain(ctx, permission); removed != 0 || err != stop {
					t.Fatal("expected a pending plan without deletions", removed, err)
				}
				r.Fault = nil
			}
			ok(t, r.putCatalog(Hash(raw), raw))
			before := publicationFiles(t, dir)
			if removed, err := r.Maintain(ctx, permission); removed != 0 || err != ErrUpgradeRequired {
				t.Fatal("GC ignored unindexed newer catalog", removed, err)
			}
			ok(t, r.VerifyComplete(ctx, previous))
			if !reflect.DeepEqual(before, publicationFiles(t, dir)) {
				t.Fatal("changed candidate bytes, plan or ledger")
			}
		})
	}
}

func TestDiskInvalidFutureSignatureStillRecordsDamage(t *testing.T) {
	tr, writer, _ := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tr)
	first, data := synthetic(t, tr, writer, 1, "kept")
	previous, err := r.Receive(ctx, first, fetch(data))
	ok(t, err)
	raw, _ := nextDiskCatalog(t, tr, writer, previous)
	var c Catalog
	ok(t, json.Unmarshal(raw, &c))
	c.Signature[0] ^= 1
	raw, err = json.Marshal(c)
	ok(t, err)
	ok(t, r.putCatalog(Hash(raw), raw))
	id := indexSecondDiskCatalog(t, r, raw)
	if _, err := r.Catalog(ctx, id); !errors.Is(err, ErrCatalogUnavailable) || errors.Is(err, ErrUpgradeRequired) {
		t.Fatal("invalid signature treated as trusted newer format", err)
	}
	s, err := r.load()
	ok(t, err)
	if !s.Generations[id].Damaged || s.CatalogDamage[id].Object.ID != id || s.Latest != previous {
		t.Fatal("genuine catalog damage was not isolated")
	}
	ok(t, r.VerifyComplete(ctx, previous))
}
