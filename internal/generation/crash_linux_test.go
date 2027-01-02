package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/statefile"
)

type crashInput struct {
	Trust   Trust
	Raw     []byte
	Objects map[string][]byte
	ID      string
	Permit  []byte
}

func TestReplicaCrashChild(t *testing.T) {
	if os.Getenv("OUTPOST_G2_CHILD") != "1" {
		return
	}
	base := os.Getenv("OUTPOST_G2_ROOT")
	b, e := os.ReadFile(filepath.Join(base, "child.json"))
	ok(t, e)
	var input crashInput
	ok(t, json.Unmarshal(b, &input))
	r, e := Open(filepath.Join(base, "replica"), input.Trust, false)
	ok(t, e)
	defer r.Close()
	point := os.Getenv("OUTPOST_G2_POINT")
	r.Fault = func(name string) error {
		if name == point {
			if _, err := os.Stdout.WriteString("OUTPOST_G2_POINT " + name + "\n"); err != nil {
				return err
			}
			return syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
		return nil
	}
	switch os.Getenv("OUTPOST_G2_ACTION") {
	case "receive":
		_, e = r.Receive(ctx, input.Raw, fetch(input.Objects))
	case "complete":
		e = r.Complete(ctx, input.ID)
	case "window":
		_, e = r.VerifyWindow(ctx, input.ID, Hash([]byte("crash-window")), 2, MaxObject)
	case "repair":
		_, e = r.RepairWindow(ctx, input.ID, Hash([]byte("crash-repair-window")), 2, MaxObject, fetch(input.Objects))
	case "maintain":
		_, e = r.Maintain(ctx, input.Permit)
	default:
		t.Fatal("unknown child action")
	}
	t.Fatalf("SIGKILL boundary not reached: %v", e)
}

func killReplicaAt(t *testing.T, base string, input crashInput, action, point string) {
	t.Helper()
	data, err := json.Marshal(input)
	ok(t, err)
	ok(t, os.WriteFile(filepath.Join(base, "child.json"), data, 0600))
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, os.Args[0], "-test.run=^TestReplicaCrashChild$", "-test.timeout=15s")
	cmd.Env = append(os.Environ(), "OUTPOST_G2_CHILD=1", "OUTPOST_G2_ROOT="+base, "OUTPOST_G2_POINT="+point, "OUTPOST_G2_ACTION="+action)
	log, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if bounded.Err() != nil || !errors.As(err, &exit) {
		t.Fatalf("child did not reach the bounded interruption: %v %s", err, log)
	}
	status, yes := exit.Sys().(syscall.WaitStatus)
	if !yes || !status.Signaled() || status.Signal() != syscall.SIGKILL ||
		!strings.Contains("\n"+string(log), "\nOUTPOST_G2_POINT "+point+"\n") {
		t.Fatalf("expected SIGKILL at %s: %v %s", point, err, log)
	}
}

func TestReplicaSIGKILLBoundaries(t *testing.T) {
	for _, tc := range []struct{ action, point string }{{"receive", "object-durable"}, {"receive", "before-complete"}, {"complete", "state-durable"}, {"maintain", "gc-plan-durable"}, {"maintain", "retirement-authority-durable"}, {"maintain", "retirement-durable"}, {"maintain", "gc-object-removed"}, {"maintain", "gc-result-durable"}, {"window", "verification-batch-durable"}, {"window", "before-complete"}, {"window", "state-durable"}} {
		t.Run(tc.action+"/"+tc.point, func(t *testing.T) {
			base := temp(t)
			trust, key, maintenance := trust(t)
			r := openTest(t, filepath.Join(base, "replica"), trust)
			a, objects := synthetic(t, trust, key, 1, "old")
			old, e := r.Receive(ctx, a, fetch(objects))
			ok(t, e)
			b, newObjects := synthetic(t, trust, key, 2, "new")
			id := Hash(b)
			input := crashInput{Trust: trust, Raw: b, Objects: newObjects, ID: id}
			if tc.action != "receive" {
				_, e = r.Begin(ctx, b)
				ok(t, e)
				for key, data := range newObjects {
					ok(t, r.Put(ctx, id, key, data))
				}
			}
			if tc.action == "maintain" {
				ok(t, r.Complete(ctx, id))
				input.Permit = permit(t, r, maintenance, old)
			}
			ok(t, r.Close())
			killReplicaAt(t, base, input, tc.action, tc.point)
			r, e = Open(filepath.Join(base, "replica"), trust, false)
			ok(t, e)
			defer r.Close()
			state, e := r.Status(ctx)
			ok(t, e)
			if tc.action == "receive" {
				if state.LatestComplete != old {
					t.Fatal("interrupted reception replaced complete root")
				}
				_, e = r.Receive(ctx, b, fetch(newObjects))
				ok(t, e)
			} else if tc.action == "window" {
				if tc.point != "state-durable" && state.LatestComplete != old {
					t.Fatal("window published before durable boundary")
				}
				window := Hash([]byte("crash-window"))
				catalog, e := VerifyCatalog(b, trust)
				ok(t, e)
				dependencies, e := closure(catalog)
				ok(t, e)
				checkpoint, found, e := r.verification(id, window, dependencies)
				ok(t, e)
				if !found || checkpoint.CompletedAt <= 0 {
					t.Fatal("verification checkpoint did not survive SIGKILL")
				}
				// Disk admission can still allow the index write while
				// refusing another copy of the unchanged checkpoint.
				r.Admit = func(name string, _ int) (func(bool) error, error) {
					if strings.HasPrefix(name, "verification/") {
						return nil, statefile.ErrCapacity
					}
					return func(bool) error { return nil }, nil
				}
				result, e := r.VerifyWindow(ctx, id, window, 2, MaxObject)
				ok(t, e)
				if !result.Complete || result.ReadBytes != 0 || result.VerifiedAt != verificationTime(checkpoint) {
					t.Fatal("durable window lost after SIGKILL", result)
				}
			} else if state.LatestComplete != id {
				t.Fatal("durable complete root lost")
			}
			if tc.action == "maintain" {
				_, e = r.Maintain(ctx, input.Permit)
				ok(t, e)
				if _, e = r.BeginHistorical(ctx, a); !errors.Is(e, ErrProtected) {
					t.Fatal("retirement authority lost across SIGKILL", e)
				}
			}
			c, refs, e := getForTest(r, id)
			ok(t, e)
			if c.Sequence != 2 {
				t.Fatal("wrong complete root")
			}
			for _, ref := range refs {
				_, e = r.ReadObject(ctx, id, ref)
				ok(t, e)
			}
			t.Log("SIGKILL confirmed; latest complete closure verified after reopen and retry")
		})
	}
}

func TestReplicaSIGKILLMissingDependencyBlocksPublication(t *testing.T) {
	base := temp(t)
	dir := filepath.Join(base, "replica")
	trust, key, _ := trust(t)
	r := openTest(t, dir, trust)
	first, previous := synthetic(t, trust, key, 1, "old")
	old, err := r.Receive(ctx, first, fetch(previous))
	ok(t, err)
	raw, objects := synthetic(t, trust, key, 2, "new")
	catalog, err := VerifyCatalog(raw, trust)
	ok(t, err)
	refs, err := closure(catalog)
	ok(t, err)
	id, err := r.Begin(ctx, raw)
	ok(t, err)
	for key, data := range objects {
		ok(t, r.Put(ctx, id, key, data))
	}
	ok(t, r.Close())
	killReplicaAt(t, base, crashInput{Trust: trust, ID: id}, "window", "before-complete")

	// Remove one dependency from the replica while it is stopped. Keep
	// the original inode occupied so a replacement cannot reuse its stamp.
	kit := catalog.Kits[0]
	missing := kit.Objects[0]
	out := filepath.Join(base, "exported")
	ok(t, os.Rename(filepath.Join(dir, "objects", missing.ID), filepath.Join(base, "detached")))
	func() {
		r, err := Open(dir, trust, false)
		ok(t, err)
		defer r.Close()
		window := Hash([]byte("crash-window"))
		proof, found, err := r.verification(id, window, refs)
		ok(t, err)
		if !found || proof.CompletedAt <= 0 || len(proof.Objects) != len(refs) {
			t.Fatal("incomplete verification checkpoint at interruption")
		}

		checkPending := func() {
			t.Helper()
			status, err := r.Status(ctx)
			ok(t, err)
			inventory, err := r.Inventory(ctx)
			ok(t, err)
			if status.LatestComplete != old || len(status.Complete) != 1 || status.Complete[0] != old ||
				len(status.Receiving) != 1 || status.Receiving[0] != id ||
				len(inventory) != 1 || inventory[0] != (InventoryEntry{Generation: old, Sequence: 1}) {
				t.Fatal("unfinished generation became visible or displaced the previous publication")
			}
			ok(t, r.VerifyComplete(ctx, old))
			if b, err := r.Catalog(ctx, id); !errors.Is(err, ErrIncomplete) || len(b) != 0 {
				t.Fatal("unpublished catalog accessible")
			}
			if err := r.ExportKit(ctx, id, kit.Version, out); !errors.Is(err, ErrIncomplete) {
				t.Fatal("unpublished kit was not rejected", err)
			}
			if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unpublished kit left an output")
			}
		}
		checkPending()
		blocked, err := r.VerifyWindow(ctx, id, window, 2, MaxObject)
		if !errors.Is(err, ErrIncomplete) || blocked.Complete {
			t.Fatal("checkpoint hid a missing dependency", blocked, err)
		}
		checkPending()
		present, err := r.PutWithPresence(ctx, id, missing.ID, objects[missing.ID])
		ok(t, err)
		if present {
			t.Fatal("missing dependency was already present")
		}
		checkPending()
		done, err := r.VerifyWindow(ctx, id, window, 2, MaxObject)
		ok(t, err)
		if !done.Complete || done.Generation != id || done.VerifiedObjects != len(refs) ||
			done.ReadBytes != int64(missing.Bytes) || done.WrittenBytes != 0 {
			t.Fatal("publication did not reverify only the replaced dependency", done)
		}
	}()

	// Confirm that the final index switch, including both generations,
	// survived a fresh open and exposes the exact catalog and kit.
	reopened, err := Open(dir, trust, false)
	ok(t, err)
	defer reopened.Close()
	status, err := reopened.Status(ctx)
	ok(t, err)
	inventory, err := reopened.Inventory(ctx)
	ok(t, err)
	if status.LatestComplete != id || len(status.Complete) != 2 || len(status.Receiving) != 0 ||
		len(inventory) != 2 || inventory[0] != (InventoryEntry{Generation: old, Sequence: 1}) ||
		inventory[1] != (InventoryEntry{Generation: id, Sequence: 2}) {
		t.Fatal("publication did not preserve both generations")
	}
	ok(t, reopened.VerifyComplete(ctx, old))
	ok(t, reopened.VerifyComplete(ctx, id))
	got, err := reopened.Catalog(ctx, id)
	ok(t, err)
	if !bytes.Equal(got, raw) {
		t.Fatal("published catalog changed")
	}
	ok(t, reopened.ExportKit(ctx, id, kit.Version, out))
	root, err := os.ReadFile(filepath.Join(out, "kit.json"))
	ok(t, err)
	payload, err := os.ReadFile(filepath.Join(out, "objects", missing.ID[:2], missing.ID))
	ok(t, err)
	if !bytes.Equal(root, objects[kit.Root.ID]) || !bytes.Equal(payload, objects[missing.ID]) {
		t.Fatal("published kit differs from the accepted bytes")
	}
}

func getForTest(r *Replica, id string) (Catalog, map[string]Object, error) {
	b, e := r.Catalog(ctx, id)
	if e != nil {
		return Catalog{}, nil, e
	}
	c, e := VerifyCatalog(b, r.trust)
	if e != nil {
		return c, nil, e
	}
	refs, e := closure(c)
	return c, refs, e
}
