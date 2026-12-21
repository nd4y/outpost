package upload

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestCloudMissingPartRevokesSharedObjectEvidence(t *testing.T) {
	f := fixtureBytes(t, 4<<10)
	for _, name := range []string{"cached", "partial", "interrupted"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			target := f.server(t, "webdav", 0, nil)
			backend := f.backend(t, target, 0)
			trust := f.authority.Generation

			// Sign a two-object closure with one physical part in common.
			prefix := bytes.Repeat([]byte{'P'}, backend.Profile().MaxObjectBytes)
			data := map[generation.Object][]byte{}
			store := func(suffix byte) generation.Object {
				t.Helper()
				body := append(bytes.Clone(prefix), suffix)
				ref := generation.Object{ID: storage.Hash(body), Bytes: len(body)}
				must(t, backend.PutBlob(ctx, ref, body))
				data[ref] = body
				return ref
			}
			x, y := store('X'), store('Y')
			template, err := Verify(f.plan(t, target, 1, 500), f.authority)
			must(t, err)
			catalog, err := generation.VerifyCatalog(template.Catalog, trust)
			must(t, err)
			catalog.Kits[0].Root = x
			catalog.Kits[0].Objects = []generation.Object{y}
			raw, err := generation.SignCatalog(catalog, f.writer)
			must(t, err)
			template.Operation = storage.Hash([]byte("shared-part-" + name))
			plan, err := BuildFromCatalog(ctx, trust, storage.Hash(raw), raw, template, f.planner,
				func(_ context.Context, ref generation.Object) ([]byte, error) { return data[ref], nil })
			must(t, err)
			verified, err := Verify(plan, f.authority)
			must(t, err)
			if len(verified.Blobs) != 2 {
				t.Fatal("expected exactly two planned objects")
			}
			a, b := verified.Blobs[0], verified.Blobs[1]
			if len(a.Parts) != 2 || len(b.Parts) != 2 || a.Parts[0] != b.Parts[0] || a.Parts[1] == b.Parts[1] {
				t.Fatal("need two distinct objects with a shared first part")
			}
			shared := a.Parts[0]
			dir := filepath.Join(teststore.Root(t), "private-journal")
			must(t, os.Mkdir(dir, 0700))
			withAudit := func(initialize bool, run func(*cloudAudit)) {
				t.Helper()
				journal, err := Open(dir, plan, f.workers[0].ID, f.authority, initialize)
				must(t, err)
				defer journal.Close()
				journal.Readback.MaxAgeSeconds = 3600
				audit, err := journal.newAudit(ctx, backend)
				must(t, err)
				defer audit.close()
				run(audit)
			}
			expectMissing := func(err error) {
				t.Helper()
				var lost *storage.MissingPart
				if !errors.As(err, &lost) || lost.Part != shared {
					t.Fatal("expected the missing shared part", err)
				}
			}

			withAudit(true, func(audit *cloudAudit) {
				if name != "partial" {
					must(t, audit.verify(ctx, a.Object.ID, false))
					return
				}
				audit.afterPart = func() error { return context.Canceled }
				if err := audit.verify(ctx, a.Object.ID, false); !errors.Is(err, context.Canceled) {
					t.Fatal("expected interruption after the first part", err)
				}
			})
			withAudit(false, func(audit *cloudAudit) {
				if name != "partial" {
					reuse, err := audit.reusable(ctx, a.Object.ID)
					must(t, err)
					if !reuse || !audit.proofs[a.Object.ID].Reused {
						t.Fatal("first object was not reusable after reopen")
					}
				} else {
					p, err := audit.hashWindow(a.Object.ID).load()
					must(t, err)
					if p.Next != 1 || p.Sealed || !p.DescriptorSeen {
						t.Fatal("first part was not durably checkpointed")
					}
				}
				// Both descriptors remain intact. Only B observes the loss.
				must(t, os.Remove(target.Path("part-"+shared.ID)))
				if name == "interrupted" {
					writes := 0
					must(t, audit.cache.Store.SetAdmission(ctx, func(key string, _ int) (func(bool) error, error) {
						if strings.HasPrefix(key, "readback-epoch-") {
							writes++
							if writes == 2 {
								return nil, storage.ErrCapacity
							}
						}
						return func(bool) error { return nil }, nil
					}))
					if err := audit.verify(ctx, b.Object.ID, false); !errors.Is(err, ErrConflict) || writes != 2 {
						t.Fatal("expected refusal on second epoch", err, writes)
					}
					if err := audit.checkEpochs(ctx, a.Object.ID); !errors.Is(err, storage.ErrUnavailable) {
						t.Fatal("pending group admitted old evidence", err)
					}
				} else {
					expectMissing(audit.verify(ctx, b.Object.ID, false))
				}
				if audit.usable(a.Object.ID) || audit.skipChecked[a.Object.ID] {
					t.Error("first object retained evidence after observed loss")
				}
			})
			withAudit(false, func(audit *cloudAudit) {
				reuse, err := audit.reusable(ctx, a.Object.ID)
				must(t, err)
				if reuse {
					t.Fatal("reopened audit reused revoked evidence")
				}
				if (name == "interrupted" && audit.group != 1) || (name != "interrupted" && audit.group != 0) {
					t.Fatal("unexpected recovery revision", audit.group)
				}
				expectMissing(audit.verify(ctx, a.Object.ID, false))
				must(t, backend.PutPart(ctx, shared, prefix))
				must(t, audit.verify(ctx, a.Object.ID, false))
				must(t, audit.verify(ctx, b.Object.ID, false))
			})
			withAudit(false, func(audit *cloudAudit) {
				for _, id := range []string{a.Object.ID, b.Object.ID} {
					reuse, err := audit.reusable(ctx, id)
					must(t, err)
					if !reuse {
						t.Fatal("repaired object not reusable after reopening")
					}
				}
			})
		})
	}
}
