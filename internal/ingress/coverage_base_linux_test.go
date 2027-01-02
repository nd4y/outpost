package ingress

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestIngressCoverageRequiresIntactPinnedBase(t *testing.T) {
	for _, timing := range []string{"healthy", "before-save", "after-save", "replay", "known-damage", "truncated", "unpinned"} {
		t.Run(timing, func(t *testing.T) {
			ctx := t.Context()
			f := setupIDs(t, storage.Hash([]byte("source")), strings.Repeat("8", 64))
			must(t, os.WriteFile(f.input, []byte("retained payload"), 0600))
			version, err := f.source.Backup(ctx, f.input, filekit.BackupOptions{Names: []string{"data"}})
			must(t, err)
			base, roots := f.catalog(t, []string{version.Version})
			f.roots(t, roots)
			parent, err := f.session.Finish(ctx, base)
			must(t, err)
			_, err = f.session.Acknowledge(ctx, parent, 256)
			must(t, err)
			must(t, f.source.Close())
			f.source = nil
			must(t, f.session.Close())
			f.session = nil

			// The second signed catalog reuses the first kit without staging a copy.
			f.intent.Operation = storage.Hash([]byte("capture2"))
			f.intent.Sequence, f.intent.Parent = 2, parent.Generation
			f.options.Intent, err = SignIntent(f.intent, f.options.Authority, f.options.Owner, f.writer, time.Now())
			must(t, err)
			f.options.Directory = filepath.Join(f.base, "delta")
			f.session, err = OpenSession(ctx, f.options)
			must(t, err)
			catalog, err := generation.VerifyCatalog(base, f.authority.Trust)
			must(t, err)
			catalog.Sequence, catalog.Parent = f.intent.Sequence, f.intent.Parent
			raw, err := generation.SignCatalog(catalog, f.writer)
			must(t, err)
			refs, err := generation.Dependencies(raw, f.authority.Trust)
			must(t, err)
			ref := catalog.Kits[0].Objects[0]
			must(t, f.session.Check(ctx, filekit.Object{ID: ref.ID, Bytes: ref.Bytes}))

			// Choose the peer on the side that assigns this exact object locally.
			peer, intent := f.authority, f.intent
			peer.Ingress = strings.Repeat("9", 64)
			if CoverageHolder(ref.ID, f.intent.Ingress, peer.Ingress) != f.intent.Ingress {
				peer.Ingress = strings.Repeat("7", 64)
			}
			var origin stagingOrigin
			origin.Authority, err = SignAuthority(peer, f.control)
			must(t, err)
			intent.Authority, intent.Ingress = storage.Hash(origin.Authority), peer.Ingress
			origin.Intent, err = SignIntent(intent, origin.Authority, f.options.Owner, f.writer, time.Now())
			must(t, err)
			assigned := CoverageDependencies(refs, f.intent.Ingress, peer.Ingress)
			if !slices.Contains(assigned, ref) || f.session.base[ref.ID] != ref || len(f.session.refs) != 0 {
				t.Fatal("expected an assigned dependency from the pinned parent")
			}
			issue := func() (CoverageReceipt, error) {
				return f.session.stageCoverage(ctx, raw, &origin, peer.Ingress)
			}
			object := filepath.Join(f.base, "replica", "objects", ref.ID)
			saved := false
			switch timing {
			case "healthy", "replay":
				first, err := issue()
				must(t, err)
				if !first.matches(f.intent, f.options.Intent) || first.Generation != storage.Hash(raw) ||
					first.Objects != len(assigned) || first.Dependencies != DependencyDigest(assigned) {
					t.Fatal("receipt did not cover the assigned parent dependencies")
				}
				if timing == "healthy" {
					replay, err := issue()
					must(t, err)
					if replay != first {
						t.Fatal("intact parent changed the repeated receipt")
					}
					// Once the full replica takes over, only its own receipt pin remains.
					_, err = f.session.Finish(ctx, raw)
					must(t, err)
					replay, err = issue()
					must(t, err)
					if replay != first {
						t.Fatal("completed replica changed the coverage receipt")
					}
					return
				}
				must(t, os.Remove(object))
			case "truncated":
				must(t, os.Truncate(object, int64(ref.Bytes)-1))
			case "unpinned":
				must(t, f.options.Replica.ReleasePin(ctx, f.session.pin("base")))
			case "before-save":
				must(t, os.Remove(object))
			case "after-save":
				f.session.Fault = func(point string) error {
					if point == "capture-coverage-durable" {
						saved = true
						must(t, os.Remove(object))
					}
					return nil
				}
			case "known-damage":
				body, err := os.ReadFile(object)
				must(t, err)
				must(t, os.Remove(object))
				if _, err = f.options.Replica.ReadObject(ctx, parent.Generation, ref); err == nil {
					t.Fatal("replica did not detect the missing dependency")
				}
				must(t, os.WriteFile(object, body, 0600))
				status, err := f.options.Replica.Status(ctx)
				must(t, err)
				if len(status.Corrupt) != 1 || status.Corrupt[0] != parent.Generation {
					t.Fatal("expected recorded damage despite restored object bytes")
				}
			}
			proof, err := issue()
			if err == nil || proof != (CoverageReceipt{}) {
				t.Fatal("damaged or missing parent dependency authorized release", err)
			}
			if timing == "after-save" {
				if _, err := os.Stat(object); !saved || !os.IsNotExist(err) {
					t.Fatal("did not exercise loss after durable coverage")
				}
			}
			status, err := f.options.Replica.Status(ctx)
			must(t, err)
			if timing != "after-save" && timing != "replay" && f.session.state.Coverage != nil {
				t.Fatal("persisted new coverage for an already unavailable dependency")
			}
			pin, pinned := status.Pins[f.session.pin("base")]
			if pinned != (timing != "unpinned") || (pinned && pin.Generation != parent.Generation) || f.session.state.Complete {
				t.Fatal("denied coverage changed the parent pin or published the next generation")
			}
		})
	}
}
