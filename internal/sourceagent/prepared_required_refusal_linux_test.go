package sourceagent

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

func TestPreparedSourceScheduleRefusesChangedMetadata(t *testing.T) {
	for _, change := range []string{"replace", "remove"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			f, producer, fixture, original := preparedSourceFixture(t)
			must(t, f.a.Close())
			f.a = nil

			// The v1 fixture has already bound its bootstrap. Install a distinct
			// runtime with required metadata before admitting any generation.
			const attribute = "user.outpost"
			f.b.Local.Directory += "-required"
			f.b.Prepared.Trust.RequiredFileXattrs = []string{attribute}
			name := fixture.Files[0].Name
			firstFile := filepath.Join(f.tree, fixture.Root, name)
			must(t, unix.Lsetxattr(firstFile, attribute, []byte("first"), 0))

			sign := func(root string, sequence uint64) ([]byte, capture.PreparedExport) {
				t.Helper()
				now := time.Now().Unix()
				raw, err := CreatePreparedManifest(ctx, f.b, capture.PreparedClaim{
					Sequence: sequence, Root: root, SnapshotUnix: now, CompletedUnix: now,
				}, producer)
				must(t, err)
				doc, err := capture.VerifyPreparedExport(raw, f.b.Prepared.Trust, time.Now())
				must(t, err)
				if doc.Format != capture.PreparedMetadataExportFormat || len(doc.Files) != 1 ||
					doc.Files[0].Name != name || !storage.ID(doc.Files[0].MetadataSHA256) {
					t.Fatal("expected a signed v2 export with one metadata-bound file")
				}
				return raw, doc
			}
			firstRaw, _ := sign(fixture.Root, fixture.Sequence)
			must(t, os.WriteFile(f.b.Prepared.ManifestFile, firstRaw, 0600))
			var err error
			f.a, err = Open(ctx, f.b, true)
			must(t, err)
			pass := initialSchedulePass(t, f)
			first, err := f.a.RunSchedulePass(ctx, pass)
			must(t, err)
			if first.Phase != "READY" || first.ErrorCode != "" || first.LastSequence != 1 || first.Attempts != 1 ||
				first.LastCompletedUnix == 0 || !storage.ID(first.LastGeneration) {
				t.Fatalf("first scheduled export did not complete: %+v", first)
			}
			checkpoint, err := f.a.Checkpoint(ctx)
			must(t, err)
			cp, err := capture.VerifyCheckpoint(checkpoint, f.grant.Trust)
			must(t, err)
			if cp.Operation != storage.Hash(firstRaw) || cp.Generation != first.LastGeneration || cp.Sequence != 1 {
				t.Fatal("initial checkpoint differs from the accepted export")
			}

			const secondRoot = "required-export-2"
			nextData := bytes.Clone(original)
			nextData[0] ^= 1
			must(t, os.Mkdir(filepath.Join(f.tree, secondRoot), 0700))
			secondFile := filepath.Join(f.tree, secondRoot, name)
			must(t, os.WriteFile(secondFile, nextData, 0600))
			must(t, unix.Lsetxattr(secondFile, attribute, []byte("second"), 0))
			nextRaw, nextDoc := sign(secondRoot, fixture.Sequence+1)
			if change == "replace" {
				must(t, unix.Lsetxattr(secondFile, attribute, []byte("edited"), 0))
			} else {
				must(t, unix.Lremovexattr(secondFile, attribute))
			}
			actual, err := os.ReadFile(secondFile)
			must(t, err)
			if !bytes.Equal(actual, nextData) || storage.Hash(actual) != nextDoc.Files[0].SHA256 {
				t.Fatal("metadata corruption changed the signed file contents")
			}
			must(t, os.WriteFile(f.b.Prepared.ManifestFile, nextRaw, 0600))

			// Bring the next pass due using the normal configuration operation.
			pass.Config.Revision++
			pass.Config.StartUnix = time.Now().Unix()
			must(t, f.a.ConfigureSchedule(ctx, pass.Config))
			pass.PassID = storage.Hash([]byte("required metadata refused"))
			pass.Sequence, pass.Generation = &first.LastSequence, first.LastGeneration
			retry, err := f.a.RunSchedulePass(ctx, pass)
			must(t, err)
			if retry.Phase != "RETRY_WAIT" || retry.ErrorCode != "REQUIRED_FILE_METADATA" ||
				retry.Config != pass.Config || retry.PassID != pass.PassID || retry.Attempts != first.Attempts+1 ||
				retry.LastSequence != first.LastSequence || retry.LastGeneration != first.LastGeneration ||
				retry.LastCompletedUnix != first.LastCompletedUnix || retry.RetryUnix == 0 {
				t.Fatalf("changed metadata did not yield a durable refusal: %+v", retry)
			}
			f.reopen(t)
			reopened, err := f.a.ScheduleStatus(ctx)
			must(t, err)
			if reopened != retry {
				t.Fatal("reopening lost the signed retry state")
			}
			head, err := f.a.Status(ctx)
			must(t, err)
			after, err := f.a.Checkpoint(ctx)
			must(t, err)
			if head.Sequence != first.LastSequence || head.Generation != first.LastGeneration ||
				head.Phase == "COMPLETE" && head.Operation == storage.Hash(nextRaw) ||
				head.Job != nil && (head.Job.Generation != "" || len(head.Job.Copies) != 0) ||
				!bytes.Equal(after, checkpoint) {
				t.Fatal("the refused pass exposed a new generation, copy or checkpoint")
			}

			inventory, err := f.replica.Inventory(ctx)
			must(t, err)
			if len(inventory) != 1 || inventory[0].Generation != first.LastGeneration || inventory[0].Sequence != 1 {
				t.Fatal("the receiver published a generation for the refused pass")
			}
			out := filepath.Join(f.base, "retained-restore")
			recovered, err := generation.RecoverMaterialized(ctx, f.replicaPath, first.LastGeneration, f.grant.Trust, f.owner, generation.RecoverySelection{}, out)
			must(t, err)
			restoredFile := filepath.Join(out, name)
			restored, err := os.ReadFile(restoredFile)
			must(t, err)
			tag := make([]byte, len("first"))
			n, err := unix.Lgetxattr(restoredFile, attribute, tag)
			must(t, err)
			if !recovered.CheckpointMatch || !bytes.Equal(restored, original) || n != len(tag) || string(tag) != "first" {
				t.Fatal("the previous generation is no longer independently restorable")
			}
		})
	}
}
