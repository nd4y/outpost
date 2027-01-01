package ingress

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

type ingressPublicationCrashFixture struct {
	crashFixture
	Holder ed25519.PrivateKey
}

func TestIngressPublicationCrashChild(t *testing.T) {
	if os.Getenv("OUTPOST_INGRESS_PUBLICATION_CHILD") != "1" {
		return
	}
	base := os.Getenv("OUTPOST_INGRESS_PUBLICATION_ROOT")
	point := os.Getenv("OUTPOST_INGRESS_PUBLICATION_POINT")
	if !filepath.IsAbs(base) || point != "publication-admitted" && point != "publication-index-durable" && point != "publication-receipt-durable" {
		t.Fatal("invalid ingress publication crash fixture")
	}
	raw, err := os.ReadFile(filepath.Join(base, "publication-child.json"))
	must(t, err)
	var in ingressPublicationCrashFixture
	must(t, json.Unmarshal(raw, &in))
	ctx := t.Context()
	replica, err := generation.OpenWorkerAt(nil, filepath.Join(base, "replica"), in.Trust, false, in.Holder)
	must(t, err)
	defer replica.Close()
	session, err := OpenSession(ctx, SessionOptions{Directory: filepath.Join(base, "session"),
		Authority: in.Authority, Intent: in.Intent, Owner: ed25519.PublicKey(in.Owner), Replica: replica})
	must(t, err)
	defer session.Close()
	replica.Fault = func(reached string) error {
		if reached != point {
			return nil
		}
		if _, err := os.Stdout.WriteString("ingress publication boundary " + reached + "\n"); err != nil {
			return err
		}
		return syscall.Kill(os.Getpid(), syscall.SIGKILL)
	}
	finishIngressCrashPublication(t, session, in.Raw)
	t.Fatal("ingress publication completed without the required SIGKILL")
}

func finishIngressCrashPublication(t *testing.T, session *Session, catalog []byte) Receipt {
	t.Helper()
	for range 10 {
		progress, receipt, err := session.FinishBatch(t.Context(), catalog, 1, generation.MaxObject)
		must(t, err)
		if progress.Complete {
			return receipt
		}
	}
	t.Fatal("ingress publication failed to complete within the fixture window")
	return Receipt{}
}

func TestIngressPublicationRecoversJournalAfterSIGKILL(t *testing.T) {
	for _, cut := range []struct {
		point, result string
	}{
		{"publication-admitted", "PUBLISHED"},
		{"publication-index-durable", "RECONCILED"},
		{"publication-receipt-durable", "PUBLISHED"},
	} {
		t.Run(cut.point, func(t *testing.T) {
			ctx := t.Context()
			holder, key, err := ed25519.GenerateKey(rand.Reader)
			must(t, err)
			f := setupIDs(t, storage.Hash([]byte("signed source")), keyID(holder))
			i, _, err := VerifyIntent(f.options.Intent, f.options.Authority, f.options.Owner, time.Now())
			must(t, err)
			root, data := []byte("opaque publication root"), []byte("opaque ingress payload")
			objects := map[string][]byte{storage.Hash(root): root, storage.Hash(data): data}
			catalog, err := generation.SignCatalog(generation.Catalog{
				Format: generation.Format, Domain: i.Domain, Repository: i.Repository, Epoch: i.Epoch,
				Sequence: i.Sequence, Policy: i.Policy, SnapshotUnix: i.SnapshotUnix, KitFormat: generation.KitFormat,
				Kits: []generation.Kit{{File: storage.Hash([]byte("file")), Version: storage.Hash([]byte("version")),
					Root:    generation.Object{ID: storage.Hash(root), Bytes: len(root)},
					Objects: []generation.Object{{ID: storage.Hash(data), Bytes: len(data)}}}},
			}, f.writer)
			must(t, err)
			id := storage.Hash(catalog)
			for id, content := range objects {
				_, err := f.session.Write(ctx, filekit.Object{ID: id, Bytes: len(content)}, content)
				must(t, err)
			}
			wire, err := json.Marshal(ingressPublicationCrashFixture{
				crashFixture: crashFixture{Authority: f.options.Authority, Intent: f.options.Intent,
					Owner: f.options.Owner, Trust: f.authority.Trust, Raw: catalog},
				Holder: key,
			})
			must(t, err)
			must(t, os.WriteFile(filepath.Join(f.base, "publication-child.json"), wire, 0600))
			must(t, f.source.Close())
			f.source = nil
			must(t, f.session.Close())
			f.session = nil
			must(t, f.options.Replica.Close())

			bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			binary, err := os.Executable()
			must(t, err)
			child := exec.CommandContext(bounded, binary, "-test.run=^TestIngressPublicationCrashChild$")
			child.Env = []string{"OUTPOST_INGRESS_PUBLICATION_CHILD=1", "OUTPOST_INGRESS_PUBLICATION_ROOT=" + f.base,
				"OUTPOST_INGRESS_PUBLICATION_POINT=" + cut.point}
			log, err := child.CombinedOutput()
			var exit *exec.ExitError
			marker := []byte("ingress publication boundary " + cut.point + "\n")
			if bounded.Err() != nil || !errors.As(err, &exit) || !bytes.Contains(log, marker) {
				t.Fatalf("ingress child did not reach %s: %v", cut.point, err)
			}
			status, ok := exit.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatalf("ingress child did not stop with SIGKILL at %s: %v", cut.point, err)
			}

			replicaPath := filepath.Join(f.base, "replica")
			replica, err := generation.OpenWorkerAt(nil, replicaPath, f.authority.Trust, false, key)
			must(t, err)
			defer replica.Close()
			durable, err := replica.Status(ctx)
			must(t, err)
			revision := durable.Revision
			if cut.point == "publication-admitted" {
				revision++
				if durable.LatestComplete != "" || len(durable.Complete) != 0 ||
					len(durable.Receiving) != 1 || durable.Receiving[0] != id {
					t.Fatal("publication became visible before the index was durable")
				}
			} else if durable.LatestComplete != id || len(durable.Complete) != 1 || durable.Complete[0] != id {
				t.Fatal("reopen lost the complete published generation")
			}
			beforeRetry, err := replica.Publication(ctx, revision)
			if cut.point == "publication-receipt-durable" {
				must(t, err)
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("incomplete audit produced a final receipt at %s: %v", cut.point, err)
			}

			f.options.Initialize, f.options.Replica = false, replica
			session, err := OpenSession(ctx, f.options)
			must(t, err)
			defer session.Close()
			if session.state.Complete || session.state.Receipt != nil {
				t.Fatal("ingress claimed a session receipt before its durable commit")
			}
			receipt := finishIngressCrashPublication(t, session, catalog)
			if receipt.Generation != id || receipt.Operation != i.Operation || receipt.Ingress != i.Ingress ||
				!VerifyReceipt(receipt, i, f.options.Authority, f.options.Intent, f.options.Owner) {
				t.Fatal("ingress replay did not acknowledge the exact signed capture")
			}
			audit, err := replica.Publication(ctx, revision)
			must(t, err)
			want := generation.PublicationIntent{Actor: i.Source, Peer: i.Source, Target: i.Ingress,
				Operation: i.Operation, Reason: "SOURCE_INGRESS"}
			if audit.PublicationIntent != want || audit.Generation != id || audit.Sequence != i.Sequence ||
				audit.Revision != revision || audit.Result != cut.result || len(audit.Signature) != ed25519.SignatureSize ||
				audit.AdmittedUnix <= 0 || audit.ConfirmedUnix < audit.AdmittedUnix {
				t.Fatal("wrong actor, operation, generation or result in the recovered publication receipt")
			}
			if cut.point == "publication-receipt-durable" && !reflect.DeepEqual(beforeRetry, audit) {
				t.Fatal("replay rewrote an already durable publication receipt")
			}

			replayed := finishIngressCrashPublication(t, session, catalog)
			if replayed != receipt {
				t.Fatal("another finish changed the ingress receipt")
			}
			finalAudit, err := replica.Publication(ctx, revision)
			must(t, err)
			files, err := filepath.Glob(filepath.Join(replicaPath, "publication-[0-9]*.json"))
			must(t, err)
			if !reflect.DeepEqual(finalAudit, audit) || len(files) != 1 {
				t.Fatal("another finish rewrote or duplicated the publication receipt")
			}
			must(t, replica.VerifyComplete(ctx, id))
		})
	}
}
