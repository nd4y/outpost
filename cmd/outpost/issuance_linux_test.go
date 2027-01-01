package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/nd4y/outpost/internal/storage"
)

// Staging survives interruption without ever exposing a partial capability
// under the selected output name.
func TestIssuanceResumesOnlyAnExactPrivateStage(t *testing.T) {
	for _, condition := range []string{"complete", "partial", "other-file", "link", "public"} {
		t.Run(condition, func(t *testing.T) {
			root := t.TempDir()
			output := filepath.Join(root, "approved.json")
			key, doc := issuanceProcessDocument(t, 1024)
			stop := errors.New("stop before writing output")
			err := issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, func(string) error { return stop })
			if !errors.Is(err, stop) {
				t.Fatal(err)
			}
			r, admission := readIssuanceProcessRecord(t, output, doc, key)
			stage := filepath.Join(root, ".outpost-pending-"+r.Operation)
			want := doc
			switch condition {
			case "partial":
				want = doc[:len(doc)/2]
			case "other-file":
				_, want = issuanceProcessDocument(t, 2048)
			}
			if err = os.WriteFile(stage, want, 0600); err != nil {
				t.Fatal(err)
			}
			switch condition {
			case "link":
				if err = os.Link(stage, filepath.Join(root, "alias")); err != nil {
					t.Fatal(err)
				}
			case "public":
				if err = os.Chmod(stage, 0644); err != nil {
					t.Fatal(err)
				}
			}
			err = issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, nil)
			if condition == "complete" {
				if err != nil {
					t.Fatal(err)
				}
				requireIssuanceProcessOutput(t, output, doc)
				if _, err = os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("stage retained after publication")
				}
				got, _ := readIssuanceProcessRecord(t, output, doc, key)
				if got.Result != "ISSUED" || got.Operation != r.Operation || got.AdmittedUnix != r.AdmittedUnix {
					t.Fatal("stage changed admission")
				}
				return
			}
			if err == nil {
				t.Fatal("conflicting staging file admitted")
			}
			if _, err = os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("published conflicting stage")
			}
			if data, err := os.ReadFile(stage); err != nil || !bytes.Equal(data, want) {
				t.Fatal("conflicting file changed")
			}
			if _, raw := readIssuanceProcessRecord(t, output, doc, key); !bytes.Equal(admission, raw) {
				t.Fatal("conflict replaced admission")
			}
		})
	}
}

func TestIssuanceConcurrentSignersPublishOnce(t *testing.T) {
	key, doc := issuanceProcessDocument(t, 1024)
	output := filepath.Join(t.TempDir(), "один допуск.json")
	begin := make(chan struct{})
	const n = 5
	out := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			<-begin
			out <- issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, nil)
		})
	}
	close(begin)
	wg.Wait()
	close(out)
	success := 0
	for err := range out {
		if err == nil {
			success++
		} else if !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
	if success != 1 {
		t.Fatalf("expected one publication, got %d", success)
	}
	r, raw := readIssuanceProcessRecord(t, output, doc, key)
	if r.Result != "ISSUED" {
		t.Fatal("concurrent replay changed the outcome")
	}
	requireIssuanceProcessOutput(t, output, doc)
	if err := os.Remove(output); err != nil {
		t.Fatal(err)
	}
	if err := issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, nil); !errors.Is(err, os.ErrExist) {
		t.Fatal("completed issuance was silently recreated")
	}
	if _, again := readIssuanceProcessRecord(t, output, doc, key); !bytes.Equal(raw, again) {
		t.Fatal("receipt changed")
	}
}

func TestIssuanceUnconfirmedOutcomeRequiresVerifiedReconciliation(t *testing.T) {
	key, doc := issuanceProcessDocument(t, 1024)
	pub := key.Public().(ed25519.PublicKey)
	dir := t.TempDir()
	output := filepath.Join(dir, "signed.json")
	keyfile := filepath.Join(dir, "trusted.json")
	data, err := json.Marshal(map[string]ed25519.PublicKey{"publicKey": pub})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyfile, data, 0600); err != nil {
		t.Fatal(err)
	}
	err = issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, func(step string) error {
		if step == "output-durable" {
			return context.Canceled
		}
		return nil
	})
	if code, exit := failure(err); code != "AUDIT_UNCONFIRMED" || exit != 7 {
		t.Fatalf("wrong failure %s %d", code, exit)
	}
	r, raw := readIssuanceProcessRecord(t, output, doc, key)
	path := filepath.Join(dir, issueDirectory, r.Operation+".json")
	args := []string{"issuance-verify", "--input", output, "--key", keyfile, "--receipt", path}
	if _, err = run(t.Context(), args); !errors.Is(err, errAuditUnconfirmed) {
		t.Fatal("premature result", err)
	}
	if err = os.WriteFile(path, append(bytes.Clone(raw), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err = issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, nil); !errors.Is(err, storage.ErrIntegrity) {
		t.Fatal("non-canonical receipt accepted")
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, nil); err != nil {
		t.Fatal(err)
	}
	got, err := run(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	confirmed := got.(issueRecord)
	if confirmed.Result != "RECONCILED" || confirmed.AdmittedUnix != r.AdmittedUnix || confirmed.Operation != r.Operation {
		t.Fatal("lost original admission")
	}
}

func TestIssuanceRefusesAmbiguousDestinationAndMissingJournal(t *testing.T) {
	key, doc := issuanceProcessDocument(t, 1024)
	root, other := t.TempDir(), t.TempDir()
	output := filepath.Join(root, "signed.json")
	if err := os.Symlink(other, filepath.Join(root, issueDirectory)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{output, filepath.Join(root, issueDirectory), filepath.Join(root, issueDirectory, "entry.json"), filepath.Join(root, ".outpost-pending-x"), root + "/./signed.json"} {
		if err := issueSigned(t.Context(), issuanceProcessCommand, name, doc, key, nil); err == nil {
			t.Fatal("invalid audit scope accepted")
		}
	}
	if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
		t.Fatal("wrote outside the approved output")
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("document published without journal")
	}
}
