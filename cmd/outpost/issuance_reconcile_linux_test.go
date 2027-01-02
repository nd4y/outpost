package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/sourceagent"
	"github.com/nd4y/outpost/internal/storage"
)

type issuanceReconcileFixture struct {
	key, input, output, receipt string
	private                     ed25519.PrivateKey
	claim                       sourceagent.UnstartedRetirement
	signedAt                    time.Time
	document, admission         []byte
	record                      issueRecord
}

func writeIssuanceReconcileJSON(t *testing.T, name string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func readIssuanceReconcileFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newIssuanceReconcileFixture(t *testing.T) issuanceReconcileFixture {
	t.Helper()
	base := t.TempDir()
	// Use the real signer's clock parameter to create a capability that
	// was valid when signed and is already expired on the current clock.
	signedAt := time.Now().Add(-time.Hour)
	claim := sourceagent.UnstartedRetirement{
		Format: sourceagent.UnstartedRetirementFormat, Source: storage.Hash([]byte("source")),
		Operation: storage.Hash([]byte("operation")), Authority: storage.Hash([]byte("authority")),
		Intent: storage.Hash([]byte("intent")), Checkpoint: storage.Hash([]byte("checkpoint")),
		IntentExpiresUnix: signedAt.Add(-time.Minute).Unix(), NotBefore: signedAt.Unix(),
		ExpiresUnix: signedAt.Add(time.Minute).Unix(),
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := sourceagent.SignUnstartedRetirement(claim, key, signedAt)
	if err != nil {
		t.Fatal(err)
	}
	f := issuanceReconcileFixture{key: filepath.Join(base, "signer.json"), input: filepath.Join(base, "unsigned.json"),
		output: filepath.Join(base, "capability.json"), private: key, claim: claim, signedAt: signedAt, document: doc}
	writeIssuanceReconcileJSON(t, f.key, map[string]any{"privateKey": key})
	writeIssuanceReconcileJSON(t, f.input, claim)
	stop := errors.New("test interruption after durable output")
	err = issueSigned(t.Context(), "source-unstarted-sign", f.output, doc, key, func(point string) error {
		if point == "output-durable" {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || !bytes.Equal(readIssuanceReconcileFile(t, f.output), doc) {
		t.Fatalf("fixture did not leave the exact durable document: %v", err)
	}
	entries, err := filepath.Glob(filepath.Join(base, issueDirectory, "*.json"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected one admission in the fixture: %v", err)
	}
	f.receipt = entries[0]
	f.admission = readIssuanceReconcileFile(t, f.receipt)
	f.record, err = decodeIssue(f.admission, key.Public().(ed25519.PublicKey))
	if err != nil || f.record.Result != "ADMITTED" || f.record.ConfirmedUnix != 0 || f.record.Digest != storage.Hash(doc) {
		t.Fatalf("fixture did not retain the signed admission: %v", err)
	}
	return f
}

func TestCLIIssuanceReconcileAfterExpiry(t *testing.T) {
	f := newIssuanceReconcileFixture(t)
	if _, err := run(t.Context(), []string{"source-unstarted-sign", "--key", f.key, "--input", f.input, "--output", f.output}); !errors.Is(err, sourceagent.ErrInvalid) {
		t.Fatalf("ordinary signing did not reject the expired request: %v", err)
	}
	outputBefore, err := os.Stat(f.output)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"issuance-reconcile", "--key", f.key, "--input", f.output, "--receipt", f.receipt}
	value, err := run(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	record, ok := value.(issueRecord)
	if !ok || record.Result != "RECONCILED" || record.ConfirmedUnix < f.record.AdmittedUnix || record.ConfirmedUnix < f.claim.ExpiresUnix {
		t.Fatalf("reconciliation did not return a confirmed issueRecord: %T", value)
	}
	compare := f.record
	compare.Result, compare.ConfirmedUnix, compare.Signature = record.Result, record.ConfirmedUnix, record.Signature
	if !reflect.DeepEqual(record, compare) {
		t.Fatal("reconciliation changed the original admission identity or time")
	}
	confirmed := readIssuanceReconcileFile(t, f.receipt)
	stored, err := decodeIssue(confirmed, f.private.Public().(ed25519.PublicKey))
	if err != nil || !reflect.DeepEqual(stored, record) {
		t.Fatalf("reconciliation did not save its returned signed record: %v", err)
	}
	receiptBefore, err := os.Stat(f.receipt)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := run(t.Context(), args); err != nil || !reflect.DeepEqual(replay, record) {
		t.Fatalf("exact reconciliation replay changed its result: %v", err)
	}
	for _, file := range []struct {
		name string
		info os.FileInfo
		data []byte
	}{{f.output, outputBefore, f.document}, {f.receipt, receiptBefore, confirmed}} {
		after, err := os.Stat(file.name)
		if err != nil || !os.SameFile(file.info, after) || !file.info.ModTime().Equal(after.ModTime()) ||
			!bytes.Equal(readIssuanceReconcileFile(t, file.name), file.data) {
			t.Fatalf("reconciliation replaced or rewrote an existing file: %v", err)
		}
	}
}

func TestCLIIssuanceReconcileRejectsUnboundEvidence(t *testing.T) {
	for _, kind := range []string{"missing-output", "wrong-path", "unclean-path", "symlink", "hardlink", "wrong-key", "changed-document", "foreign-receipt", "moved-receipt"} {
		t.Run(kind, func(t *testing.T) {
			f := newIssuanceReconcileFixture(t)
			base := filepath.Dir(f.output)
			key, input, receipt, admission := f.key, f.output, f.receipt, f.receipt
			want := f.document
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			switch kind {
			case "missing-output":
				check(os.Remove(f.output))
			case "wrong-path":
				input = filepath.Join(base, "same-document.json")
				check(os.WriteFile(input, want, 0600))
			case "unclean-path":
				input = base + "/./" + filepath.Base(f.output)
			case "symlink":
				input = filepath.Join(base, "symlink.json")
				check(os.Symlink(f.output, input))
			case "hardlink":
				check(os.Link(f.output, filepath.Join(base, "hardlink.json")))
			case "wrong-key":
				_, other, err := ed25519.GenerateKey(nil)
				check(err)
				key = filepath.Join(base, "wrong-signer.json")
				writeIssuanceReconcileJSON(t, key, map[string]any{"privateKey": other})
			case "changed-document":
				f.claim.Operation = storage.Hash([]byte("replacement operation"))
				var err error
				want, err = sourceagent.SignUnstartedRetirement(f.claim, f.private, f.signedAt)
				check(err)
				check(os.WriteFile(f.output, want, 0600))
			case "foreign-receipt":
				other := filepath.Join(base, "foreign-capability.json")
				check(issueSigned(t.Context(), f.record.Command, other, want, f.private, nil))
				entries, err := filepath.Glob(filepath.Join(base, issueDirectory, "*.json"))
				check(err)
				if len(entries) != 2 {
					t.Fatal("expected both the original and the foreign receipt")
				}
				for _, entry := range entries {
					if entry != f.receipt {
						receipt = entry
					}
				}
			case "moved-receipt":
				dir := filepath.Join(base, "elsewhere")
				check(os.Mkdir(dir, 0700))
				receipt = filepath.Join(dir, filepath.Base(f.receipt))
				check(os.Rename(f.receipt, receipt))
				admission = receipt
			}
			provided := readIssuanceReconcileFile(t, receipt)
			if _, err := run(t.Context(), []string{"issuance-reconcile", "--key", key, "--input", input, "--receipt", receipt}); err == nil {
				t.Fatal("reconciled an unbound or unavailable artifact")
			}
			if !bytes.Equal(readIssuanceReconcileFile(t, admission), f.admission) || !bytes.Equal(readIssuanceReconcileFile(t, receipt), provided) {
				t.Fatal("refused reconciliation changed a receipt")
			}
			if kind == "moved-receipt" {
				if _, err := os.Lstat(f.receipt); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("refused reconciliation restored the moved receipt")
				}
			}
			if kind == "missing-output" {
				if _, err := os.Lstat(f.output); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("reconciliation created a missing output")
				}
			} else if !bytes.Equal(readIssuanceReconcileFile(t, f.output), want) {
				t.Fatal("refused reconciliation changed the existing document")
			}
		})
	}
}
