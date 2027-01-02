package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/storage"
)

const issuanceProcessCommand = "source-authority-sign"

func issuanceProcessDocument(t *testing.T, maxBytes int64) (ed25519.PrivateKey, []byte) {
	t.Helper()
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	writer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	maintenance := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	doc, err := ingress.SignAuthority(ingress.Authority{
		Format: ingress.AuthorityFormat, Revision: 1,
		Tenant: strings.Repeat("a", 64), Profile: strings.Repeat("b", 64),
		Source: strings.Repeat("c", 64), Ingress: strings.Repeat("d", 64),
		NotBefore: 1_700_000_000, ExpiresUnix: 1_900_000_000,
		MaxBytes: maxBytes, MaxObjects: 1,
		Trust: generation.Trust{
			Domain: strings.Repeat("e", 64), Repository: strings.Repeat("f", 64), Epoch: 1,
			Writer: writer, Maintenance: maintenance,
		},
	}, owner)
	if err != nil {
		t.Fatal(err)
	}
	return owner, doc
}

func TestIssuanceProcessCrashChild(t *testing.T) {
	if os.Getenv("OUTPOST_ISSUANCE_CRASH_CHILD") != "1" {
		t.Skip("requires an isolated issuance crash process")
	}
	output, point := os.Getenv("OUTPOST_ISSUANCE_CRASH_OUTPUT"), os.Getenv("OUTPOST_ISSUANCE_CRASH_POINT")
	validPoint := point == "admitted" || point == "staging-open" || point == "staging-durable" || point == "output-durable"
	if !filepath.IsAbs(output) || !validPoint {
		t.Fatal("invalid issuance crash fixture")
	}
	key, doc := issuanceProcessDocument(t, 1024)
	err := issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, func(reached string) error {
		if point != reached {
			return nil
		}
		fmt.Fprintln(os.Stdout, "issuance boundary "+reached)
		return syscall.Kill(os.Getpid(), syscall.SIGKILL)
	})
	t.Fatalf("issuance returned before SIGKILL: %v", err)
}

func killIssuanceProcess(t *testing.T, output, point string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestIssuanceProcessCrashChild$", "-test.timeout=10s")
	cmd.Env = []string{"OUTPOST_ISSUANCE_CRASH_CHILD=1", "OUTPOST_ISSUANCE_CRASH_OUTPUT=" + output, "OUTPOST_ISSUANCE_CRASH_POINT=" + point}
	raw, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) {
		t.Fatalf("child did not stop at %s: %v\n%s", point, err, raw)
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || !bytes.Contains(raw, []byte("issuance boundary "+point+"\n")) {
		t.Fatalf("child did not receive SIGKILL at %s: %v\n%s", point, err, raw)
	}
}

func readIssuanceProcessRecord(t *testing.T, output string, doc []byte, key ed25519.PrivateKey) (issueRecord, []byte) {
	t.Helper()
	dir := filepath.Join(filepath.Dir(output), ".outpost-issuance")
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(names) != 1 {
		t.Fatalf("expected one issuance record, found %d: %v", len(names), err)
	}
	name := filepath.Base(names[0])
	if !storage.ID(strings.TrimSuffix(name, ".json")) {
		t.Fatal("issuance record name is not an opaque operation ID")
	}
	raw, err := os.ReadFile(names[0])
	if err != nil {
		t.Fatal(err)
	}
	var record issueRecord
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		t.Fatal(err)
	}
	if record.Format == "" || record.Command != issuanceProcessCommand || record.Reason == "" || record.Actor != storage.Hash(key.Public().(ed25519.PublicKey)) ||
		record.Operation+".json" != name || record.Digest != storage.Hash(doc) || record.AdmittedUnix <= 0 || len(record.Signature) != ed25519.SignatureSize {
		t.Fatal("issuance record does not bind the operation and signed artifact")
	}
	for _, sensitive := range []string{output, filepath.Base(output), strings.Repeat("a", 64), strings.Repeat("b", 64),
		strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64), strings.Repeat("f", 64), base64.StdEncoding.EncodeToString(key)} {
		if bytes.Contains(raw, []byte(sensitive)) {
			t.Fatal("issuance record disclosed private data")
		}
	}
	return record, raw
}

func requireIssuanceProcessOutput(t *testing.T, output string, expected []byte) {
	t.Helper()
	doc, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(doc, expected) {
		t.Fatalf("issuance output differs from expected bytes: %v", err)
	}
}

func TestIssuanceProcessCrashRecovery(t *testing.T) {
	for _, test := range []struct {
		name, point, result string
	}{
		{name: "admitted", point: "admitted", result: "ISSUED"},
		{name: "output-durable", point: "output-durable", result: "RECONCILED"},
		{name: "substituted-output", point: "output-durable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "private-grant-name.json")
			key, doc := issuanceProcessDocument(t, 1024)
			killIssuanceProcess(t, output, test.point)
			admitted, admittedRaw := readIssuanceProcessRecord(t, output, doc, key)
			if admitted.Result != "ADMITTED" || admitted.ConfirmedUnix != 0 {
				t.Fatal("interrupted issuance incorrectly reported a result")
			}
			if test.point == "admitted" {
				if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("output exists at the admission boundary: %v", err)
				}
			} else {
				requireIssuanceProcessOutput(t, output, doc)
			}
			if test.name == "substituted-output" {
				_, replacement := issuanceProcessDocument(t, 2048)
				if err := os.WriteFile(output, replacement, 0600); err != nil {
					t.Fatal(err)
				}
				if err := issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, nil); err == nil {
					t.Fatal("retry accepted a substituted signed document")
				}
				requireIssuanceProcessOutput(t, output, replacement)
				if _, raw := readIssuanceProcessRecord(t, output, doc, key); !bytes.Equal(raw, admittedRaw) {
					t.Fatal("conflicting retry changed the issuance record")
				}
				return
			}
			if err := issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, nil); err != nil {
				t.Fatal(err)
			}
			requireIssuanceProcessOutput(t, output, doc)
			confirmed, confirmedRaw := readIssuanceProcessRecord(t, output, doc, key)
			if confirmed.Operation != admitted.Operation || confirmed.Actor != admitted.Actor || confirmed.Reason != admitted.Reason ||
				confirmed.AdmittedUnix != admitted.AdmittedUnix || confirmed.ConfirmedUnix < admitted.AdmittedUnix || confirmed.Result != test.result {
				t.Fatal("retry lost the original admission or recorded the wrong outcome")
			}
			paths := []string{output, filepath.Join(filepath.Dir(output), ".outpost-issuance", confirmed.Operation+".json")}
			before := make([]os.FileInfo, len(paths))
			for i, path := range paths {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				before[i] = info
			}
			if err := issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, nil); !errors.Is(err, os.ErrExist) {
				t.Fatalf("completed issuance replay did not return os.ErrExist: %v", err)
			}
			for i, path := range paths {
				after, err := os.Stat(path)
				if err != nil || !os.SameFile(before[i], after) || !before[i].ModTime().Equal(after.ModTime()) {
					t.Fatalf("completed replay replaced or rewrote an existing file: %v", err)
				}
			}
			requireIssuanceProcessOutput(t, output, doc)
			if _, raw := readIssuanceProcessRecord(t, output, doc, key); !bytes.Equal(raw, confirmedRaw) {
				t.Fatal("completed replay changed the issuance record")
			}
		})
	}
}

// A process crash before the pending-file rename leaves a separate private
// staging file. The retry must publish through its own complete staging file.
func TestIssuanceCrashDuringStaging(t *testing.T) {
	for _, point := range []string{"staging-open", "staging-durable"} {
		t.Run(point, func(t *testing.T) {
			root := t.TempDir()
			output := filepath.Join(root, "approved-grant.json")
			key, doc := issuanceProcessDocument(t, 1024)
			killIssuanceProcess(t, output, point)

			admitted, _ := readIssuanceProcessRecord(t, output, doc, key)
			if admitted.Result != "ADMITTED" || admitted.ConfirmedUnix != 0 {
				t.Fatal("staging crash incorrectly confirmed issuance")
			}
			pending := filepath.Join(root, ".outpost-pending-"+admitted.Operation)
			requireAbsent := func(path string) {
				t.Helper()
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s exists or cannot be checked: %v", filepath.Base(path), err)
				}
			}
			requireAbsent(output)
			requireAbsent(pending)

			prefix := filepath.Join(root, ".outpost-write-"+admitted.Operation+"-")
			names, err := filepath.Glob(prefix + "*")
			if err != nil || len(names) != 1 {
				t.Fatalf("expected one interrupted temporary file, found %d: %v", len(names), err)
			}
			orphan := names[0]
			randomPart, err := hex.DecodeString(strings.TrimPrefix(orphan, prefix))
			if err != nil || len(randomPart) == 0 {
				t.Fatal("temporary file lacks a hexadecimal nonce")
			}
			info, err := os.Lstat(orphan)
			if err != nil || info.Mode() != 0600 {
				t.Fatalf("temporary file is missing or not a private regular file: %v", err)
			}
			want := doc
			if point == "staging-open" {
				requireIssuanceProcessOutput(t, orphan, nil)
				// Stand in for a process interrupted partway through its write.
				// Append to the original inode without making it publishable.
				want = doc[:len(doc)/2]
				f, err := os.OpenFile(orphan, os.O_WRONLY|os.O_APPEND, 0)
				if err != nil {
					t.Fatal(err)
				}
				n, writeErr := f.Write(want)
				syncErr := f.Sync()
				closeErr := f.Close()
				if err := errors.Join(writeErr, syncErr, closeErr); err != nil || n != len(want) {
					t.Fatalf("failed to put a partial document in the temporary file: %v", err)
				}
			}
			requireIssuanceProcessOutput(t, orphan, want)
			// A fixed timestamp distinguishes even a same-byte rewrite of the
			// complete orphan from preservation of the original file.
			stamp := time.Unix(1_750_000_000, 0)
			if err := os.Chtimes(orphan, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(orphan)
			if err != nil || before.Mode() != 0600 || !os.SameFile(info, before) {
				t.Fatalf("the interrupted temporary file changed before retry: %v", err)
			}

			if err := issueSigned(t.Context(), issuanceProcessCommand, output, doc, key, nil); err != nil {
				t.Fatal(err)
			}
			requireIssuanceProcessOutput(t, output, doc)
			requireAbsent(pending)
			confirmed, _ := readIssuanceProcessRecord(t, output, doc, key)
			if confirmed.Operation != admitted.Operation || confirmed.AdmittedUnix != admitted.AdmittedUnix ||
				confirmed.Result != "ISSUED" || confirmed.ConfirmedUnix < admitted.AdmittedUnix {
				t.Fatal("retry changed the original admission or recorded the wrong outcome")
			}
			after, err := os.Lstat(orphan)
			if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() ||
				!after.ModTime().Equal(before.ModTime()) {
				t.Fatalf("retry removed, replaced or rewrote the interrupted temporary file: %v", err)
			}
			requireIssuanceProcessOutput(t, orphan, want)
			published, err := os.Lstat(output)
			if err != nil || published.Mode() != 0600 || os.SameFile(after, published) {
				t.Fatalf("retry did not publish a separate private regular file: %v", err)
			}
			names, err = filepath.Glob(prefix + "*")
			if err != nil || len(names) != 1 || names[0] != orphan {
				t.Fatalf("unexpected staging files after retry: found %d: %v", len(names), err)
			}
		})
	}
}
