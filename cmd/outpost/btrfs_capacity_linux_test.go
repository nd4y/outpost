package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/worker"
)

func TestCLINativeBtrfsCapacityRejectsAmbiguousAndInvalidRequests(t *testing.T) {
	const command = "source-native-btrfs-capacity"
	if code, status := failure(errors.Join(capture.ErrQuotaUnavailable, capture.ErrInvalid)); code != "CAPABILITY_UNAVAILABLE" || status != 5 {
		t.Fatal("unavailable quota reported as damaged backup", code, status)
	}
	if code, status := failure(storage.ErrDenied); code != "DENIED" || status != 3 {
		t.Fatal("quota permission refusal", code, status)
	}
	ctx := t.Context()
	help, err := run(ctx, []string{"help"})
	containerMust(t, err)
	if !slices.Contains(help.(map[string]any)["commands"].([]string), command+" --input FILE") {
		t.Fatal("missing native snapshot capacity usage")
	}
	base := teststore.Root(t)
	input := filepath.Join(base, "private request.json")
	output := filepath.Join(base, "unexpected")
	op := storage.Hash([]byte(t.Name()))
	refuse := func(want error, args ...string) {
		t.Helper()
		if _, err := run(ctx, append([]string{command}, args...)); !errors.Is(err, want) {
			t.Fatalf("unexpected capacity error: got %v, want %v", err, want)
		}
	}
	// The input does not exist yet. Invalid selectors must fail before any I/O.
	refuse(errUsage)
	refuse(errUsage, "--input=")
	for _, extra := range [][]string{
		{"--input=" + input},
		{"--require-isolation=false", "--require-isolation=false"},
		{"--output", output}, {"--key", input}, {"--trust", input},
		{"--generation", op}, {"--operation", op}, {"--bootstrap", input}, {output},
	} {
		refuse(errUsage, append([]string{"--input", input}, extra...)...)
	}

	// A diagnostic still takes the complete private export request. Invalid
	// operation selectors must be rejected before the profile is inspected.
	request := capture.BtrfsProducerRequest{
		Operation: op, Sequence: 1,
		Profile: capture.BtrfsProducerProfile{
			Format: "unsupported", MaxRetained: 1, MaxSnapshotReferencedBytes: 1 << 20,
			Trust:          testBtrfsDiagnosticTrust(t),
			Source:         capture.TreeBinding{Path: filepath.Join(base, "source")},
			Staging:        capture.TreeBinding{Path: filepath.Join(base, "staging")},
			StateDirectory: filepath.Join(base, "state"),
		},
	}
	write := func(request capture.BtrfsProducerRequest) []byte {
		t.Helper()
		raw, err := json.Marshal(request)
		containerMust(t, err)
		containerMust(t, os.WriteFile(input, raw, 0600))
		return raw
	}
	bad := request
	bad.Operation = "invalid"
	write(bad)
	refuse(errUsage, "--input", input)
	bad = request
	bad.Sequence = 0
	write(bad)
	refuse(errUsage, "--input", input)
	containerMust(t, os.WriteFile(input, []byte("not a request"), 0600))
	refuse(errUsage, "--input", input)

	raw := write(request)
	containerMust(t, os.Chmod(input, 0640))
	refuse(worker.ErrDenied, "--input", input)
	containerMust(t, os.Chmod(input, 0600))
	refuse(capture.ErrInvalid, "--input", input, "--require-isolation=false")
	got, err := os.ReadFile(input)
	containerMust(t, err)
	entries, err := os.ReadDir(base)
	containerMust(t, err)
	if !bytes.Equal(got, raw) || len(entries) != 1 || entries[0].Name() != filepath.Base(input) {
		t.Fatal("capacity refusal changed the request or created output, staging or state")
	}
}

func testBtrfsDiagnosticTrust(t *testing.T) capture.PreparedTrust {
	t.Helper()
	producer, _, err := ed25519.GenerateKey(rand.Reader)
	containerMust(t, err)
	trust := capture.PreparedTrust{
		Profile:  storage.Hash([]byte("capacity profile")),
		Origin:   storage.Hash([]byte("capacity origin")),
		Method:   capture.BtrfsSnapshotMethod,
		Producer: producer, MaxBytes: 1 << 20, MaxFiles: 10,
		SnapshotOrigin: "11111111111111111111111111111111",
	}
	containerMust(t, trust.Validate())
	return trust
}

func TestCLINativeBtrfsTrustValidationPrecedesCapacityAndExport(t *testing.T) {
	ctx, dir := t.Context(), teststore.Root(t)
	input := filepath.Join(dir, "request.json")
	req := capture.BtrfsProducerRequest{
		Operation: storage.Hash([]byte(t.Name())), Sequence: 1,
		Profile: capture.BtrfsProducerProfile{Format: "unsupported", Trust: testBtrfsDiagnosticTrust(t)},
	}
	write := func(request capture.BtrfsProducerRequest) []byte {
		t.Helper()
		raw, err := json.Marshal(request)
		containerMust(t, err)
		containerMust(t, os.WriteFile(input, raw, 0600))
		return raw
	}
	for _, attrs := range [][]string{nil, {"user.outpost-required"}} {
		req.Profile.Trust.RequiredFileXattrs = attrs
		raw := write(req)
		parsed, err := readNativeBtrfsRequest(input)
		containerMust(t, err)
		containerMust(t, parsed.Profile.Trust.Validate())
		again, err := json.Marshal(parsed)
		containerMust(t, err)
		if !bytes.Equal(again, raw) || parsed.Profile.Trust.ExportFormat() != req.Profile.Trust.ExportFormat() {
			t.Fatal("the native request changed during decoding")
		}
		if _, err = run(ctx, []string{"source-native-btrfs-capacity", "--input", input}); !errors.Is(err, capture.ErrInvalid) {
			t.Fatal("valid trust did not reach profile validation", err)
		}
		invalid := req
		invalid.Profile.Trust.Producer = nil
		before := write(invalid)
		if !bytes.Contains(before, []byte(`"producer":null`)) {
			t.Fatal("missing null fixture")
		}
		if _, err = readNativeBtrfsRequest(input); !errors.Is(err, errUsage) {
			t.Fatal("accepted null producer", err)
		}
		for _, args := range [][]string{
			{"source-native-btrfs-capacity", "--input", input},
			{"source-native-btrfs-export", "--input", input, "--key", filepath.Join(dir, "absent-key"), "--output", filepath.Join(dir, "new-export")},
		} {
			if _, err = run(ctx, args); !errors.Is(err, errUsage) {
				t.Fatal("invalid trust reached the filesystem or key reader", err)
			}
		}
		after, err := os.ReadFile(input)
		containerMust(t, err)
		entries, err := os.ReadDir(dir)
		containerMust(t, err)
		if !bytes.Equal(before, after) || len(entries) != 1 {
			t.Fatal("invalid request changed the input or produced files")
		}
	}
}
