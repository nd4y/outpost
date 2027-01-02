package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/sourceagent"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"golang.org/x/sys/unix"
)

func TestCLIPreparedExportRequiredMetadata(t *testing.T) {
	ctx := t.Context()
	base := teststore.Root(t)
	const exportName = "private application export"
	const fileName = "private application dump"
	const attribute = "user.outpost"
	body := []byte("private-application-dump-payload")
	metadata := []byte("private-application-attribute-value")
	tree := filepath.Join(base, "private source tree")
	export := filepath.Join(tree, exportName)
	input := filepath.Join(export, fileName)
	containerMust(t, os.MkdirAll(export, 0700))
	containerMust(t, os.WriteFile(input, body, 0600))

	pub, key, err := ed25519.GenerateKey(rand.Reader)
	containerMust(t, err)
	id := storage.Hash([]byte("prepared metadata profile"))
	origin := storage.Hash([]byte("prepared metadata origin"))
	binding, err := capture.ProbeTree(ctx, tree, origin)
	containerMust(t, err)
	trust := capture.PreparedTrust{Profile: id, Origin: origin, Method: "native-export-fixture", Producer: pub, MaxBytes: 4096, MaxFiles: 1}
	b := sourceagent.Bootstrap{
		Format:   sourceagent.PreparedAgentFormat,
		Profile:  capture.Profile{ID: id, Origin: origin, Consistency: "application", MaxSourceBytes: trust.MaxBytes},
		Tree:     binding,
		Prepared: &sourceagent.PreparedSource{Trust: trust, ManifestFile: filepath.Join(base, "private producer pointer.json")},
	}
	legacyProfile := filepath.Join(base, "legacy producer profile.json")
	containerJSON(t, legacyProfile, b)
	b.Prepared.Trust.RequiredFileXattrs = []string{attribute}
	metadataProfile := filepath.Join(base, "required metadata profile.json")
	containerJSON(t, metadataProfile, b)

	now := time.Now().Unix()
	claim := filepath.Join(base, "private producer claim.json")
	containerJSON(t, claim, capture.PreparedClaim{Sequence: 1, SnapshotUnix: now - 60, CompletedUnix: now, Root: exportName})
	producerKey := filepath.Join(base, "private producer key.json")
	containerJSON(t, producerKey, map[string]any{"privateKey": key})
	sign := func(profile, output string) (any, error) {
		return run(ctx, []string{"source-prepared-export-create", "--bootstrap", profile, "--key", producerKey, "--input", claim, "--output", output})
	}
	checkManifest := func(result any, output, format string, policy capture.PreparedTrust) {
		t.Helper()
		raw, err := os.ReadFile(output)
		containerMust(t, err)
		doc, err := capture.VerifyPreparedExport(raw, policy, time.Now())
		containerMust(t, err)
		report, ok := result.(map[string]any)
		if !ok || report["format"] != format || report["operation"] != storage.Hash(raw) || report["attestation"] != "producer-signed" {
			t.Fatal("CLI did not report the format and digest of the signed manifest")
		}
		if doc.Format != format || doc.Root != exportName || len(doc.Files) != 1 ||
			doc.Files[0].Name != fileName || doc.Files[0].SHA256 != storage.Hash(body) {
			t.Fatal("signed manifest did not attest the fixture inventory")
		}
		if bytes.Contains(raw, []byte(tree)) || bytes.Contains(raw, body) {
			t.Fatal("private manifest disclosed an absolute path or file contents")
		}
		encoded, err := json.Marshal(report)
		containerMust(t, err)
		encodedKey, err := json.Marshal(key)
		containerMust(t, err)
		for _, private := range [][]byte{[]byte(exportName), []byte(fileName), []byte(base), body, []byte(attribute), metadata, encodedKey} {
			if bytes.Contains(encoded, private) {
				t.Fatal("CLI result disclosed producer paths, content, attributes or key")
			}
		}
	}

	legacyOutput := filepath.Join(base, "legacy manifest.json")
	legacy, err := sign(legacyProfile, legacyOutput)
	containerMust(t, err)
	checkManifest(legacy, legacyOutput, "outpost-prepared-export-1", trust)

	output := filepath.Join(base, "required metadata manifest.json")
	got, err := sign(metadataProfile, output)
	if !errors.Is(err, capture.ErrRequiredMetadata) || got != nil {
		t.Fatalf("missing required file metadata returned %v, want ErrRequiredMetadata without a result", err)
	}
	if code, exit := failure(err); code != "REQUIRED_FILE_METADATA" || exit != 4 {
		t.Fatalf("missing metadata returned code %q, exit %d", code, exit)
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusal created a manifest or left an unreadable output")
	}

	containerMust(t, unix.Setxattr(input, attribute, metadata, 0))
	got, err = sign(metadataProfile, output)
	containerMust(t, err)
	checkManifest(got, output, "outpost-prepared-export-2", b.Prepared.Trust)

	advertised, err := run(ctx, []string{"version"})
	containerMust(t, err)
	version, ok := advertised.(map[string]any)
	if !ok || version["preparedExport"] != capture.PreparedExportFormat ||
		version["preparedMetadataExport"] != capture.PreparedMetadataExportFormat {
		t.Fatal("version did not advertise both prepared export formats")
	}
}
