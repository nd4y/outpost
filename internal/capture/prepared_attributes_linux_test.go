package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

const (
	preparedAttributeA = "user.outpost-a"
	preparedAttributeB = "user.outpost-b"
)

func preparedAttributeClaim(export PreparedExport) PreparedClaim {
	return PreparedClaim{Sequence: export.Sequence, SnapshotUnix: export.SnapshotUnix, CompletedUnix: export.CompletedUnix, Root: export.Root}
}

func requirePreparedAttributeRefusal(t *testing.T, parent *os.Root, raw []byte, trust PreparedTrust, now time.Time, cause error) {
	t.Helper()
	root, plan, err := OpenPreparedExport(t.Context(), parent, raw, trust, now)
	if root != nil {
		root.Close()
		t.Fatal("refused export exposed its source root")
	}
	if err == nil || (cause != nil && !errors.Is(err, cause)) || len(plan.Entries) != 0 || plan.SourceBytes != 0 {
		t.Fatalf("expected refusal without a source plan, got %v", err)
	}
}

func TestPreparedMetadataExportBindsAttributes(t *testing.T) {
	for _, kind := range []string{"valid", "missing-create", "missing-open", "changed-value", "added-optional", "changed-mode", "changed-mtime", "changed-bytes"} {
		t.Run(kind, func(t *testing.T) {
			base, parent, trust, old, key, _ := preparedFixture(t)
			trust.RequiredFileXattrs = []string{preparedAttributeA, preparedAttributeB}
			name := filepath.Join(base, old.Root, old.Files[0].Name)
			stamp := time.Unix(1_700_000_000, 123_456_789)
			must(t, os.Chtimes(name, stamp, stamp))
			must(t, unix.Setxattr(name, preparedAttributeA, []byte("producer marker"), 0))
			if kind != "missing-create" {
				must(t, unix.Setxattr(name, preparedAttributeB, []byte("application marker"), 0))
			}
			now := time.Now()
			raw, err := CreatePreparedExport(t.Context(), parent, trust, preparedAttributeClaim(old), key, now)
			if kind == "missing-create" {
				if !errors.Is(err, ErrRequiredMetadata) || raw != nil {
					t.Fatalf("created an export without all required attributes: %v", err)
				}
				return
			}
			must(t, err)
			manifest, err := VerifyPreparedExport(raw, trust, now)
			must(t, err)
			if manifest.Format != PreparedMetadataExportFormat || len(manifest.Files) != 1 ||
				manifest.Files[0].SHA256 != old.Files[0].SHA256 || !storage.ID(manifest.Files[0].MetadataSHA256) ||
				manifest.Files[0].Name != old.Files[0].Name || manifest.Files[0].Bytes != old.Files[0].Bytes {
				t.Fatal("v2 manifest changed the file inventory or lacks its metadata digest")
			}
			root, plan, err := OpenPreparedExport(t.Context(), parent, raw, trust, now)
			must(t, err)
			must(t, plan.Recheck(t.Context(), root))
			must(t, root.Close())
			if plan.SourceBytes != old.Files[0].Bytes || plan.Excluded != 0 {
				t.Fatal("valid v2 export did not expose the complete inventory")
			}
			switch kind {
			case "valid":
				return
			case "missing-open":
				must(t, unix.Removexattr(name, preparedAttributeB))
			case "changed-value":
				must(t, unix.Setxattr(name, preparedAttributeB, []byte("different marker!!"), unix.XATTR_REPLACE))
			case "added-optional":
				must(t, unix.Setxattr(name, "user.outpost-optional", []byte("new marker"), unix.XATTR_CREATE))
			case "changed-mode":
				must(t, os.Chmod(name, 0640))
			case "changed-mtime":
				must(t, os.Chtimes(name, stamp, stamp.Add(time.Second)))
			case "changed-bytes":
				data, err := os.ReadFile(name)
				must(t, err)
				data[0] ^= 0x01
				must(t, os.WriteFile(name, data, 0600))
				must(t, os.Chtimes(name, stamp, stamp))
			}
			if kind == "changed-bytes" {
				requirePreparedAttributeRefusal(t, parent, raw, trust, now, nil)
				return
			}
			data, err := os.ReadFile(name)
			must(t, err)
			if storage.Hash(data) != old.Files[0].SHA256 {
				t.Fatal("metadata test unexpectedly changed the source bytes")
			}
			requirePreparedAttributeRefusal(t, parent, raw, trust, now, ErrRequiredMetadata)
		})
	}
}

func TestPreparedMetadataExportRejectsVersionAndPolicySubstitution(t *testing.T) {
	base, parent, legacyTrust, old, key, legacy := preparedFixture(t)
	trust := legacyTrust
	trust.RequiredFileXattrs = []string{preparedAttributeA, preparedAttributeB}
	name := filepath.Join(base, old.Root, old.Files[0].Name)
	for _, attr := range trust.RequiredFileXattrs {
		must(t, unix.Setxattr(name, attr, []byte("producer marker"), 0))
	}
	now := time.Now()
	raw, err := CreatePreparedExport(t.Context(), parent, trust, preparedAttributeClaim(old), key, now)
	must(t, err)
	manifest, err := VerifyPreparedExport(raw, trust, now)
	must(t, err)
	root, _, err := OpenPreparedExport(t.Context(), parent, legacy, legacyTrust, now)
	must(t, err)
	must(t, root.Close())

	requirePreparedAttributeRefusal(t, parent, legacy, trust, now, nil)
	requirePreparedAttributeRefusal(t, parent, raw, legacyTrust, now, nil)
	changedPolicy := trust
	changedPolicy.RequiredFileXattrs = []string{preparedAttributeB}
	must(t, changedPolicy.Validate())
	requirePreparedAttributeRefusal(t, parent, raw, changedPolicy, now, nil)

	manifest.Files[0].MetadataSHA256 = storage.Hash([]byte("substituted metadata"))
	tampered, err := json.Marshal(manifest)
	must(t, err)
	if _, err := VerifyPreparedExport(tampered, trust, now); err == nil {
		t.Fatal("original signature authenticated a changed metadata digest")
	}
	requirePreparedAttributeRefusal(t, parent, tampered, trust, now, nil)
}

func TestPreparedMetadataExportRejectsInvalidPolicies(t *testing.T) {
	_, parent, legacyTrust, old, key, legacy := preparedFixture(t)
	tooMany := make([]string, 65)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("user.attribute-%02d", i)
	}
	for _, test := range []struct {
		name  string
		attrs []string
	}{
		{"empty-policy", []string{}},
		{"empty-name", []string{""}},
		{"empty-suffix", []string{"user."}},
		{"non-ascii", []string{"user.caf\u00e9"}},
		{"invalid-character", []string{"user.a/b"}},
		{"unsupported-namespace", []string{"security.outpost"}},
		{"unsupported-system-name", []string{"system.posix_acl_default"}},
		{"too-long", []string{"user." + strings.Repeat("a", 251)}},
		{"duplicate", []string{preparedAttributeA, preparedAttributeA}},
		{"unsorted", []string{preparedAttributeB, preparedAttributeA}},
		{"too-many", tooMany},
	} {
		t.Run(test.name, func(t *testing.T) {
			trust := legacyTrust
			trust.RequiredFileXattrs = test.attrs
			if err := trust.Validate(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid required attribute policy passed validation: %v", err)
			}
			now := time.Now()
			if raw, err := CreatePreparedExport(t.Context(), parent, trust, preparedAttributeClaim(old), key, now); !errors.Is(err, ErrInvalid) || raw != nil {
				t.Fatalf("invalid required attribute policy created an export: %v", err)
			}
			requirePreparedAttributeRefusal(t, parent, legacy, trust, now, ErrInvalid)
		})
	}
}
