package filekit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestDescriptorBudgetSealAndRecoveryAgree(t *testing.T) {
	ctx := context.Background()
	base, s, source, original := fixture(t, 256)
	file := mustBackup(t, s, source, BackupOptions{Names: []string{"chosen/a&b"}})
	entryOK(t, os.Mkdir(filepath.Join(base, "other"), 0700))
	root, err := os.OpenRoot(base)
	entryOK(t, err)
	defer root.Close()
	dir, err := s.BackupEntry(ctx, root, "other", BackupOptions{Names: []string{"other"}})
	entryOK(t, err)
	versions := []string{file.Version, dir.Version}
	kits, objects := recoveryMaterial(t, s, versions)
	owner := s.Owner
	owner.SigningKey = nil

	// Compute the threshold independently from both canonical encodings.
	var exact descriptorBudget
	var partBytes int64
	for i, k := range kits {
		e, d, err := s.LoadVersion(k.Version)
		entryOK(t, err)
		raw, err := json.Marshal(d)
		entryOK(t, err)
		exact += descriptorBudget(len(k.Root) + len(raw))
		if i == 0 && e.Format != Format || i == 1 && e.Format != TypedFormat {
			t.Fatal("fixture must exercise both descriptor formats")
		}
		for _, part := range e.Parts {
			partBytes += int64(part.Bytes)
		}
	}

	for _, limit := range []descriptorBudget{exact, exact - 1} {
		calls := 0
		before := s.Stats.VerifiedReadBytes
		sealErr := s.withSealedKits(ctx, versions, limit, newRecoveryNames(), func(all []SealedKit, _ func(Object) ([]byte, error)) error {
			calls++
			if len(all) != len(kits) {
				t.Fatal("partial selection reached consumer")
			}
			for i, k := range all {
				if k.Version != kits[i].Version || !bytes.Equal(k.Root, kits[i].Root) {
					t.Fatal("sealed selection changed")
				}
			}
			return nil
		})
		if s.Stats.VerifiedReadBytes-before != partBytes {
			t.Fatal("seal should read each descriptor part once and no payload")
		}
		var readBytes int64
		read := recoveryRead(objects)
		var selected []string
		// Directory filtering must not remove the other kit from the budget.
		ds, readErr := loadSelectedRecoveryDescriptorsWithBudget(ctx, owner, kits, func(ctx context.Context, ref Object) ([]byte, error) {
			readBytes += int64(ref.Bytes)
			return read(ctx, ref)
		}, "chosen", &selected, limit)
		if readBytes != partBytes {
			t.Fatal("recovery should read each descriptor part once and no payload")
		}
		if limit == exact {
			entryOK(t, sealErr)
			entryOK(t, readErr)
			if calls != 1 || len(ds) != 1 || ds[0].File != file.File || len(selected) != 1 || selected[0] != file.Version {
				t.Fatal("selection changed at the inclusive limit")
			}
		} else if !errors.Is(sealErr, ErrInvalid) || calls != 0 || !errors.Is(readErr, ErrInvalid) || ds != nil {
			t.Fatal("one byte over the aggregate limit", sealErr, calls, readErr)
		}
	}

	// An aggregate refusal cannot invalidate either independent kit.
	for _, k := range kits {
		_, err := VerifyRecoveryKit(ctx, owner, k, recoveryRead(objects))
		entryOK(t, err)
	}
	dest := filepath.Join(base, "selected")
	_, err = RecoverSet(ctx, owner, kits[:1], recoveryRead(objects), dest)
	entryOK(t, err)
	got, err := os.ReadFile(filepath.Join(dest, "chosen", "a&b"))
	entryOK(t, err)
	if !bytes.Equal(got, original) {
		t.Fatal("individual recovery changed")
	}
}

func TestDescriptorBudgetRejectsRootBeforeObjectRead(t *testing.T) {
	ctx := context.Background()
	_, s, source, _ := fixture(t, 1)
	file := mustBackup(t, s, source, BackupOptions{Names: []string{"file"}})
	versions := []string{file.Version}
	kits, _ := recoveryMaterial(t, s, versions)
	for _, limit := range []descriptorBudget{0, descriptorBudget(len(kits[0].Root) - 1)} {
		before := s.Stats.VerifiedReadBytes
		err := s.withSealedKits(ctx, versions, limit, nil, func([]SealedKit, func(Object) ([]byte, error)) error {
			t.Fatal("consumer called after root refusal")
			return nil
		})
		if !errors.Is(err, ErrInvalid) || s.Stats.VerifiedReadBytes != before {
			t.Fatal("seal read past the root limit", err)
		}
		_, err = loadSelectedRecoveryDescriptorsWithBudget(ctx, s.Owner, kits, func(context.Context, Object) ([]byte, error) {
			t.Fatal("recovery fetched a descriptor after root refusal")
			return nil, ErrInvalid
		}, "", nil, limit)
		if !errors.Is(err, ErrInvalid) {
			t.Fatal("recovery accepted an oversized root", err)
		}
	}
}

func TestRecoveryNamesCountEveryAliasAndLateParent(t *testing.T) {
	// All implicit parents become explicit after the leaf and its aliases.
	// Backfilling them must neither double-count nor waive the name cap.
	ds := make([]Descriptor, 0, 131)
	for i := 0; i < 128; i++ {
		d := Descriptor{Format: Format, Domain: digest(nil), File: digest([]byte{byte(i)}), SHA256: digest(nil), Metadata: Metadata{Mode: 0600}}
		for j := 0; j < 256; j++ {
			if i == 127 && j >= 254 {
				break
			}
			d.Names = append(d.Names, fmt.Sprintf("a/b/%03d-%03d", i, j))
		}
		ds = append(ds, d)
	}
	for _, name := range []string{"a/b", "a"} {
		ds = append(ds, Descriptor{Format: TypedFormat, Kind: "directory", Domain: digest(nil), File: digest([]byte(name)), Names: []string{name}, SHA256: digest(nil), Metadata: Metadata{Mode: 0700}})
	}
	report, layout, err := validateSet(ds)
	entryOK(t, err)
	if report.Files != 128 || report.Aliases != 32638 || report.Directories != 2 || report.ImplicitDirectories != 0 || len(layout.directories) != 2 || layout.directories[0] != "a" || layout.directories[1] != "a/b" {
		t.Fatalf("wrong layout at name limit: %+v", report)
	}
	ds[127].Names = append(ds[127].Names, "unrelated")
	if _, _, err := validateSet(ds); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unexpected result for 32769 names: %v", err)
	}
}

func TestDescriptorBudgetMaxDescriptorInclusive(t *testing.T) {
	remaining := descriptorBudget(MaxDescriptor)
	entryOK(t, remaining.charge(MaxRoot))
	entryOK(t, remaining.charge(MaxDescriptor-MaxRoot))
	if remaining != 0 {
		t.Fatal("exact aggregate size left unused bytes")
	}
	if !errors.Is(remaining.charge(1), ErrInvalid) || remaining != 0 {
		t.Fatal("aggregate limit must be inclusive and cannot wrap")
	}
	oversized := descriptorBudget(MaxDescriptor + 1)
	if !errors.Is(oversized.charge(1), ErrInvalid) {
		t.Fatal("private limit exceeded the production maximum")
	}
}
