package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestKitCommandRejectsAmbiguousOptionsBeforeEffects(t *testing.T) {
	root := teststore.Root(t)
	private := filepath.Join(root, "unreadable-private-owner")
	other := filepath.Join(root, "second-private-owner")
	for _, args := range [][]string{
		{"keygen", "--owner", private, "-owner=" + other},
		{"recovery-key", "--owner", private, "--dest=" + other, "-dest=" + other},
		{"backup", "--store", private, "--store=" + other},
		{"backup", "--source", private, "--source=" + other},
		{"backup", "--name", private, "--name=" + other},
		{"backup", "--previous", private, "--previous=" + other},
		{"backup", "--file", private, "--file=" + other},
		{"backup", "--aliases", private, "--aliases=" + other},
		{"retire", "--owner", private, "--version=" + other, "-version=" + other},
		{"export", "--version=" + other, "--min-free-bytes=1", "-min-free-bytes", "2"},
		{"repack", "--min-free-bytes=" + private},
		{"gc", "--owner", private, "--dest=" + other},
		{"restore", "--version", private, "--help"},
		{"restore-store", "--audit-dir", private, "--audit-dir", other, "--version=" + other},
		{"inspect", "--version=", "--owner", private},
		{"restore", "--owner", private, "--store", root, "--version", strings.Repeat("Z", 64), "--dest", other},
		{"restore", "--owner", private, "--store", root, "--version", strings.Repeat("a", 64), "--dest", other, "--reason", "UNKNOWN"},
		{"restore", "--owner", private, "--store", root, "--version", strings.Repeat("a", 64), "--dest="},
		{"retire", "--owner", private, "--store", root, "--version", strings.Repeat("a", 64) + ","},
		{"backup", "--owner", private, "--source", private, "--name", "sample"},
		{"keygen", "--owner", private, "extra"},
		{private, "--help"},
	} {
		var out, diagnostic bytes.Buffer
		if code := kitCommand(t.Context(), args, &out, &diagnostic); code != 1 || out.Len() != 0 || diagnostic.String() != "INVALID_ARGUMENT\n" {
			t.Fatalf("unrecognized or ambiguous argument was not rejected cleanly (exit %d)", code)
		}
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
			t.Fatal("argument rejection changed the filesystem")
		}
	}
	if !errors.Is(errKitUsage, filekit.ErrInvalid) {
		t.Fatal("argument classification no longer supports ErrInvalid")
	}
}

func TestKitCommandReportsOnlyBoundedDiagnostics(t *testing.T) {
	root := teststore.Root(t)
	missing := filepath.Join(root, "unreadable-private-owner")
	for _, verb := range kitCommands {
		var out, diagnostic bytes.Buffer
		if code := kitCommand(t.Context(), []string{verb, "--help"}, &out, &diagnostic); code != 0 || !strings.HasPrefix(out.String(), "Usage of "+verb+":") || !strings.Contains(out.String(), "-owner") || diagnostic.Len() != 0 {
			t.Fatalf("%s help contract", verb)
		}
		out.Reset()
		if code := kitCommand(t.Context(), []string{verb, "--private-argument=" + missing}, &out, &diagnostic); code != 1 || out.Len() != 0 || diagnostic.String() != "INVALID_ARGUMENT\n" {
			t.Fatalf("%s parser diagnostic", verb)
		}
	}
	var out, diagnostic bytes.Buffer
	if code := kitCommand(t.Context(), []string{"backup", "--owner", missing, "--store", root, "--source", missing + "-source", "--name", "hidden"}, &out, &diagnostic); code != 1 || out.Len() != 0 || diagnostic.String() != "UNAVAILABLE\n" {
		t.Fatal("storage failure exposed unintended detail")
	}
	diagnostic.Reset()
	if code := kitCommand(t.Context(), []string{"keygen", "--owner=" + missing}, &out, &diagnostic); code != 0 || out.Len() == 0 || diagnostic.Len() != 0 {
		t.Fatal("valid owner creation did not work")
	}
	out.Reset()
	if code := kitCommand(t.Context(), []string{"keygen", "--owner", missing}, &out, &diagnostic); code != 1 || out.Len() != 0 || diagnostic.String() != "CONFLICT\n" {
		t.Fatal("existing owner diagnostic")
	}
}
