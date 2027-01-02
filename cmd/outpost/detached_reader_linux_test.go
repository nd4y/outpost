package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestStandaloneDetachedKitRejectsDamageWithoutOutput(t *testing.T) {
	reader := os.Getenv("OUTPOST_FLOW_KIT_CLI")
	digest := os.Getenv("OUTPOST_FLOW_KIT_SHA256")
	if reader == "" && digest == "" {
		t.Skip("independently selected outpost-kit reader required")
	}
	revision := os.Getenv("OUTPOST_FLOW_REVISION")
	revisionBytes, revErr := hex.DecodeString(revision)
	resolved, pathErr := filepath.EvalSymlinks(reader)
	info, statErr := os.Lstat(reader)
	if pathErr != nil || statErr != nil || resolved != reader || !filepath.IsAbs(reader) ||
		!info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || !storage.ID(digest) ||
		revErr != nil || len(revisionBytes) != 20 || hex.EncodeToString(revisionBytes) != revision {
		t.Fatal("incomplete or invalid standalone kit reader selection")
	}
	base := teststore.Root(t)
	exerciseDetachedKitReader(t, base, revision, digest, func(t *testing.T, dir, kit, key, version, dest string, size *int64) string {
		t.Helper()
		image, err := os.ReadFile(reader)
		if err != nil || storage.Hash(image) != digest {
			t.Fatal("standalone kit executable did not match its selected digest")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, reader, "restore", "--owner", key, "--store", kit, "--version", version, "--dest", dest)
		var stderr bytes.Buffer
		cmd.Dir, cmd.Env, cmd.Stderr = dir, []string{"HOME=" + dir, "TMPDIR=" + dir}, &stderr
		// This option changes the filesystem root only. The HDD test harness
		// creates separate user and network namespaces before starting this test.
		if value := os.Getenv("OUTPOST_KIT_CLEAN_ROOT"); value != "" {
			if value != "1" || os.Geteuid() != 0 || kit != filepath.Join(dir, "kit") {
				t.Fatal("invalid isolated reader profile")
			}
			if key != filepath.Join(dir, "owner.json") {
				b, e := os.ReadFile(key)
				containerMust(t, e)
				containerMust(t, os.WriteFile(filepath.Join(dir, "owner.json"), b, 0600))
				clear(b)
			}
			rel, e := filepath.Rel(dir, dest)
			if e != nil || !filepath.IsLocal(rel) || rel == "." {
				t.Fatal("invalid isolated destination")
			}
			containerMust(t, os.WriteFile(filepath.Join(dir, "reader"), image, 0500))
			cmd = exec.CommandContext(ctx, "/reader", "restore", "--owner", "/owner.json", "--store", "/kit", "--version", version, "--dest", "/"+rel)
			cmd.Dir, cmd.Env, cmd.Stderr = "/", []string{"HOME=/", "TMPDIR=/"}, &stderr
			cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: dir}
		}
		raw, err := cmd.Output()
		if size == nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(raw) != 0 {
				t.Fatal("standalone reader did not return a recovery failure with exit status 1")
			}
			switch stderr.String() {
			case "UNAVAILABLE\n":
				return "UNAVAILABLE"
			case "INCOMPLETE_OR_CORRUPT\n":
				return "INCOMPLETE_OR_CORRUPT"
			default:
				t.Fatal("standalone reader returned an unexpected or unredacted diagnostic")
			}
		}

		var report struct {
			Operation, Format, Revision string
			Result                      struct {
				Size    int64
				Aliases int
			}
		}
		if err != nil || stderr.Len() != 0 || json.Unmarshal(raw, &report) != nil ||
			report.Operation != "restore" || report.Format != filekit.Format || report.Revision != revision ||
			report.Result.Aliases != 1 {
			t.Fatalf("invalid standalone result: started=%t exitOK=%t outputBytes=%d diagnosticBytes=%d revisionOK=%t aliases=%d", cmd.Process != nil, err == nil, len(raw), stderr.Len(), report.Revision == revision, report.Result.Aliases)
		}
		if os.Getenv("OUTPOST_KIT_CLEAN_ROOT") == "1" {
			t.Log("OUTPOST_DETACHED_INPUT cleanRoot=true signing=false")
		}
		*size = report.Result.Size
		return ""
	})
}

// Parser errors can be written by flag before the command returns.
// Check the actual process streams as well as the in-process error mapper.
func TestStandaloneKitRedactsDiagnosticStreams(t *testing.T) {
	reader := os.Getenv("OUTPOST_FLOW_KIT_CLI")
	digest := os.Getenv("OUTPOST_FLOW_KIT_SHA256")
	if reader == "" && digest == "" {
		t.Skip("independently selected outpost-kit reader required")
	}
	image, err := os.ReadFile(reader)
	if err != nil || !filepath.IsAbs(reader) || storage.Hash(image) != digest {
		t.Fatal("unverified reader selection")
	}
	base := teststore.Root(t)
	secret := filepath.Join(base, "synthetic-private-input")
	for _, tc := range []struct {
		code string
		args []string
	}{
		{"INVALID_ARGUMENT", []string{"repack", "--min-free-bytes=" + secret}},
		{"INVALID_ARGUMENT", []string{secret, "--help"}},
		{"INVALID_ARGUMENT", []string{"keygen", "--owner=" + secret, "--owner", secret + "2"}},
		{"INVALID_ARGUMENT", []string{"restore", "--owner", secret, "--" + secret}},
		{"UNAVAILABLE", []string{"backup", "--owner", secret, "--store", base, "--source", secret, "--name", "sample"}},
		{"UNAVAILABLE", []string{"restore", "--owner", secret, "--store", base, "--version", digest, "--dest", secret + "3"}},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		cmd := exec.CommandContext(ctx, reader, tc.args...)
		var stderr bytes.Buffer
		cmd.Dir, cmd.Env, cmd.Stderr = base, []string{"HOME=" + base, "TMPDIR=" + base}, &stderr
		raw, e := cmd.Output()
		cancel()
		var exit *exec.ExitError
		if !errors.As(e, &exit) || exit.ExitCode() != 1 || len(raw) != 0 || stderr.String() != tc.code+"\n" {
			t.Fatal("unexpected or unbounded standalone CLI diagnostic")
		}
		if entries, e := os.ReadDir(base); e != nil || len(entries) != 0 {
			t.Fatal("diagnostic published a file")
		}
	}
}
