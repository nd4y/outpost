package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/worker"
)

func TestCLISourceManualRenewalRequiresExactAgreement(t *testing.T) {
	checkSourceRenewalCLI(t, "source-renewal-preview", "source-renewal-apply", "SIGNED_AUTHORITY")
}

func TestCLISourceScheduleRenewalRequiresExactAgreement(t *testing.T) {
	checkSourceRenewalCLI(t, "source-schedule-renewal-preview", "source-schedule-renewal-apply", "RENEWAL")
}

func checkSourceRenewalCLI(t *testing.T, preview, apply, input string) {
	t.Helper()
	ctx := t.Context()
	help, err := run(ctx, []string{"help"})
	if err != nil {
		t.Fatal(err)
	}
	for _, usage := range []string{
		preview + " --bootstrap FILE --input " + input,
		apply + " --bootstrap FILE --input " + input + " --sha256 APPROVAL",
	} {
		if !slices.Contains(help.(map[string]any)["commands"].([]string), usage) {
			t.Fatal("missing renewal help")
		}
	}
	dir := t.TempDir()
	path, candidate := filepath.Join(dir, "installed source.json"), filepath.Join(dir, "renewal.json")
	digest := strings.Repeat("a", 64)
	for _, command := range []string{preview, apply} {
		for _, invalid := range [][]string{
			{}, {"--bootstrap", path}, {"--input", candidate},
			{"--bootstrap", path, "--bootstrap", candidate},
			{"--bootstrap", path, "--input", "relative"},
			{"--bootstrap", path, "--input", dir + "/./proposal"},
			{"--bootstrap", path, "--input", path},
			{"--input", candidate, "--bootstrap", path},
			{"--bootstrap", "relative", "--input", candidate},
			{"--bootstrap", path, "--input", candidate, "--sha256", digest, "--input", candidate},
			{"--bootstrap", path, "--input", candidate, "--capture-progress-fd", "3"},
		} {
			if _, err := run(ctx, append([]string{command}, invalid...)); !errors.Is(err, errUsage) {
				t.Fatal("ambiguous request reached profile handling")
			}
		}
	}
	for _, invalid := range [][]string{
		{preview, "--bootstrap", path, "--input", candidate, "--sha256", digest},
		{apply, "--bootstrap", path, "--input", candidate},
		{apply, "--bootstrap", path, "--input", candidate, "--sha256", strings.ToUpper(digest)},
		{apply, "--bootstrap", path, "--input", candidate, "--sha256", digest[:63]},
		{apply, "--bootstrap", path, "--input", path, "--sha256", digest},
		{apply, "--bootstrap", path, "--input", "relative", "--sha256", digest},
	} {
		if _, err := run(ctx, invalid); !errors.Is(err, errUsage) {
			t.Fatal("invalid confirmation reached profile handling")
		}
	}
	requests := [][]string{
		{preview, "--bootstrap", path, "--input", candidate},
		{apply, "--bootstrap", path, "--input", candidate, "--sha256", digest},
	}
	for _, request := range requests {
		if _, err := run(ctx, request); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("valid arguments did not reach private bootstrap lookup")
		}
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	for _, request := range requests {
		if _, err := run(ctx, request); !errors.Is(err, worker.ErrDenied) {
			t.Fatal("accepted non-private bootstrap")
		}
	}
}
