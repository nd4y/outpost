package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/nd4y/outpost/internal/worker"
)

func TestCLISourceExpiredStatusRequiresOnlyPrivateBootstrap(t *testing.T) {
	const command = "source-expired-status"
	ctx := t.Context()
	help, err := run(ctx, []string{"help"})
	if err != nil || !slices.Contains(help.(map[string]any)["commands"].([]string), command+" --bootstrap FILE") {
		t.Fatal("missing expired source status usage")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "private profile.json")
	for _, args := range [][]string{
		{}, {"--bootstrap"}, {"--bootstrap", ""}, {"--bootstrap", "relative"},
		{"--bootstrap", dir + "/./profile"}, {"-bootstrap", path}, {"--bootstrap=" + path},
		{"--input", path}, {"--bootstrap", path, "--bootstrap", path},
		{"--bootstrap", path, "--capture-measurements"}, {"--bootstrap", path, "--require-isolation"},
		{"--bootstrap", path, "--capture-progress-fd", "3"}, {"--bootstrap", path, "extra"},
	} {
		if _, err := run(ctx, append([]string{command}, args...)); !errors.Is(err, errUsage) {
			t.Fatal("unexpected expired source arguments reached input handling")
		}
	}
	args := []string{command, "--bootstrap", path}
	if _, err := run(ctx, args); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("valid arguments did not reach bootstrap lookup")
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := run(ctx, args); !errors.Is(err, worker.ErrDenied) {
		t.Fatal("accepted a non-private source profile")
	}
}
