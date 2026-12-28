package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nd4y/outpost/internal/isolation"
)

func TestCLIBootstrapRequiresExplicitIsolatedPlan(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store := filepath.Join(root, "store")
	if err := os.Mkdir(store, 0700); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	common := []string{"--store", store, "--node", id, "--bootstrap", filepath.Join(root, "template.json"), "--input", filepath.Join(root, "policy.json")}
	target := filepath.Join(root, "worker.json")
	extra := []string{"--sha256", id, "--output", target}
	check := func(cmd string, want error, flags ...string) {
		t.Helper()
		_, err := run(ctx, append(append([]string{cmd}, common...), flags...))
		if !errors.Is(err, want) {
			t.Fatalf("%s flags %v: got %v, want %v", cmd, flags, err, want)
		}
	}
	const plan, apply = "worker-bootstrap-plan", "worker-bootstrap-apply"
	for _, command := range []string{plan, apply} {
		more := []string{}
		if command == apply {
			more = extra
		}
		check(command, errUsage, more...)
		for _, bad := range [][]string{{"--require-isolation=false"}, {"--require-isolation", "--node", id}, {"--require-isolation", "--require-isolation"}, {"--require-isolation", "--domain", id}} {
			check(command, errUsage, append(bad, more...)...)
		}
		if isolation.Observe().Check() != nil {
			check(command, isolation.ErrRequired, append([]string{"--require-isolation"}, more...)...)
		}
	}
	check(plan, errUsage, append([]string{"--require-isolation"}, extra...)...)
	check(apply, errUsage, "--require-isolation", "--output", target)
	check(apply, errUsage, "--require-isolation", "--sha256", id)
	check(apply, errUsage, "--require-isolation", "--sha256", strings.Repeat("a", 63), "--output", target)
	check(apply, errUsage, "--require-isolation", "--sha256", id, "--output", filepath.Join(store, "worker.json"))
	entries, err := os.ReadDir(store)
	if err != nil || len(entries) != 0 {
		t.Fatal("refusal changed volume", err)
	}
	if _, err = os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusal created a worker profile", err)
	}
}
