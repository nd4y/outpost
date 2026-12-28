package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
	"testing"
)

func TestCLIExternalPinsRequiresSpecificPermittedTarget(t *testing.T) {
	ctx := t.Context()
	const cmd = "worker-external-pins"
	help, err := run(ctx, []string{"help"})
	containerMust(t, err)
	usage, err := json.Marshal(help)
	containerMust(t, err)
	if !bytes.Contains(usage, []byte(cmd+" --bootstrap FILE --domain DOMAIN_ID --target TARGET_ID")) {
		t.Fatal("missing external pin usage")
	}
	_, bootstrap, _, meta, _ := enrolledReplicaFixture(t)
	target := storage.Hash([]byte("unassigned remote target"))
	args := []string{cmd, "--bootstrap", bootstrap, "--domain", meta.Trust.Domain, "--target", target}
	for _, bad := range [][]string{args[:5], {cmd, "--domain", meta.Trust.Domain, "--target", target}, {cmd, "--bootstrap", bootstrap, "--target", target}, {cmd, "--bootstrap", bootstrap, "--domain", "bad", "--target", target}, append(args[:6:6], "bad"), append(args, "--target", target), append(args, "--operation", target), append(args, "--input", bootstrap), {"worker-status", "--bootstrap", bootstrap, "--target", target}} {
		if _, err = run(ctx, bad); !errors.Is(err, errUsage) {
			t.Fatal("invalid external pin selector accepted", err)
		}
	}
	value, err := run(ctx, args)
	if !errors.Is(err, worker.ErrDenied) {
		t.Fatal("unassigned target was observable", err)
	}
	if report, ok := value.(worker.ExternalPinReport); ok && (report.Format != "" || len(report.Generations) != 0) {
		t.Fatal("denial disclosed a pin set")
	}
}
