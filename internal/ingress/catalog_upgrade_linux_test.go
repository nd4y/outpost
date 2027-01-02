package ingress

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestIngressFutureCatalogCannotCompleteOrFenceSession(t *testing.T) {
	f := network(t, nil)
	ctx := t.Context()
	stats, err := f.source.Backup(ctx, f.input, filekit.BackupOptions{Names: []string{"private/data"}})
	must(t, err)
	active, roots := f.catalog(t, []string{stats.Version})
	for id, b := range roots {
		_, err = f.client.Write(ctx, filekit.Object{ID: id, Bytes: len(b)}, b)
		must(t, err)
	}
	var newer generation.Catalog
	must(t, json.Unmarshal(active, &newer))
	newer.Format = "outpost-generation-2"
	newer.Signature = nil
	unsigned, err := json.Marshal(newer)
	must(t, err)
	newer.Signature = ed25519.Sign(f.writer, append([]byte(newer.Format+"\x00catalog\x00"), unsigned...))
	raw, err := json.Marshal(newer)
	must(t, err)
	if progress, receipt, err := f.client.FinishStep(ctx, raw); !errors.Is(err, generation.ErrUpgradeRequired) || progress.Complete || receipt != nil {
		t.Fatal("client accepted an unsupported catalog or lost its upgrade indication", err)
	}
	if receipt, err := f.client.StageCoverage(ctx, raw, nil); !errors.Is(err, generation.ErrUpgradeRequired) || receipt.Generation != "" {
		t.Fatal("coverage acknowledged an unsupported catalog", err)
	}
	// Bypass only the source preflight. The real receiver must verify the
	// signature and scope itself, and accept a later supported publication.
	send := func(body []byte, want error) {
		t.Helper()
		_, _, reply, err := f.client.request(ctx, http.MethodPut, "catalog", nil, body, 8192)
		if !errors.Is(err, want) || len(reply) != 0 {
			t.Fatal("unexpected catalog response", err)
		}
	}
	send(raw, generation.ErrUpgradeRequired)
	newer.Signature[0] ^= 1
	invalid, err := json.Marshal(newer)
	must(t, err)
	send(invalid, ErrDenied)
	progress, receipt, err := f.client.FinishStep(ctx, active)
	must(t, err)
	if !progress.Complete || receipt == nil || receipt.Generation != storage.Hash(active) {
		t.Fatal("future catalog changed the session or fenced its supported publication")
	}
}
