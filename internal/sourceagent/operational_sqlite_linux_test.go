package sourceagent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/worker"
)

type operationalSQLite struct {
	version                  int
	libraryVersion           string
	generation, checksum     string
	size                     int64
	exportTime               time.Duration
	payloadBytes             int64
	payloadSHA               string
	databaseAttrs, fileAttrs operationalAttrs
	prepareTime              time.Duration
	snapshotUnix             int64
	verifiedUnix             [2]int64
	releaseUnix              int64
}

// Keep the paired ingress grants, observation policy and both full-copy targets.
// Open validates the first signed export, so initialization follows its creation.
func openOperationalProducer(t *testing.T, ctx context.Context, x *asymmetricFixture) ed25519.PrivateKey {
	t.Helper()
	must(t, ctx.Err())
	f := x.f
	p := &f.b.Profile
	if x.split || p.MinimumCopies != 2 || len(p.CopyTargets) != 2 || p.CopyTargets[0] != x.ids[0] ||
		p.CopyTargets[1] != x.ids[1] || f.b.Companion == nil || f.b.ObservationFile == "" {
		t.Fatal("SQLite exercise requires two full ingress copies")
	}
	entries, err := os.ReadDir(f.tree)
	must(t, err)
	if len(entries) != 0 {
		t.Fatal("SQLite producer requires an empty export tree")
	}
	must(t, f.a.Close())
	f.a = nil
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	producer := filepath.Join(f.base, "operational-producer")
	must(t, os.Mkdir(producer, 0700))
	f.b.Format = PreparedAgentFormat
	f.b.Local.Directory += "-operational-sqlite"
	p.Consistency = "application"
	method := "sqlite-online-backup-v1"
	if p.MaxSourceBytes > 8<<20 {
		method = "mixed-sqlite-and-file-v1"
	}
	f.b.Prepared = &PreparedSource{
		Trust: capture.PreparedTrust{
			Profile: p.ID, Origin: p.Origin, Method: method,
			Producer: pub, MaxBytes: p.MaxSourceBytes, MaxFiles: 16,
		},
		ManifestFile: filepath.Join(producer, "current.json"),
	}
	return key
}

func exportOperationalSQLite(t *testing.T, ctx context.Context, x *asymmetricFixture, key ed25519.PrivateKey, version int, payloadBytes int64) operationalSQLite {
	t.Helper()
	must(t, ctx.Err())
	f := x.f
	if version != 1 && version != 2 {
		t.Fatal("unexpected SQLite export version")
	}
	marker := strconv.Itoa(version)
	root := "operational-export-" + marker
	live := filepath.Join(f.base, "operational-producer", "live.sqlite")
	export := filepath.Join(f.tree, root)
	// Freeze the ordinary file before starting the database snapshot. Keep
	// the previous released export intact when writing the new tree.
	var staged, payloadSHA string
	var prepareTime time.Duration
	if payloadBytes != 0 {
		start := time.Now()
		staged, payloadSHA = prepareOperationalPayload(t, ctx, f.tree, version, payloadBytes)
		prepareTime = time.Since(start)
	}
	started := time.Now()
	raw := nativePreparedCommand(t, preparedSQLiteProducer, live, export, marker)
	elapsed := time.Since(started)
	var proof struct {
		SnapshotUnix   int64  `json:"snapshotUnix"`
		CompletedUnix  int64  `json:"completedUnix"`
		LibraryVersion string `json:"libraryVersion"`
	}
	must(t, json.Unmarshal(raw, &proof))
	if elapsed <= 0 || proof.LibraryVersion == "" || proof.SnapshotUnix < 1 || proof.CompletedUnix < proof.SnapshotUnix || proof.CompletedUnix > time.Now().Unix() {
		t.Fatal("missing online backup observation")
	}
	// Record independent filesystem observations before signing the export.
	// The prepared manifest binds names and byte digests, not these attributes.
	expectedFiles := 1
	var fileAttrs operationalAttrs
	if payloadBytes != 0 {
		payload := filepath.Join(export, operationalPayloadName)
		must(t, os.Rename(staged, payload))
		fileAttrs = stampOperationalAttrs(t, payload, version, "file")
		expectedFiles++
	}
	databaseAttrs := stampOperationalAttrs(t, filepath.Join(export, "application.sqlite"), version, "sqlite")
	completed := time.Now().Unix()
	if completed < proof.CompletedUnix {
		t.Fatal("export clock moved backwards during metadata preparation")
	}
	claim := capture.PreparedClaim{
		Sequence: uint64(version), Root: root, SnapshotUnix: proof.SnapshotUnix, CompletedUnix: completed,
	}
	manifest, err := CreatePreparedManifest(ctx, f.b, claim, key)
	must(t, err)
	m, err := capture.VerifyPreparedExport(manifest, f.b.Prepared.Trust, time.Now())
	must(t, err)
	if m.Sequence != claim.Sequence || m.Root != root || m.SnapshotUnix != proof.SnapshotUnix ||
		m.CompletedUnix != completed || len(m.Files) != expectedFiles ||
		m.Files[0].Name != "application.sqlite" || m.Files[0].Bytes <= 0 {
		t.Fatal("signed SQLite export does not match the producer")
	}
	if payloadBytes != 0 && (m.Files[1].Name != operationalPayloadName || m.Files[1].Bytes != payloadBytes || m.Files[1].SHA256 != payloadSHA) {
		t.Fatal("ordinary file in signed export differs from staged bytes")
	}
	must(t, os.WriteFile(f.b.Prepared.ManifestFile, manifest, 0600))
	if version == 1 {
		f.a, err = Open(ctx, f.b, true)
		must(t, err)
	}
	return operationalSQLite{
		version: version, libraryVersion: proof.LibraryVersion, snapshotUnix: m.SnapshotUnix,
		checksum: m.Files[0].SHA256, size: m.Files[0].Bytes, exportTime: elapsed,
		databaseAttrs: databaseAttrs, fileAttrs: fileAttrs,
		payloadSHA: payloadSHA, payloadBytes: payloadBytes, prepareTime: prepareTime,
	}
}

func hideOperationalProducer(t *testing.T, x *asymmetricFixture) {
	t.Helper()
	f := x.f
	// Retain the database, sidecars, manifest and both exports outside the source tree.
	retained := filepath.Join(f.base, "retained-operational-producer")
	must(t, os.Mkdir(retained, 0700))
	must(t, os.Rename(filepath.Join(f.base, "operational-producer"), filepath.Join(retained, "producer")))
	for _, root := range []string{"operational-export-1", "operational-export-2"} {
		must(t, os.Rename(filepath.Join(f.tree, root), filepath.Join(retained, root)))
	}
}

func restoreOperationalSQLite(t *testing.T, ctx context.Context, x *asymmetricFixture, holder int, v operationalSQLite, destination string) time.Duration {
	t.Helper()
	f := x.f
	if holder < 0 || holder >= len(x.dirs) || x.dirs[holder] == "" ||
		!filepath.IsLocal(destination) || filepath.Base(destination) != destination || destination == "." {
		t.Fatal("invalid SQLite recovery holder or destination")
	}
	out := filepath.Join(f.base, destination)
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("SQLite recovery requires a fresh destination")
	}
	replica := filepath.Join(worker.DomainDirectory(x.dirs[holder], f.grant.Trust), "replica")
	recovery := f.owner
	recovery.SigningKey = nil
	started := time.Now()
	receipt, err := generation.RecoverMaterialized(ctx, replica, v.generation, f.grant.Trust, recovery, generation.RecoverySelection{}, out)
	must(t, err)
	files := 1
	if v.payloadBytes != 0 {
		files++
	}
	if !receipt.CheckpointMatch || receipt.Generation != v.generation || receipt.Epoch != f.grant.Trust.Epoch ||
		receipt.Sequence != uint64(v.version) || receipt.Restored.Files != files || receipt.Restored.Bytes != v.size+v.payloadBytes {
		t.Fatal("SQLite recovery differs from the requested checkpoint")
	}
	file := filepath.Join(out, "application.sqlite")
	v.databaseAttrs.verify(t, file)
	if v.payloadBytes != 0 {
		v.fileAttrs.verify(t, filepath.Join(out, operationalPayloadName))
	}
	raw, err := os.ReadFile(file)
	must(t, err)
	if int64(len(raw)) != v.size || storage.Hash(raw) != v.checksum {
		t.Fatal("restored SQLite bytes differ from the signed export")
	}
	response := nativePreparedCommand(t, preparedSQLiteRestore, file, strconv.Itoa(v.version))
	var verified struct {
		Marker    int    `json:"marker"`
		Integrity string `json:"integrity"`
		Rows      int    `json:"rows"`
	}
	must(t, json.Unmarshal(response, &verified))
	if verified.Marker != v.version || verified.Integrity != "ok" || verified.Rows != 512 {
		t.Fatal("SQLite consumer did not verify the committed application data")
	}
	if v.payloadBytes != 0 {
		name := filepath.Join(out, operationalPayloadName)
		verifyOperationalPayload(t, ctx, name, v.payloadBytes, v.payloadSHA)
		// Only release this checked synthetic output, preserving each
		// application export and every input for subsequent validation.
		must(t, os.Remove(name))
	}
	elapsed := time.Since(started)
	if elapsed <= 0 {
		t.Fatal("invalid SQLite recovery duration")
	}
	if v.payloadBytes != 0 {
		if !storage.ID(v.generation) || !storage.ID(v.checksum) || !storage.ID(v.payloadSHA) {
			t.Fatal("invalid mixed recovery digest")
		}
		t.Logf("OUTPOST_MIXED_RESTORE sequence=%d holder=%d generation=%s sqliteSHA256=%s fileSHA256=%s bytes=%d elapsedNS=%d",
			v.version, holder, v.generation, v.checksum, v.payloadSHA, v.payloadBytes, elapsed.Nanoseconds())
	}
	return elapsed
}
