package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise the local schedule with an installed prepared producer and a
// real CLI and receiver. The loopback control route offers policy bytes only.
func TestSourcePreparedScheduleRestoresAfterStall(t *testing.T) {
	if os.Getenv("OUTPOST_PREPARED_SCHEDULE_FLOW") != "1" {
		t.Skip("selected CLI and isolated root required")
	}
	binary, revision := os.Getenv("OUTPOST_FLOW_CURRENT_CLI"), os.Getenv("OUTPOST_FLOW_REVISION")
	root, scripts := os.Getenv("OUTPOST_TEST_ROOT"), os.Getenv("OUTPOST_SCHEDULE_SCRIPTS")
	for _, path := range []string{root, scripts, binary} {
		resolved, err := filepath.EvalSymlinks(path)
		must(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("absolute resolved paths required")
		}
	}
	raw, err := os.ReadFile(binary)
	must(t, err)
	if storage.Hash(raw) != os.Getenv("OUTPOST_FLOW_CURRENT_SHA256") || len(revision) != 40 {
		t.Fatal("pinned CLI digest or revision mismatch")
	}
	_, err = hex.DecodeString(revision)
	must(t, err)

	ctx := t.Context()
	f := newFixtureWithOptions(t, 3600, nil, nil, fixtureOptions{
		ConsoleInitializes: true, InitialSource: func(*testing.T, string) {},
	})
	pub, producer, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	f.b.Format = PreparedAgentFormat
	f.b.Profile.Consistency = "application"
	f.b.Prepared = &PreparedSource{
		Trust: capture.PreparedTrust{Profile: f.b.Profile.ID, Origin: f.b.Profile.Origin,
			Method: "sqlite-online-backup-v1", Producer: pub, MaxBytes: f.b.Profile.MaxSourceBytes, MaxFiles: 16},
		ManifestFile: filepath.Join(f.base, "current-export.json"),
	}
	// Mirror the production private mount names in the fixture directory.
	for path, name := range map[*string]string{
		&f.b.Local.CertificateFile: "source.crt",
		&f.b.Local.PrivateKeyFile:  "source.key",
		&f.b.Local.CAFile:          "ca.crt",
	} {
		dst := filepath.Join(f.base, name)
		must(t, os.Rename(*path, dst))
		*path = dst
	}
	_, policy, _ := signedAssignmentPolicy(t, f)
	var policyReads, centralCalls, uploads atomic.Int64
	f.registryMu.Lock()
	f.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/config/"+f.grant.Ingress {
			if r.Method != http.MethodGet || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 ||
				peer.Identity(r.TLS.PeerCertificates[0]) != f.grant.Source {
				http.Error(w, "policy scope", http.StatusForbidden)
				return true
			}
			policyReads.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(policy)
			return true
		}
		if strings.Contains(r.URL.Path, "/source-schedule") {
			centralCalls.Add(1)
			http.NotFound(w, r)
			return true
		}
		if r.Method == http.MethodPut && (strings.Contains(r.URL.Path, "/objects/") || strings.HasSuffix(r.URL.Path, "/catalog")) {
			uploads.Add(1)
		}
		return false
	}
	f.registryMu.Unlock()

	panel, err := os.MkdirTemp(root, "ps-")
	must(t, err)
	t.Cleanup(func() { must(t, os.RemoveAll(panel)) })
	if len(filepath.Join(panel, "console.sock")) >= 108 {
		t.Fatal("need a shorter admitted OUTPOST_TEST_ROOT for the Unix socket")
	}
	write := func(name string, value any) string {
		t.Helper()
		data, err := json.Marshal(value)
		must(t, err)
		path := filepath.Join(f.base, name)
		must(t, os.WriteFile(path, data, 0600))
		return path
	}
	profile := write("bootstrap.json", f.b)
	config := write("console.json", map[string]any{
		"format": "outpost-source-console-1", "port": 18765, "directory": panel, "op": binary, "revision": revision,
		"profiles": []map[string]string{{"id": "database", "label": "Database", "target": "Trusted", "bootstrap": profile}},
	})
	env := []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
	live := filepath.Join(f.base, "live.sqlite")

	type preparedVersion struct {
		manifest capture.PreparedExport
		digest   string
	}
	publish := func(marker string, sequence uint64) preparedVersion {
		t.Helper()
		name := "closed-" + marker
		proof := nativePreparedCommand(t, preparedSQLiteProducer, live, filepath.Join(f.tree, name), marker)
		var produced struct {
			SnapshotUnix, CompletedUnix int64
			LibraryVersion              string
		}
		must(t, json.Unmarshal(proof, &produced))
		if produced.LibraryVersion == "" {
			t.Fatal("native SQLite producer unavailable")
		}
		claim := capture.PreparedClaim{Sequence: sequence, Root: name, SnapshotUnix: produced.SnapshotUnix, CompletedUnix: produced.CompletedUnix}
		document, err := CreatePreparedManifest(ctx, f.b, claim, producer)
		must(t, err)
		m, err := capture.VerifyPreparedExport(document, f.b.Prepared.Trust, time.Now())
		must(t, err)
		if m.Sequence != sequence || m.SnapshotUnix != claim.SnapshotUnix || m.CompletedUnix != claim.CompletedUnix ||
			len(m.Files) != 1 || m.Files[0].Name != "application.sqlite" || m.Files[0].Bytes <= 0 {
			t.Fatal("unexpected signed export inventory")
		}
		next := filepath.Join(f.base, "next-export.json")
		must(t, os.WriteFile(next, document, 0600))
		must(t, os.Rename(next, f.b.Prepared.ManifestFile))
		return preparedVersion{m, storage.Hash(document)}
	}

	type driver func(string, preparedVersion) string
	serve := func(run func(driver)) {
		t.Helper()
		scoped, cancel := context.WithTimeout(ctx, 210*time.Second)
		defer cancel()
		server := exec.CommandContext(scoped, "python3", "-I", "-B", filepath.Join(scripts, "source_prepared_schedule_flow.py"),
			"serve", f.base, "--config", config, "--control-endpoint", f.server.URL, "--schedule-console")
		server.Dir, server.Env = f.base, env
		var log bytes.Buffer
		server.Stderr = &log
		server.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		server.Cancel = func() error { return syscall.Kill(-server.Process.Pid, syscall.SIGKILL) }
		server.WaitDelay = 5 * time.Second
		must(t, server.Start())
		done := make(chan error, 1)
		go func() { done <- server.Wait() }()
		defer func() {
			if scoped.Err() == nil {
				if err := syscall.Kill(-server.Process.Pid, syscall.SIGTERM); err != nil {
					t.Error("console stopped before shutdown", err)
				}
			}
			select {
			case err := <-done:
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
					t.Error("unexpected console exit", err)
				}
			case <-time.After(5 * time.Second):
				cancel()
				<-done
				t.Error("console shutdown timed out")
			}
			if t.Failed() {
				t.Logf("prepared schedule console stderr: %.1000s", log.String())
			}
		}()
		run(func(step string, version preparedVersion) string {
			t.Helper()
			cmd := exec.CommandContext(scoped, "python3", "-I", "-B", filepath.Join(scripts, "source_prepared_schedule_flow.py"),
				panel, step, fmt.Sprint(version.manifest.Sequence), fmt.Sprint(version.manifest.SnapshotUnix))
			cmd.Dir, cmd.Env = f.base, env
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("prepared schedule %s: %v, %.1400s", step, err, out)
			}
			id := strings.TrimSuffix(string(out), "\n")
			if !storage.ID(id) || string(out) != id+"\n" {
				t.Fatalf("invalid console generation at %s", step)
			}
			return id
		})
	}

	readHead := func(version preparedVersion, wantGeneration string, wantSequence, wantAttempts, wantRevision uint64, phase string) (state, ScheduleStatus) {
		t.Helper()
		a, err := Open(ctx, f.b, false)
		must(t, err)
		defer func() { must(t, a.Close()) }()
		s, err := a.load()
		must(t, err)
		status, err := a.ScheduleStatus(ctx)
		must(t, err)
		cp, err := capture.VerifyCheckpoint(s.Checkpoint, f.grant.Trust)
		must(t, err)
		saved, err := os.ReadFile(filepath.Join(panel, "database", fmt.Sprintf("%d.json", wantSequence)))
		must(t, err)
		if s.Phase != "COMPLETE" || s.Sequence != wantSequence || s.Generation != wantGeneration ||
			cp.Sequence != wantSequence || cp.Generation != wantGeneration || cp.Operation != version.digest ||
			cp.View != cp.Operation || cp.Receipt.Ingress != f.grant.Ingress || !bytes.Equal(saved, s.Checkpoint) {
			t.Fatal("panel history, prepared manifest and signed source checkpoint disagree")
		}
		if status.Phase != phase || status.Config.Enabled != (phase != "PAUSED") || status.Config.managed() || status.Config.Revision != wantRevision ||
			status.Config.IntervalSeconds != 900 || status.Config.RetrySeconds != 60 || status.Config.AttemptSeconds != 600 ||
			status.Attempts != wantAttempts || !storage.ID(status.PassID) || status.Operation != "" ||
			status.LastSequence != wantSequence || status.LastGeneration != wantGeneration {
			t.Fatalf("unexpected schedule readback: phase=%s revision=%d attempts=%d sequence=%d error=%s",
				status.Phase, status.Config.Revision, status.Attempts, status.LastSequence, status.ErrorCode)
		}
		backoff := status.RetryUnix - status.UpdatedUnix
		if (phase == "RETRY_WAIT" && (status.ErrorCode != "EXPORT_NOT_ADVANCED" || backoff < 58 || backoff > 60)) ||
			(phase != "RETRY_WAIT" && (status.RetryUnix != 0 || status.ErrorCode != "")) ||
			(phase == "READY" && status.NextUnix <= time.Now().Unix()) {
			t.Fatal("schedule did not persist the expected retry or next due time")
		}
		return s, status
	}

	inventory := func(want ...generation.InventoryEntry) {
		t.Helper()
		got, err := f.replica.Inventory(ctx)
		must(t, err)
		if !slices.Equal(got, want) {
			t.Fatal("unexpected receiver generation inventory")
		}
	}

	first := publish("1", 10)
	var firstHead, secondHead state
	var stalled ScheduleStatus
	var uploadsBeforeStall int64
	serve(func(drive driver) {
		firstID := drive("first", first)
		var firstStatus ScheduleStatus
		firstHead, firstStatus = readHead(first, firstID, 1, 1, 4, "READY")
		inventory(generation.InventoryEntry{Generation: firstID, Sequence: 1})
		uploadsBeforeStall = uploads.Load()
		if uploadsBeforeStall == 0 {
			t.Fatal("first pass made no receiver writes")
		}

		stallID := drive("stall", first)
		unchanged, status := readHead(first, stallID, 1, 2, 6, "RETRY_WAIT")
		stalled = status
		if stallID != firstID || stalled.PassID == firstStatus.PassID || uploads.Load() != uploadsBeforeStall ||
			!bytes.Equal(unchanged.Checkpoint, firstHead.Checkpoint) || !bytes.Equal(unchanged.Intent, firstHead.Intent) {
			t.Fatal("unchanged export replaced the head, skipped the admitted attempt or wrote receiver data")
		}
		inventory(generation.InventoryEntry{Generation: firstID, Sequence: 1})
	})

	var second preparedVersion
	serve(func(drive driver) {
		reopenedID := drive("reopened", first)
		reopened, reopenedStatus := readHead(first, reopenedID, 1, 2, 6, "RETRY_WAIT")
		if reopenedStatus != stalled || reopenedID != firstHead.Generation || uploads.Load() != uploadsBeforeStall ||
			!bytes.Equal(reopened.Checkpoint, firstHead.Checkpoint) || !bytes.Equal(reopened.Intent, firstHead.Intent) {
			t.Fatal("restarting the console changed the stalled schedule or signed head")
		}
		inventory(generation.InventoryEntry{Generation: reopenedID, Sequence: 1})

		pausedID := drive("pause", first)
		paused, pausedStatus := readHead(first, pausedID, 1, 2, 7, "PAUSED")
		if pausedID != reopenedID || pausedStatus.PassID != stalled.PassID || uploads.Load() != uploadsBeforeStall ||
			!bytes.Equal(paused.Checkpoint, firstHead.Checkpoint) {
			t.Fatal("pausing the stalled schedule changed the last accepted generation")
		}
		second = publish("2", 12)
		secondID := drive("second", second)
		var secondStatus ScheduleStatus
		secondHead, secondStatus = readHead(second, secondID, 2, 3, 8, "READY")
		if secondID == reopenedID || secondStatus.PassID == stalled.PassID || uploads.Load() <= uploadsBeforeStall ||
			len(firstHead.Previous) != 1 || len(secondHead.Previous) != 1 {
			t.Fatal("second export did not advance the admitted generation")
		}
		for id, before := range firstHead.Previous {
			if after, ok := secondHead.Previous[id]; !ok || after == before {
				t.Fatal("second export did not advance the same logical file")
			}
		}
		inventory(generation.InventoryEntry{Generation: reopenedID, Sequence: 1},
			generation.InventoryEntry{Generation: secondID, Sequence: 2})
	})
	if policyReads.Load() == 0 || centralCalls.Load() != 0 {
		t.Fatal("expected pinned policy readback without central schedule dispatch")
	}

	f.server.Close()
	for _, path := range []string{live, f.tree, f.b.Local.Volume.Root, f.b.Prepared.ManifestFile} {
		must(t, os.Rename(path, path+"-offline"))
	}
	for i, entry := range []struct {
		version preparedVersion
		head    state
	}{{first, firstHead}, {second, secondHead}} {
		marker := fmt.Sprint(i + 1)
		out := filepath.Join(f.base, "restore-"+marker)
		recovered, err := generation.RecoverMaterialized(ctx, f.replicaPath, entry.head.Generation, f.grant.Trust, f.owner, generation.RecoverySelection{}, out)
		must(t, err)
		want := entry.version.manifest.Files[0]
		file := filepath.Join(out, want.Name)
		data, err := os.ReadFile(file)
		must(t, err)
		if !recovered.CheckpointMatch || recovered.Generation != entry.head.Generation || recovered.Sequence != entry.head.Sequence ||
			recovered.Restored.Files != 1 || recovered.Restored.Bytes != want.Bytes || int64(len(data)) != want.Bytes || storage.Hash(data) != want.SHA256 {
			t.Fatal("restored bytes or receipt differ from signed export", marker)
		}
		nativePreparedCommand(t, preparedSQLiteRestore, file, marker)
	}
	t.Log("SOURCE_PREPARED_SCHEDULE_PASS stalled=true restart=true captures=2 restores=2")
}
