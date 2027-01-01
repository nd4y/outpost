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
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func TestSourcePreparedConsoleRestoresBothGenerations(t *testing.T) {
	if os.Getenv("OUTPOST_PREPARED_CONSOLE_FLOW") != "1" {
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
	var uploads atomic.Int64
	f.registryMu.Lock()
	f.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPut && (strings.Contains(r.URL.Path, "/objects/") || strings.HasSuffix(r.URL.Path, "/catalog")) {
			uploads.Add(1)
		}
		return false
	}
	f.registryMu.Unlock()

	pub, producer, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	f.b.Format = PreparedAgentFormat
	f.b.Profile.Consistency = "application"
	f.b.Prepared = &PreparedSource{
		Trust: capture.PreparedTrust{Profile: f.b.Profile.ID, Origin: f.b.Profile.Origin,
			Method: "sqlite-online-backup-v1", Producer: pub, MaxBytes: f.b.Profile.MaxSourceBytes, MaxFiles: 16},
		ManifestFile: filepath.Join(f.base, "current-export.json"),
	}
	// The production listener binds an absolute Unix socket pathname. Keep
	// this directory short even when the test framework uses long test names.
	panel, err := os.MkdirTemp(root, "pc-")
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
	type version struct {
		manifest capture.PreparedExport
		head     state
	}
	var versions []version
	for index, sequence := range []uint64{10, 12} {
		marker := fmt.Sprint(index + 1)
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
		publish := func(data []byte) {
			t.Helper()
			next := filepath.Join(f.base, "next-export.json")
			must(t, os.WriteFile(next, data, 0600))
			must(t, os.Rename(next, f.b.Prepared.ManifestFile))
		}
		publish(document)

		// The second console opens with the new pointer already in place.
		// The last completed export must still describe the first manifest.
		var prior capture.PreparedExport
		if index > 0 {
			prior = versions[0].manifest
		}
		before := uploads.Load()
		head := func() state {
			scoped, cancel := context.WithTimeout(ctx, 210*time.Second)
			defer cancel()
			server := exec.CommandContext(scoped, "python3", "-I", "-B", filepath.Join(scripts, "source_console.py"), "--config", config)
			server.Dir, server.Env = f.base, env
			var log bytes.Buffer
			server.Stderr = &log
			// A timeout must not leave the private CLI running after the server.
			server.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			server.Cancel = func() error { return syscall.Kill(-server.Process.Pid, syscall.SIGKILL) }
			server.WaitDelay = 5 * time.Second
			must(t, server.Start())
			done := make(chan error, 1)
			go func() {
				done <- server.Wait()
				cancel()
			}()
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
					t.Logf("prepared console stderr: %.1000s", log.String())
				}
			}()
			drive := func(step string) state {
				t.Helper()
				driver := exec.CommandContext(scoped, "python3", "-I", "-B", filepath.Join(scripts, "source_prepared_console_flow.py"),
					panel, step, fmt.Sprint(m.Sequence), fmt.Sprint(m.SnapshotUnix), fmt.Sprint(prior.Sequence), fmt.Sprint(prior.SnapshotUnix))
				driver.Dir, driver.Env = f.base, env
				out, err := driver.CombinedOutput()
				if err != nil {
					t.Fatalf("prepared console %s: %v, %.1400s", step, err, out)
				}
				a, err := Open(scoped, f.b, false)
				must(t, err)
				defer a.Close()
				s, err := a.load()
				must(t, err)
				cp, err := capture.VerifyCheckpoint(s.Checkpoint, f.grant.Trust)
				must(t, err)
				want := uint64(index + 1)
				if index == 1 && step != marker {
					want = 1
					if !bytes.Equal(versions[0].head.Checkpoint, s.Checkpoint) || !bytes.Equal(versions[0].head.Intent, s.Intent) {
						t.Fatal("restart or failed export changed the signed source head", step)
					}
				} else if cp.Operation != storage.Hash(document) {
					t.Fatal("wrong signed manifest selected", step)
				}
				saved, err := os.ReadFile(filepath.Join(panel, "database", fmt.Sprintf("%d.json", want)))
				must(t, err)
				if s.Phase != "COMPLETE" || s.Sequence != want || string(out) != s.Generation+"\n" ||
					cp.Sequence != s.Sequence || cp.Generation != s.Generation || cp.View != cp.Operation ||
					cp.Receipt.Ingress != f.grant.Ingress || !bytes.Equal(saved, s.Checkpoint) {
					t.Fatal("console history, signed export and verified receiver checkpoint disagree")
				}
				return s
			}
			if index == 1 {
				drive("reopened")
				// Replace only the producer's mutable pointer, never the frozen
				// manifest, console state, source journal or receiver records.
				bad := m
				bad.Signature = bytes.Clone(m.Signature)
				bad.Signature[0] ^= 1
				invalid, err := json.Marshal(bad)
				must(t, err)
				if _, err := capture.VerifyPreparedExport(invalid, f.b.Prepared.Trust, time.Now()); err == nil {
					t.Fatal("altered producer signature unexpectedly verified")
				}
				publish(invalid)
				drive("corrupt")
				publish(document)
				drive("check")
				if uploads.Load() != before {
					t.Fatal("restart, failed capture or status check sent data")
				}
			}
			got := drive(marker)
			if index == 0 {
				count := uploads.Load()
				same := drive("unchanged")
				if uploads.Load() != count || !bytes.Equal(got.Checkpoint, same.Checkpoint) || !bytes.Equal(got.Intent, same.Intent) {
					t.Fatal("unchanged export started a new operation or sent data")
				}
			}
			return got
		}()
		if uploads.Load() <= before || len(head.Previous) != 1 {
			t.Fatal("missing transfer or unexpected application lineage")
		}
		versions = append(versions, version{m, head})
	}
	for id, first := range versions[0].head.Previous {
		if second, ok := versions[1].head.Previous[id]; !ok || second == first {
			t.Fatal("new export did not advance the original logical file")
		}
	}

	f.server.Close()
	for _, path := range []string{live, f.tree, f.b.Local.Volume.Root, f.b.Prepared.ManifestFile} {
		must(t, os.Rename(path, path+"-offline"))
	}
	for index, v := range versions {
		marker := fmt.Sprint(index + 1)
		out := filepath.Join(f.base, "restore-"+marker)
		recovered, err := generation.RecoverMaterialized(ctx, f.replicaPath, v.head.Generation, f.grant.Trust, f.owner, generation.RecoverySelection{}, out)
		must(t, err)
		want := v.manifest.Files[0]
		file := filepath.Join(out, "application.sqlite")
		data, err := os.ReadFile(file)
		must(t, err)
		if !recovered.CheckpointMatch || recovered.Generation != v.head.Generation || recovered.Sequence != v.head.Sequence ||
			recovered.Restored.Files != 1 || recovered.Restored.Bytes != want.Bytes || int64(len(data)) != want.Bytes || storage.Hash(data) != want.SHA256 {
			t.Fatal("restored bytes or receipt differ from signed export", marker)
		}
		var verified struct {
			Marker, Rows int
			Integrity    string
		}
		must(t, json.Unmarshal(nativePreparedCommand(t, preparedSQLiteRestore, file, marker), &verified))
		if verified.Marker != index+1 || verified.Rows != 512 || verified.Integrity != "ok" {
			t.Fatal("restored SQLite version not verified", marker)
		}
	}
	t.Log("SOURCE_PREPARED_CONSOLE_PASS unchanged=true restart=true captures=2 restores=2")
}
