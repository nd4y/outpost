package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

func TestCLIExternalRestoreReadsOnlySelectedCloudDependencies(t *testing.T) {
	checkExternalRecoveryFixture(t, "")
}

func checkExternalRecoveryFixture(t *testing.T, consoleFlow string) {
	t.Helper()
	for _, protocol := range []string{"s3", "webdav"} {
		t.Run(protocol, func(t *testing.T) {
			// Publication and failure fixtures include durable writes on rotational test volumes.
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			root := teststore.Root(t)
			var console externalConsoleFixture
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			if consoleFlow != "" {
				resolved, err := filepath.EvalSymlinks(root)
				must(err)
				root = resolved
			}
			write := func(name string, value any) string {
				t.Helper()
				raw, err := json.Marshal(value)
				must(err)
				path := filepath.Join(root, name)
				must(os.WriteFile(path, raw, 0600))
				return path
			}
			owner, err := filekit.NewOwner()
			must(err)
			writer, signing, err := ed25519.GenerateKey(rand.Reader)
			must(err)
			maintenance, _, err := ed25519.GenerateKey(rand.Reader)
			must(err)
			trust := generation.Trust{Domain: owner.Domain, Repository: storage.Hash([]byte("external-recovery-repository")), Epoch: 1, Writer: writer, Maintenance: maintenance}
			namespace := storage.Hash([]byte(trust.Domain + "/" + trust.Repository))
			auditDir := filepath.Join(root, "restore-audit")
			operation := storage.Hash([]byte(protocol + "/selected-restore"))
			eventPath := filepath.Join(auditDir, operation+".json")
			var observeAdmission atomic.Bool
			atFirstGET := make(chan []byte, 1)
			var invalidWrite atomic.Bool
			var raceArmed atomic.Bool
			var temporaryFault atomic.Bool
			var hidePayload, payloadRequested atomic.Bool
			payloadParts := make(map[string]bool)
			stageReady := make(chan struct{})
			resume := make(chan struct{})
			server := teststore.New(t, teststore.Options{Kind: protocol, Namespace: namespace, Logins: map[string]teststore.Login{
				"fixture-writer": {Secret: "synthetic-write-secret"},
				"fixture-reader": {Secret: "synthetic-read-secret"},
			}, Before: func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
				if actor == "fixture-reader" && r.Method != http.MethodGet {
					invalidWrite.Store(true)
					w.WriteHeader(http.StatusForbidden)
					return true
				}
				if consoleFlow != "" && actor == "fixture-reader" && console.record(r.Context(), key) {
					return true
				}
				if actor == "fixture-reader" && observeAdmission.CompareAndSwap(true, false) {
					// Capture the file before returning any bytes. Check it on the test goroutine.
					event, _ := os.ReadFile(eventPath)
					atFirstGET <- event
				}
				if actor == "fixture-reader" && temporaryFault.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return true
				}
				if actor == "fixture-reader" && hidePayload.Load() && payloadParts[key] {
					payloadRequested.Store(true)
					w.WriteHeader(http.StatusNotFound)
					return true
				}
				if actor == "fixture-reader" && raceArmed.Load() {
					staging, _ := filepath.Glob(filepath.Join(root, ".outpost-restore-*"))
					if len(staging) != 0 && raceArmed.CompareAndSwap(true, false) {
						close(stageReady)
						select {
						case <-resume:
						case <-r.Context().Done():
							return true
						}
					}
				}
				return false
			}})
			profile := storage.Profile{Kind: protocol, Endpoint: server.Endpoint(), Namespace: namespace, MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 1000, Attempts: 1, TimeoutMillis: 2000, CredentialScope: "namespace", NoDelete: true}
			if consoleFlow != "" {
				// Allow the form round trip while the final part is held. The
				// 60-second end-to-end deadline remains the same.
				profile.TimeoutMillis = 10000
			}
			if protocol == "s3" {
				profile.Region = server.Options.Region
			}
			backend, err := storage.New(profile, storage.Credentials{Access: "fixture-writer", Secret: "synthetic-write-secret", ExpiresUnix: time.Now().Add(time.Minute).Unix()}, server.Roots)
			must(err)
			defer backend.Close()
			sourceDir, replicaDir := filepath.Join(root, "source"), filepath.Join(root, "replica")
			source, err := filekit.OpenStore(sourceDir, owner, true)
			must(err)
			must(os.Mkdir(replicaDir, 0700))
			replica, err := generation.Open(replicaDir, trust, true)
			must(err)
			defer source.Close()
			defer replica.Close()
			primary := filepath.Join(root, "original")
			unrelatedPath := filepath.Join(root, "unrelated")
			must(os.WriteFile(unrelatedPath, []byte("unrelated synthetic data"), 0600))
			unrelated, err := source.Backup(ctx, unrelatedPath, filekit.BackupOptions{Names: []string{"other/file"}})
			must(err)
			var previous, unrelatedRoot, requiredRoot string
			var selectedKit generation.Kit
			var checkpoints, versions []string
			var payloads [][]byte
			var selectedFile string
			for seq := range 2 {
				var data []byte
				if consoleFlow != "" && seq == 1 {
					data = consoleTwoBlockPayload(payloads[0])
				} else {
					data = make([]byte, 104<<10)
					_, err := rand.Read(data)
					must(err)
				}
				must(os.WriteFile(primary, data, 0600))
				// Establish the source metadata we verify on restore even when
				// the calling process restricts new files with umask 0077.
				must(os.Chmod(primary, 0640))
				info, err := os.Stat(primary)
				must(err)
				if info.Mode().Perm() != 0640 {
					t.Fatal("cannot prepare source permission fixture")
				}
				opts := filekit.BackupOptions{Names: []string{"private/данные", "outside-alias"}}
				if consoleFlow != "" && seq > 0 {
					// Preserve the logical file identity across its two independent versions.
					opts.File, opts.Previous = selectedFile, versions[seq-1]
				}
				version, err := source.Backup(ctx, primary, opts)
				must(err)
				if consoleFlow != "" && seq > 0 && (version.File != selectedFile || version.Version == versions[seq-1]) {
					t.Fatal("expected a second version of the same selected file")
				}
				selectedFile = version.File
				checkpoint, err := generation.Seal(ctx, source, []string{version.Version, unrelated.Version}, replica, generation.Catalog{Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: 1, Sequence: uint64(seq + 1), Parent: previous, SnapshotUnix: int64(seq + 1), Policy: 1}, signing)
				must(err)
				raw, err := replica.Catalog(ctx, checkpoint)
				must(err)
				catalog, err := generation.VerifyCatalog(raw, trust)
				must(err)
				for _, kit := range catalog.Kits {
					if kit.Version == unrelated.Version {
						unrelatedRoot = kit.Root.ID
					} else if kit.Version == version.Version {
						requiredRoot = kit.Root.ID
						selectedKit = kit
					}
				}
				refs, err := generation.Dependencies(raw, trust)
				must(err)
				for _, ref := range refs {
					object, err := replica.ReadObject(ctx, checkpoint, ref)
					must(err)
					must(backend.PutBlob(ctx, ref, object))
				}
				must(backend.Publish(ctx, raw, trust))
				if consoleFlow != "" {
					console.expect(t, source, server, catalog, checkpoint, version.Version, info.ModTime())
				}
				previous = checkpoint
				checkpoints, versions, payloads = append(checkpoints, checkpoint), append(versions, version.Version), append(payloads, data)
			}
			// Identify the physical payload parts independently of the listing.
			// Leave catalog, envelope and descriptor parts readable.
			for _, version := range []string{versions[0], versions[1], unrelated.Version} {
				_, d, err := source.LoadVersion(version)
				must(err)
				for _, block := range d.Blocks {
					blob, err := backend.Descriptor(ctx, generation.Object(block.Object))
					must(err)
					for _, part := range blob.Parts {
						payloadParts["part-"+part.ID] = true
					}
				}
			}
			must(replica.Close())
			must(source.Close())
			must(os.Rename(sourceDir, sourceDir+"-unavailable"))
			must(os.Rename(replicaDir, replicaDir+"-unavailable"))
			must(os.Rename(primary, primary+"-unavailable"))
			must(os.Rename(unrelatedPath, unrelatedPath+"-unavailable"))
			owner.SigningKey = nil
			ownerFile := filepath.Join(root, "recovery-owner.json")
			must(filekit.WriteOwner(ownerFile, owner))
			trustFile := write("trust.json", trust)
			credentials := write("credential.json", map[string]any{"access": "fixture-reader", "secret": "synthetic-read-secret", "expiresUnix": time.Now().Add(time.Minute).Unix()})
			ca := filepath.Join(root, "ca.pem")
			must(os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.HTTP.Certificate().Raw}), 0600))
			reader := externalRecoveryProfile{Format: externalRecoveryFormat, Target: profile.ID(), Profile: profile, CredentialFile: credentials, CAFile: ca}
			readerFile := write("reader.json", reader)
			current := os.Getenv("OUTPOST_EXTERNAL_RECOVERY_CLI")
			invoke := func(id, dest string, extra ...string) (generation.RecoveryReceipt, int) {
				t.Helper()
				args := []string{"restore-external", "--bootstrap", readerFile, "--key", ownerFile, "--trust", trustFile, "--generation", id, "--output", dest}
				args = append(args, extra...)
				if current == "" {
					value, err := run(ctx, args)
					if err != nil {
						_, code := failure(err)
						return generation.RecoveryReceipt{}, code
					}
					return value.(generation.RecoveryReceipt), 0
				}
				cmd := exec.CommandContext(ctx, current, args...)
				raw, err := cmd.Output()
				if err != nil {
					var exit *exec.ExitError
					if !errors.As(err, &exit) || len(raw) != 0 {
						t.Fatal("external recovery did not return a stable CLI failure", err)
					}
					var failure struct {
						Format string
						Error  struct {
							Code     string
							ExitCode int
						}
					}
					must(json.Unmarshal(exit.Stderr, &failure))
					if failure.Format != "outpost-cli-1" || failure.Error.Code == "" || failure.Error.ExitCode != exit.ExitCode() ||
						bytes.Contains(exit.Stderr, []byte("synthetic-read-secret")) || bytes.Contains(exit.Stderr, []byte(server.Endpoint())) {
						t.Fatal("unexpected failure envelope or disclosed recovery details")
					}
					return generation.RecoveryReceipt{}, exit.ExitCode()
				}
				var out struct {
					Format string
					Result generation.RecoveryReceipt
				}
				must(json.Unmarshal(raw, &out))
				if out.Format != "outpost-cli-1" || bytes.Contains(raw, []byte("private/")) || bytes.Contains(raw, []byte("synthetic-read-secret")) {
					t.Fatal("unexpected receipt or disclosed recovery details")
				}
				return out.Result, 0
			}
			verify := func(dir string, index int) {
				t.Helper()
				path := filepath.Join(dir, "private/данные")
				data, err := os.ReadFile(path)
				must(err)
				a, err := os.Stat(path)
				must(err)
				b, err := os.Stat(filepath.Join(dir, "outside-alias"))
				must(err)
				if !bytes.Equal(data, payloads[index]) || a.Mode().Perm() != 0640 || !os.SameFile(a, b) {
					t.Fatal("external recovery changed bytes, mode or hardlink")
				}
			}
			if consoleFlow != "" {
				inputs := externalConsoleReader{root, consoleFlow, current, readerFile, ownerFile, trustFile}
				for i := range checkpoints {
					output := console.restore(t, ctx, server, i, inputs)
					verify(output, i)
				}
				if invalidWrite.Load() {
					t.Fatal("external console attempted a non-GET storage request")
				}
				t.Log("EXTERNAL_RECOVERY_CONSOLE_PASS " + protocol)
				return
			}
			audit := func(id, suffix, state string, wantCode int) storage.GenerationAudit {
				t.Helper()
				path := filepath.Join(root, "audit-"+suffix+".json")
				args := []string{"audit-external", "--bootstrap", readerFile, "--trust", trustFile, "--generation", id, "--output", path}
				code := 0
				if current == "" {
					if _, err := run(ctx, args); err != nil {
						_, code = failure(err)
					}
				} else {
					cmd := exec.CommandContext(ctx, current, args...)
					if _, err := cmd.Output(); err != nil {
						var exit *exec.ExitError
						if !errors.As(err, &exit) {
							t.Fatal(err)
						}
						code = exit.ExitCode()
					}
				}
				if code != wantCode {
					t.Fatal("audit exit code differs", state, code, wantCode)
				}
				info, err := os.Stat(path)
				must(err)
				raw, err := os.ReadFile(path)
				must(err)
				var report storage.GenerationAudit
				must(json.Unmarshal(raw, &report))
				if info.Mode().Perm() != 0600 || report.Format != storage.GenerationAuditFormat || report.Generation != id ||
					report.Target != profile.ID() || report.State != state || report.FinishedUnix < report.StartedUnix ||
					bytes.Contains(raw, []byte(server.Endpoint())) || bytes.Contains(raw, []byte("synthetic-read-secret")) {
					t.Fatal("invalid or private audit evidence", report)
				}
				return report
			}
			private := filepath.Join(root, "owner-lists")
			must(os.Mkdir(private, 0700))
			readOnly := func(args ...string) any {
				t.Helper()
				if current == "" {
					value, err := run(ctx, args)
					must(err)
					return value
				}
				cmd := exec.CommandContext(ctx, current, args...)
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				raw, err := cmd.Output()
				must(err)
				var out struct {
					Format string
					Result json.RawMessage
				}
				must(json.Unmarshal(raw, &out))
				if out.Format != "outpost-cli-1" || len(out.Result) == 0 || stderr.Len() != 0 || bytes.Contains(raw, []byte("private/")) ||
					bytes.Contains(raw, []byte("outside-alias")) || bytes.Contains(raw, []byte("other/file")) || bytes.Contains(raw, []byte("synthetic-read-secret")) {
					t.Fatal("invalid recovery envelope or private output")
				}
				return out.Result
			}
			hidePayload.Store(true)
			listed := make([]string, len(checkpoints))
			for i, id := range checkpoints {
				dest := filepath.Join(private, id+".json")
				summary := readOnly("list-external", "--bootstrap", readerFile, "--key", ownerFile, "--trust", trustFile, "--generation", id, "--output", dest)
				view := readPrivateRecoveryList(t, dest, id, 2, summary)
				if payloadRequested.Load() || view.Epoch != trust.Epoch || view.Sequence != uint64(i+1) || view.SnapshotUnix != int64(i+1) ||
					(i == 0 && view.ParentCheckpoint != "") || (i == 1 && view.ParentCheckpoint != checkpoints[0]) {
					t.Fatal("listing required payload or returned the wrong snapshot")
				}
				for _, entry := range view.Entries {
					if slices.Contains(entry.Names, "private/данные") {
						if listed[i] != "" || entry.Kind != "file" || entry.Size != int64(len(payloads[i])) ||
							len(entry.Names) != 2 || !slices.Contains(entry.Names, "outside-alias") {
							t.Fatal("external listing lost the selected file metadata")
						}
						listed[i] = entry.Version
					} else if entry.File != unrelated.File || entry.Version != unrelated.Version || !slices.Equal(entry.Names, []string{"other/file"}) {
						t.Fatal("external listing changed the other file")
					}
				}
				if listed[i] != versions[i] {
					t.Fatal("original name did not identify the selected version")
				}
			}
			unreadable := filepath.Join(root, "missing-payload")
			if _, code := invoke(checkpoints[1], unreadable, "--version", listed[1]); code != 4 || !payloadRequested.Load() {
				t.Fatal("metadata-only result was mistaken for a readable version")
			}
			hidePayload.Store(false)
			if _, err := os.Lstat(unreadable); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("missing payload published a recovery destination")
			}
			healthy := audit(checkpoints[1], "healthy", "VERIFIED_CIPHERTEXT", 0)
			if healthy.ExpectedObjects == nil || *healthy.ExpectedObjects == 0 || healthy.VerifiedObjects != *healthy.ExpectedObjects || healthy.FailureStage != "" {
				t.Fatal("complete audit lacked full closure", healthy)
			}
			healthPath := filepath.Join(root, "audit-healthy.json")
			originalReport, err := os.ReadFile(healthPath)
			must(err)
			beforeAudit := server.Snapshot().Requests
			audit(checkpoints[1], "healthy", "VERIFIED_CIPHERTEXT", 5)
			retainedReport, err := os.ReadFile(healthPath)
			must(err)
			if server.Snapshot().Requests != beforeAudit || !bytes.Equal(originalReport, retainedReport) {
				t.Fatal("audit replay changed the accepted local report")
			}
			unknown := audit(storage.Hash([]byte("unknown checkpoint")), "missing-marker", "MISSING", 4)
			if unknown.ExpectedObjects != nil || unknown.VerifiedObjects != 0 || unknown.FailureStage != "CATALOG" {
				t.Fatal("missing marker produced catalog evidence", unknown)
			}
			temporaryFault.Store(true)
			unavailable := audit(checkpoints[1], "unavailable", "UNAVAILABLE", 7)
			temporaryFault.Store(false)
			if unavailable.ExpectedObjects != nil || unavailable.VerifiedObjects != 0 {
				t.Fatal("transient error produced verified bytes", unavailable)
			}
			empty := write("empty-selection.json", generation.RecoverySelection{})
			unsafe := write("unsafe-selection.json", generation.RecoverySelection{Directory: "../outside"})
			rejected := filepath.Join(root, "invalid-selection")
			for _, selectors := range [][]string{
				{"--input", empty},
				{"--input", unsafe},
				{"--archive-plan=", "--archive-plan-sha256="},
				{"--version="},
				{"--version", versions[0], "--version", versions[1]},
				{"--input", empty, "--version", versions[1]},
			} {
				before := server.Snapshot().Requests
				if _, code := invoke(checkpoints[1], rejected, selectors...); code != 2 || server.Snapshot().Requests != before {
					t.Fatal("invalid selection reached external storage or returned an unexpected status", code)
				}
				if _, err := os.Lstat(rejected); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("invalid selection published output", err)
				}
			}
			full := filepath.Join(root, "full")
			result, code := invoke(checkpoints[1], full)
			if code != 0 || !result.CheckpointMatch || result.Restored.Files != 2 || result.Generation != checkpoints[1] {
				t.Fatal("complete external recovery failed", code, result)
			}
			verify(full, 1)
			before := server.Snapshot().Requests
			if _, code = invoke(checkpoints[1], full); code != 5 || server.Snapshot().Requests != before {
				t.Fatal("existing destination was used", code)
			}
			verify(full, 1)
			raceDest := filepath.Join(root, "concurrent-output")
			raceArmed.Store(true)
			completed := make(chan int, 1)
			go func() {
				defer close(completed)
				_, code := invoke(checkpoints[1], raceDest, "--version", versions[1])
				completed <- code
			}()
			select {
			case <-stageReady:
			case <-ctx.Done():
				t.Fatal("restore did not reach its staged payload read")
			}
			must(os.Mkdir(raceDest, 0700))
			sentinel := filepath.Join(raceDest, "concurrent-owner")
			must(os.WriteFile(sentinel, []byte("retain"), 0600))
			close(resume)
			if code := <-completed; code != 5 {
				t.Fatal("concurrent output did not prevent publication", code)
			}
			got, err := os.ReadFile(sentinel)
			must(err)
			entries, err := os.ReadDir(raceDest)
			must(err)
			staging, err := filepath.Glob(filepath.Join(root, ".outpost-restore-*"))
			must(err)
			if string(got) != "retain" || len(entries) != 1 || len(staging) != 0 {
				t.Fatal("concurrent owner output or staging lifecycle changed")
			}
			selection := write("directory-selection.json", generation.RecoverySelection{Directory: "private"})
			directory := filepath.Join(root, "directory")
			result, code = invoke(checkpoints[1], directory, "--input", selection)
			if code != 0 || result.Restored.Files != 1 || result.Restored.Aliases != 0 {
				t.Fatal("directory recovery failed", code, result)
			}
			selected, err := os.ReadFile(filepath.Join(directory, "private/данные"))
			must(err)
			if !bytes.Equal(selected, payloads[1]) {
				t.Fatal("directory selection returned another version")
			}
			if _, err = os.Stat(filepath.Join(directory, "outside-alias")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("directory selection escaped into another alias", err)
			}
			unrelatedDescriptor := server.Path("blob-" + unrelatedRoot)
			descriptorBytes, err := os.ReadFile(unrelatedDescriptor)
			must(err)
			must(os.Remove(unrelatedDescriptor))
			missing := audit(checkpoints[1], "missing-dependency", "MISSING", 4)
			if missing.ExpectedObjects == nil || missing.VerifiedObjects >= *missing.ExpectedObjects || missing.FailedObject != unrelatedRoot || missing.FailureStage != "DEPENDENCY" {
				t.Fatal("audit did not isolate the missing dependency", missing)
			}
			var selectedReads int
			for i, id := range checkpoints {
				dest := filepath.Join(root, "selected-"+id)
				before = server.Snapshot().Requests
				result, code = invoke(id, dest, "--version", listed[i])
				selectedReads = server.Snapshot().Requests - before
				if code != 0 || !result.CheckpointMatch || result.Restored.Files != 1 || result.Generation != id {
					t.Fatal("selected recovery needed unrelated object", code, result)
				}
				verify(dest, i)
			}
			// Compare against the last unaudited read while the unrelated root is still missing.
			must(os.Mkdir(auditDir, 0700))
			auditedDest := filepath.Join(root, "audited-selected")
			auditedArgs := append([]string{"--version", listed[1]}, recoveryAuditArgs(auditDir, operation)...)
			before = server.Snapshot().Requests
			observeAdmission.Store(true)
			result, code = invoke(checkpoints[1], auditedDest, auditedArgs...)
			if code != 0 || !result.CheckpointMatch || result.Generation != checkpoints[1] || result.Restored.Files != 1 {
				t.Fatal("audited external recovery failed", code, result)
			}
			if reads := server.Snapshot().Requests - before; selectedReads <= 0 || reads != selectedReads {
				t.Fatal("local restore audit changed cloud request count", reads, selectedReads)
			}
			verify(auditedDest, 1)
			event := readRecoveryAuditEvent(t, auditDir, ownerFile, operation, "restore-external", checkpoints[1], "SELECTED", "COMPLETE",
				listed[1], "private/", "outside-alias", "other/file", "fixture-reader", "synthetic-read-secret", server.Endpoint())
			var admitted, finished map[string]any
			select {
			case captured := <-atFirstGET:
				must(json.Unmarshal(captured, &admitted))
			default:
				t.Fatal("no admission observation at first cloud GET")
			}
			must(json.Unmarshal(event, &finished))
			if admitted["result"] != "ADMITTED" || (admitted["completedUnix"] != nil && admitted["completedUnix"] != float64(0)) {
				t.Fatal("first cloud GET was not preceded by an open audit event")
			}
			delete(admitted, "completedUnix")
			delete(finished, "completedUnix")
			admitted["result"] = "COMPLETE"
			if !reflect.DeepEqual(admitted, finished) {
				t.Fatal("restore operation identity changed after admission")
			}
			// A fresh output path isolates operation replay from ordinary no-overwrite checks.
			replayDest := filepath.Join(root, "replayed-selected")
			before = server.Snapshot().Requests
			if _, code = invoke(checkpoints[1], replayDest, auditedArgs...); code != 5 || server.Snapshot().Requests != before {
				t.Fatal("replayed restore was not rejected before cloud access", code)
			}
			retained, err := os.ReadFile(eventPath)
			must(err)
			if _, err := os.Lstat(replayDest); !errors.Is(err, os.ErrNotExist) || !bytes.Equal(retained, event) {
				t.Fatal("replayed restore changed the output or existing audit event")
			}
			// The selected kit must be exportable without the other file's root.
			kit := filepath.Join(private, "kit")
			export := []string{"export-external-kit", "--bootstrap", readerFile, "--key", ownerFile, "--trust", trustFile,
				"--generation", checkpoints[1], "--version", listed[1], "--output"}
			checkExportedKit(t, kit, checkpoints[1], selectedKit, readOnly(append(export, kit)...))
			must(os.WriteFile(unrelatedDescriptor, descriptorBytes, 0600))
			failed := filepath.Join(root, "unpublished")
			if _, code = invoke(storage.Hash([]byte("unknown checkpoint")), failed); code != 4 {
				t.Fatal("unknown checkpoint did not fail closed", code)
			}
			raw, err := os.ReadFile(server.Path("blob-" + requiredRoot))
			must(err)
			var descriptor storage.Blob
			must(json.Unmarshal(raw, &descriptor))
			if len(descriptor.Parts) == 0 {
				t.Fatal("missing fixture descriptor parts")
			}
			part := server.Path("part-" + descriptor.Parts[0].ID)
			original, err := os.ReadFile(part)
			must(err)
			changed := bytes.Clone(original)
			changed[0] ^= 1
			must(os.WriteFile(part, changed, 0600))
			corrupt := audit(checkpoints[1], "corrupt", "INVALID_CONTENT", 4)
			if corrupt.ExpectedObjects == nil || corrupt.VerifiedObjects >= *corrupt.ExpectedObjects || corrupt.FailedObject != requiredRoot {
				t.Fatal("audit failed to bind corrupt required data", corrupt)
			}
			if _, code = invoke(checkpoints[1], failed, "--version", versions[1]); code != 4 {
				t.Fatal("corrupt required part did not fail closed", code)
			}
			rejectedKit := filepath.Join(private, "corrupt")
			_, exportErr := run(ctx, append(export, rejectedKit))
			if reason, status := failure(exportErr); reason != "INCOMPLETE_OR_CORRUPT" || status != 4 {
				t.Fatal("export did not identify a corrupt required part", reason, status)
			}
			if _, err := os.Lstat(rejectedKit); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("export published an incomplete kit")
			}
			must(os.WriteFile(part, original, 0600))
			must(os.Remove(server.Path("blob-" + requiredRoot)))
			if _, code = invoke(checkpoints[1], failed, "--version", versions[1]); code != 4 {
				t.Fatal("missing required object did not fail closed", code)
			}
			if _, err = os.Lstat(failed); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("incomplete output was published", err)
			}
			// Restore with only the detached kit and recovery key, while the
			// required cloud object is missing. No HTTP request is permitted.
			detached := filepath.Join(private, "restored")
			hidePayload.Store(true)
			before = server.Snapshot().Requests
			readOnly("restore-kit", "--store", kit, "--key", ownerFile, "--version", listed[1], "--output", detached)
			hidePayload.Store(false)
			verify(detached, 1)
			if _, err := os.Lstat(filepath.Join(detached, "other")); !errors.Is(err, os.ErrNotExist) || server.Snapshot().Requests != before {
				t.Fatal("detached recovery included another file or contacted cloud storage")
			}
			write("credential.json", map[string]any{"access": "fixture-reader", "secret": "synthetic-wrong-secret", "expiresUnix": time.Now().Add(time.Minute).Unix()})
			denied := audit(checkpoints[0], "denied", "DENIED", 3)
			if denied.ExpectedObjects != nil || denied.VerifiedObjects != 0 {
				t.Fatal("denial produced verified bytes", denied)
			}
			if _, code = invoke(checkpoints[0], failed, "--version", versions[0]); code != 3 {
				t.Fatal("wrong credentials did not fail closed", code)
			}
			reader.Profile.Namespace = storage.Hash([]byte("wrong-external-domain"))
			reader.Target = reader.Profile.ID()
			write("reader.json", reader)
			before = server.Snapshot().Requests
			if _, code = invoke(checkpoints[1], failed); code != 3 || server.Snapshot().Requests != before {
				t.Fatal("foreign namespace reached storage", code)
			}
			if invalidWrite.Load() {
				t.Fatal("read-only recovery attempted a remote write")
			}
			if current != "" {
				t.Log("EXTERNAL_RESTORE_CLI_PASS: native read-only CLI restored whole and selected old/new versions without the source or a temporary replica")
				t.Log("EXTERNAL_AUDIT_CLI_PASS: native CLI authenticated ciphertext closure and distinguished missing, corrupt, denied and unavailable observations")
			}
		})
	}
}
