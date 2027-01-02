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
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"github.com/nd4y/outpost/internal/upload"
)

func TestCLIArchiveRetrievalRestartsExpiresAndRestoresSelectedVersion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	root := teststore.Root(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		must(os.WriteFile(path, raw, 0600))
		return path
	}
	writeJSON := func(name string, value any) string {
		t.Helper()
		raw, err := json.Marshal(value)
		must(err)
		return write(name, raw)
	}
	owner, err := filekit.NewOwner()
	must(err)
	writer, writerKey, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	maintenance, _, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	planner, plannerKey, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	trust := generation.Trust{Domain: owner.Domain, Repository: storage.Hash([]byte(t.Name())), Epoch: 1, Writer: writer, Maintenance: maintenance}
	namespace := storage.Hash([]byte(trust.Domain + "/" + trust.Repository))
	secret := "fixture-" + storage.Hash([]byte(t.Name()))
	const class = "ARCHIVE_TEST"
	const pending = `ongoing-request="true"`
	expiry := func(at time.Time) string {
		return `ongoing-request="false", expiry-date="` + at.UTC().Format(http.TimeFormat) + `"`
	}
	var server *teststore.Server
	var lock sync.Mutex
	var expireAfterHead, deniedPart string
	states := map[string]string{}
	posts := map[string]int{}
	coldGets, gets, heads := 0, 0, 0
	dropNext := true
	server = teststore.New(t, teststore.Options{
		Kind: "s3", Namespace: namespace, Logins: map[string]teststore.Login{"fixture": {Secret: secret}},
		Before: func(w http.ResponseWriter, r *http.Request, _, key string, body []byte) bool {
			lock.Lock()
			defer lock.Unlock()
			state, cold := states[key]
			switch r.Method {
			case http.MethodHead:
				heads++
				if !cold {
					return false
				}
				info, err := os.Stat(server.Path(key))
				if err != nil {
					w.WriteHeader(http.StatusNotFound)
					return true
				}
				w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
				w.Header().Set("X-Amz-Storage-Class", class)
				if state != "" {
					w.Header().Set("X-Amz-Restore", state)
				}
				w.WriteHeader(http.StatusOK)
				if key == expireAfterHead {
					// The HEAD response still advertises a usable window.
					states[key] = expiry(time.Now().Add(-time.Minute))
					expireAfterHead = ""
				}
				return true
			case http.MethodPost:
				if !cold || r.URL.RawQuery != "restore=" || !bytes.Contains(body, []byte("<Days>2</Days>")) ||
					!bytes.Contains(body, []byte("<Tier>Bulk</Tier>")) {
					w.WriteHeader(http.StatusBadRequest)
					return true
				}
				posts[key]++
				states[key] = pending
				if dropNext {
					dropNext = false
					connection, _, err := http.NewResponseController(w).Hijack()
					if err == nil {
						_ = connection.Close()
						return true
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					return true
				}
				w.WriteHeader(http.StatusAccepted)
				return true
			case http.MethodGet:
				gets++
				if cold {
					coldGets++
				}
				rawExpiry := strings.TrimSuffix(strings.TrimPrefix(state, `ongoing-request="false", expiry-date="`), `"`)
				expires, err := http.ParseTime(rawExpiry)
				if cold && (err != nil || !expires.After(time.Now())) {
					deniedPart = key
					w.WriteHeader(http.StatusForbidden)
					return true
				}
			}
			return false
		},
	})
	profile := storage.Profile{Kind: "s3", Endpoint: server.Endpoint(), Namespace: namespace, Region: server.Options.Region, MaxObjectBytes: 64 << 10,
		Concurrency: 1, RequestsPerSecond: 1000, Attempts: 3, TimeoutMillis: 2000, CredentialScope: "namespace", NoDelete: true}
	expires := time.Now().Add(5 * time.Minute).Unix()
	backend, err := storage.New(profile, storage.Credentials{Access: "fixture", Secret: secret, ExpiresUnix: expires}, server.Roots)
	must(err)
	defer backend.Close()
	sourcePath, replicaPath := filepath.Join(root, "source"), filepath.Join(root, "replica")
	source, err := filekit.OpenStore(sourcePath, owner, true)
	must(err)
	defer source.Close()
	must(os.Mkdir(replicaPath, 0700))
	replica, err := generation.Open(replicaPath, trust, true)
	must(err)
	defer replica.Close()
	// Keep the source stat and user attribute independent of the encrypted descriptors.
	const tag = "user.outpost-archive"
	writeSource := func(name string, data []byte, mode os.FileMode, nanos int64) (string, os.FileInfo) {
		t.Helper()
		path := write(name, data)
		stamp := time.Unix(1700000000, nanos)
		must(os.Chmod(path, mode))
		must(syscall.Setxattr(path, tag, []byte(name), 0))
		must(os.Chtimes(path, stamp, stamp))
		info, err := os.Lstat(path)
		must(err)
		if !info.Mode().IsRegular() || info.Mode() != mode || !info.ModTime().Equal(stamp) {
			t.Fatal("archive source did not preserve the requested attributes")
		}
		return path, info
	}
	checkAttrs := func(path string, want os.FileInfo) {
		t.Helper()
		info, err := os.Lstat(path)
		must(err)
		got, original := info.Sys().(*syscall.Stat_t), want.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode() != want.Mode() || !info.ModTime().Equal(want.ModTime()) ||
			got.Uid != original.Uid || got.Gid != original.Gid || got.Nlink != original.Nlink {
			t.Fatal("restored archive file attributes differ from the source")
		}
		value := make([]byte, len(want.Name()))
		n, err := syscall.Getxattr(path, tag, value)
		must(err)
		if string(value[:n]) != want.Name() {
			t.Fatal("restored archive user attribute differs from the source")
		}
	}
	content := make([]byte, 116<<10)
	_, err = rand.Read(content)
	must(err)
	primaryFile, primaryInfo := writeSource("original", content, 0640, 123456789)
	primary, err := source.Backup(ctx, primaryFile, filekit.BackupOptions{Names: []string{"private/selected"}})
	must(err)
	otherContent := make([]byte, len(content))
	_, err = rand.Read(otherContent)
	must(err)
	otherFile, otherInfo := writeSource("other", otherContent, 0600, 987654321)
	other, err := source.Backup(ctx, otherFile, filekit.BackupOptions{Names: []string{"unrelated"}})
	must(err)
	checkpoint, err := generation.Seal(ctx, source, []string{primary.Version, other.Version}, replica,
		generation.Catalog{Format: generation.Format, Domain: trust.Domain, Repository: trust.Repository, Epoch: 1, Sequence: 1, SnapshotUnix: 1, Policy: 1}, writerKey)
	must(err)
	raw, err := replica.Catalog(ctx, checkpoint)
	must(err)
	planBytes, err := upload.Build(ctx, replica, checkpoint, upload.Plan{Format: upload.Format, Operation: storage.Hash([]byte("archive-upload")), Profile: profile,
		AllowExternal: true, AllowedClasses: []string{"trusted"}, Workers: []upload.Worker{{ID: upload.Identity(writer), Class: "trusted", PublicKey: writer}},
		StartMillis: time.Now().Add(-10 * time.Minute).UnixMilli(), ExpiresUnix: time.Now().Add(-5 * time.Minute).Unix(), SlotMillis: 1000}, plannerKey)
	must(err)
	plan, err := upload.Verify(planBytes, upload.Authority{Generation: trust, Planner: planner})
	must(err)
	catalog, err := generation.VerifyCatalog(raw, trust)
	must(err)
	var payloadParts []string
	payloadSizes := map[string]int64{}
	var unrelatedParts []string
	var selectedRoot string
	for _, blob := range plan.Blobs {
		data, err := replica.ReadObject(ctx, checkpoint, blob.Object)
		must(err)
		must(backend.PutBlob(ctx, blob.Object, data))
		for _, kit := range catalog.Kits {
			if kit.Version == primary.Version && kit.Root == blob.Object {
				selectedRoot = "part-" + blob.Parts[0].ID
			}
			for _, object := range kit.Objects {
				if object != blob.Object || len(blob.Parts) < 2 {
					continue
				}
				for _, part := range blob.Parts {
					key := "part-" + part.ID
					if kit.Version == primary.Version {
						payloadParts = append(payloadParts, key)
						payloadSizes[key] = int64(part.Bytes)
					} else {
						unrelatedParts = append(unrelatedParts, key)
					}
				}
			}
		}
	}
	must(backend.Publish(ctx, raw, trust))
	if len(payloadParts) < 2 || len(unrelatedParts) < 2 || selectedRoot == "" {
		t.Fatal("fixture needs split ciphertext and separate metadata")
	}
	// Requests follow the physical part IDs, not the file's chunk order.
	slices.Sort(payloadParts)
	must(replica.Close())
	must(source.Close())
	must(os.Rename(replicaPath, replicaPath+"-unavailable"))
	must(os.Rename(sourcePath, sourcePath+"-unavailable"))
	owner.SigningKey = nil
	ownerFile := filepath.Join(root, "owner.json")
	must(filekit.WriteOwner(ownerFile, owner))
	trustFile := writeJSON("trust.json", trust)
	credentialFile := writeJSON("credentials.json", map[string]any{"access": "fixture", "secret": secret, "expiresUnix": expires})
	ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.HTTP.Certificate().Raw}))
	readerProfile := externalRecoveryProfile{Format: externalRecoveryFormat, Target: profile.ID(), Profile: profile,
		CredentialFile: credentialFile, CAFile: ca, Archive: &archiveReader{Planner: planner, Policy: storage.ArchivePolicy{Class: class, Tier: "Bulk", Days: 2,
			MinimumWindowSeconds: 60, MaxParts: 50, MaxBytes: 2 << 20, Quote: storage.ArchiveQuote{
				Currency: "XTS", RequestMicros: 30, GiBMicros: 1000, MaxBatchMicros: 5000}}}}
	reader := writeJSON("archive-reader.json", readerProfile)
	planFile := write("plan.json", planBytes)
	profileArgs := []string{"--bootstrap", reader, "--trust", trustFile, "--key", ownerFile, "--generation", checkpoint}
	base := append(profileArgs, "--version", primary.Version)
	call := func(command string, args ...string) (any, error) {
		return run(ctx, append(append([]string{command}, base...), args...))
	}
	checkArchiveResult := func(result archiveResult) storage.ArchiveProgress {
		t.Helper()
		if result.ProfileAdmission != "NOT_ADMITTED" || result.OrdinaryRTO != "NOT_APPLICABLE" {
			t.Fatalf("unexpected archive admission or ordinary RTO for ready=%t", result.Progress.Ready)
		}
		return result.Progress
	}
	archive := func(command string, maxRequests int, wantErr error) storage.ArchiveProgress {
		t.Helper()
		args := []string{"--input", planFile, "--sha256", storage.Hash(planBytes)}
		if maxRequests > 0 {
			args = append(args, "--max-requests", strconv.Itoa(maxRequests))
		}
		got, err := call(command, args...)
		if wantErr != nil {
			if !errors.Is(err, wantErr) {
				t.Fatal("archive operation returned wrong error", err, wantErr)
			}
			return storage.ArchiveProgress{}
		}
		must(err)
		return checkArchiveResult(got.(archiveResult))
	}
	setState := func(parts []string, state string) {
		lock.Lock()
		defer lock.Unlock()
		for _, part := range parts {
			states[part] = state
		}
	}
	countPosts := func(want int) {
		t.Helper()
		lock.Lock()
		defer lock.Unlock()
		total := 0
		for key, count := range posts {
			for _, unrelated := range unrelatedParts {
				if key == unrelated {
					t.Fatal("unrelated version was requested")
				}
			}
			total += count
		}
		if total != want {
			t.Fatal("incorrect number of retrieval requests", total, want)
		}
	}
	status, request := "archive-external-status", "archive-external-request"
	catalogBlob, err := storage.Describe(generation.Object{ID: checkpoint, Bytes: len(plan.Catalog)}, plan.Catalog, profile.MaxObjectBytes)
	must(err)
	for _, item := range []struct {
		name        string
		parts       int
		bytes       int64
		allowedGets int
	}{
		{"catalog-bytes", readerProfile.Archive.Policy.MaxParts, int64(len(plan.Catalog)) - 1, 0},
		{"first-kit-parts", len(catalogBlob.Parts), readerProfile.Archive.Policy.MaxBytes, 2 + len(catalogBlob.Parts)},
	} {
		limited := readerProfile
		budget := *readerProfile.Archive
		budget.Policy.MaxParts, budget.Policy.MaxBytes = item.parts, item.bytes
		limited.Archive = &budget
		profileFile := writeJSON("archive-reader-"+item.name+".json", limited)
		dest := filepath.Join(root, "restore-over-budget-"+item.name)
		lock.Lock()
		beforeGets, beforeHeads, beforeCold := gets, heads, coldGets
		lock.Unlock()
		args := append([]string{"restore-external"}, base...)
		args[2] = profileFile
		_, err := run(ctx, append(args, "--output", dest, "--archive-plan", planFile, "--archive-plan-sha256", storage.Hash(planBytes)))
		lock.Lock()
		gotGets, gotHeads, gotCold := gets-beforeGets, heads-beforeHeads, coldGets-beforeCold
		lock.Unlock()
		if !errors.Is(err, storage.ErrCapacity) || gotGets != item.allowedGets || gotHeads != 0 || gotCold != 0 {
			t.Fatal("archive read past its physical closure budget", item.name, err, gotGets, gotHeads, gotCold)
		}
		if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("archive capacity refusal published a destination", err)
		}
		countPosts(0)
	}
	setState(payloadParts, "")
	setState(unrelatedParts, "")
	// Invalid selectors must fail before the first metadata read or billable request.
	for _, command := range []string{status, request} {
		cases := [][]string{
			{"--version="},
			{"--version", primary.Version, "--version", primary.Version},
			{"--input", planFile},
			{"--sha256", storage.Hash(planBytes)},
		}
		if command == request {
			cases = append(cases, []string{"--max-requests", "2"})
		}
		for _, selectors := range cases {
			args := append([]string{command}, profileArgs...)
			args = append(args, "--input", planFile, "--sha256", storage.Hash(planBytes))
			if command == request {
				args = append(args, "--max-requests", "1")
			}
			before := server.Snapshot().Requests
			if _, err := run(ctx, append(args, selectors...)); !errors.Is(err, errUsage) || server.Snapshot().Requests != before {
				t.Fatal("invalid archive selection was not refused before target access", command, err)
			}
			countPosts(0)
		}
	}
	for _, duplicate := range [][]string{{"--archive-plan", planFile}, {"--archive-plan-sha256", storage.Hash(planBytes)}} {
		dest := filepath.Join(root, "ambiguous-plan")
		args := []string{"--output", dest, "--archive-plan", planFile, "--archive-plan-sha256", storage.Hash(planBytes)}
		before := server.Snapshot().Requests
		if _, err := call("restore-external", append(args, duplicate...)...); !errors.Is(err, errUsage) || server.Snapshot().Requests != before {
			t.Fatal("ambiguous recovery plan was not refused before target access", err)
		}
		if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("ambiguous recovery plan published output", err)
		}
	}
	// Each non-empty part is at most 64 KiB. At 1000 micros per GiB the
	// rounded charge is one micro per part, plus 30 for each request.
	const partCost = 31
	checkQuote := func(got storage.ArchiveProgress, acknowledged, pending int) {
		t.Helper()
		remaining := payloadParts[pending:]
		var remainingBytes int64
		for _, key := range remaining {
			remainingBytes += payloadSizes[key]
		}
		if got.Ready || got.Currency != "XTS" || got.RequestsAcknowledged != acknowledged ||
			got.BatchEstimateMicros != partCost*int64(acknowledged) || got.NeedsRequest != len(remaining) ||
			got.RemainingEstimateMicros != partCost*int64(len(remaining)) || got.NeedsRequestBytes != remainingBytes {
			t.Fatalf("incorrect retrieval estimate: acknowledged=%d pending=%d remainingBytes=%d got=%+v", acknowledged, pending, remainingBytes, got)
		}
	}
	initial := archive(status, 0, nil)
	checkQuote(initial, 0, 0)
	onlineMetadata := 0
	for _, part := range initial.Parts {
		if part.Metadata && part.State == "ONLINE" {
			onlineMetadata++
		}
	}
	if onlineMetadata < 2 {
		t.Fatal("status did not identify protected catalog and kit metadata")
	}
	countPosts(0)
	before := server.Snapshot().Requests
	if _, err = call(request, "--input", planFile, "--sha256", storage.Hash([]byte("changed plan")), "--max-requests", "1"); !errors.Is(err, storage.ErrDenied) ||
		server.Snapshot().Requests != before {
		t.Fatal("changed plan digest reached the target", err)
	}
	setBudget := func(limit int64) {
		t.Helper()
		readerProfile.Archive.Policy.Quote.MaxBatchMicros = limit
		writeJSON("archive-reader.json", readerProfile)
	}
	for _, limit := range []int64{29, partCost - 1} {
		setBudget(limit)
		archive(request, 1, storage.ErrCapacity)
		countPosts(0)
	}
	setBudget(partCost)
	setState([]string{selectedRoot}, expiry(time.Now().Add(time.Hour)))
	archive(request, 1, storage.ErrUnsupported)
	countPosts(0)
	lock.Lock()
	delete(states, selectedRoot)
	lock.Unlock()
	archive(request, 1, storage.ErrUnavailable)
	countPosts(1)
	var restarted storage.ArchiveProgress
	if executable := os.Getenv("OUTPOST_EXTERNAL_RECOVERY_CLI"); executable != "" {
		args := append(append([]string{status}, base...), "--input", planFile, "--sha256", storage.Hash(planBytes))
		raw, err := exec.CommandContext(ctx, executable, args...).Output()
		must(err)
		var envelope struct {
			Format string        `json:"format"`
			Result archiveResult `json:"result"`
		}
		must(json.Unmarshal(raw, &envelope))
		if envelope.Format != "outpost-cli-1" || envelope.Result.Generation != checkpoint || envelope.Result.Version != primary.Version {
			t.Fatal("new CLI process lost the exact selection")
		}
		restarted = checkArchiveResult(envelope.Result)
	} else {
		restarted = archive(status, 0, nil)
	}
	checkQuote(restarted, 0, 1)
	setBudget(5000)
	checkQuote(archive(request, len(payloadParts), nil), len(payloadParts)-1, len(payloadParts))
	countPosts(len(payloadParts))
	checkQuote(archive(request, len(payloadParts), nil), 0, len(payloadParts))
	countPosts(len(payloadParts))
	restorePlan := []string{"--archive-plan", planFile, "--archive-plan-sha256", storage.Hash(planBytes)}
	coldReads := func() int {
		lock.Lock()
		defer lock.Unlock()
		return coldGets
	}
	refuseRestore := func(name string, wantErr error, args ...string) {
		t.Helper()
		dest := filepath.Join(root, name)
		before := coldReads()
		_, err := call("restore-external", append([]string{"--output", dest}, args...)...)
		if !errors.Is(err, wantErr) || coldReads() != before {
			t.Fatal("archive restore passed refusal or attempted a payload read", name, err)
		}
		if _, err = os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("refused archive restore published a destination", err)
		}
	}
	setState(payloadParts, expiry(time.Now().Add(30*time.Second)))
	if archive(status, 0, nil).Ready {
		t.Fatal("short temporary window was classified as sufficient")
	}
	refuseRestore("restore-no-plan", errUsage)
	refuseRestore("restore-wrong-plan", storage.ErrDenied, "--archive-plan", planFile, "--archive-plan-sha256", storage.Hash([]byte("different plan")))
	refuseRestore("restore-expiring", storage.ErrUnavailable, restorePlan...)
	countPosts(len(payloadParts))
	setState(payloadParts, expiry(time.Now().Add(time.Hour)))
	restore := func(name string) {
		t.Helper()
		dest := filepath.Join(root, name)
		_, err := call("restore-external", append([]string{"--output", dest}, restorePlan...)...)
		must(err)
		checkAttrs(filepath.Join(dest, "private/selected"), primaryInfo)
		got, err := os.ReadFile(filepath.Join(dest, "private/selected"))
		must(err)
		if !bytes.Equal(got, content) {
			t.Fatal("restored archive bytes differ")
		}
		if _, err = os.Stat(filepath.Join(dest, "unrelated")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("restore included an unrelated version", err)
		}
	}
	if !archive(status, 0, nil).Ready {
		t.Fatal("restored archive window was not visible")
	}
	restore("restore-first")
	setState(payloadParts, expiry(time.Now().Add(-time.Minute)))
	refuseRestore("expired-restore", storage.ErrUnavailable, restorePlan...)
	countPosts(len(payloadParts))
	checkQuote(archive(status, 0, nil), 0, 0)
	setBudget(partCost)
	checkQuote(archive(request, 1, nil), 1, 1)
	checkQuote(archive(status, 0, nil), 0, 1)
	countPosts(len(payloadParts) + 1)
	setBudget(5000)
	checkQuote(archive(request, len(payloadParts), nil), len(payloadParts)-1, len(payloadParts))
	countPosts(len(payloadParts) * 2)
	setState(payloadParts, expiry(time.Now().Add(time.Hour)))
	restore("restore-after-expiry")

	// The directory selection reads authenticated metadata for both files, but
	// it must not wait for the unrelated cold payload.
	dirSelection := writeJSON("directory-selection.json", generation.RecoverySelection{Directory: "private"})
	dest := filepath.Join(root, "restore-selected-directory")
	args := append([]string{"restore-external"}, profileArgs...)
	args = append(args, "--output", dest, "--input", dirSelection)
	_, err = run(ctx, append(args, restorePlan...))
	must(err)
	checkAttrs(filepath.Join(dest, "private/selected"), primaryInfo)
	got, err := os.ReadFile(filepath.Join(dest, "private/selected"))
	must(err)
	if !bytes.Equal(got, content) {
		t.Fatal("directory restore lost the selected archive file")
	}
	if _, err = os.Stat(filepath.Join(dest, "unrelated")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("directory selection restored unrelated contents", err)
	}
	countPosts(len(payloadParts) * 2)

	// Omit the version to retrieve the whole generation. Only the other
	// file still needs a temporary copy.
	wholeArchive := func(command string, limit int) storage.ArchiveProgress {
		t.Helper()
		args := append([]string{command}, profileArgs...)
		args = append(args, "--input", planFile, "--sha256", storage.Hash(planBytes))
		if limit > 0 {
			args = append(args, "--max-requests", strconv.Itoa(limit))
		}
		value, err := run(ctx, args)
		must(err)
		result := value.(archiveResult)
		if result.Generation != checkpoint || result.Version != "" || result.PlanSHA256 != storage.Hash(planBytes) {
			t.Fatal("whole-generation retrieval changed the selection or plan")
		}
		return checkArchiveResult(result)
	}
	if p := wholeArchive(status, 0); p.Ready || p.NeedsRequest != len(unrelatedParts) {
		t.Fatal("whole-generation status omitted cold parts")
	}
	if p := wholeArchive(request, len(unrelatedParts)); p.Ready || p.RequestsAcknowledged != len(unrelatedParts) {
		t.Fatal("whole-generation retrieval did not request the missing parts")
	}
	setState(unrelatedParts, expiry(time.Now().Add(time.Hour)))
	if !wholeArchive(status, 0).Ready {
		t.Fatal("whole-generation window was not available")
	}

	// Lose a later part of a split payload between the restore's own HEAD
	// and GET. Refuse publication even though an earlier part was readable.
	lost := unrelatedParts[len(unrelatedParts)-1]
	checkRequests := func(lostCount int) {
		t.Helper()
		lock.Lock()
		defer lock.Unlock()
		if len(posts) != len(payloadParts)+len(unrelatedParts) {
			t.Fatal("unexpected archive retrieval scope")
		}
		for _, part := range payloadParts {
			if posts[part] != 2 {
				t.Fatal("repeated retrieval of an available selected part")
			}
		}
		for _, part := range unrelatedParts {
			want := 1
			if part == lost {
				want = lostCount
			}
			if posts[part] != want {
				t.Fatal("unexpected retrieval count for a whole-generation part")
			}
		}
	}
	checkRequests(1)
	dest = filepath.Join(root, "restore-whole")
	args = append([]string{"restore-external"}, profileArgs...)
	args = append(args, "--output", dest)
	args = append(args, restorePlan...)
	lock.Lock()
	expireAfterHead, deniedPart = lost, ""
	beforeReads := coldGets
	lock.Unlock()
	value, err := run(ctx, args)
	lock.Lock()
	deniedAfterHead := expireAfterHead == "" && deniedPart == lost && coldGets-beforeReads >= 2
	lock.Unlock()
	if !deniedAfterHead || !errors.Is(err, storage.ErrDenied) || value != (generation.RecoveryReceipt{}) {
		t.Fatal("restore did not reject a part lost after a successful HEAD")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed whole-generation read published output")
	}
	afterLoss := wholeArchive(status, 0)
	expired := false
	for _, part := range afterLoss.Parts {
		if "part-"+part.Object.ID == lost && !part.Metadata && part.State == "EXPIRED" {
			expired = true
		}
	}
	if afterLoss.Ready || afterLoss.NeedsRequest != 1 || !expired {
		t.Fatal("status lost the expired part after a failed read")
	}
	checkRequests(1)
	if p := wholeArchive(request, 1); p.Ready || p.RequestsAcknowledged != 1 {
		t.Fatal("lost part was not explicitly requested again")
	}
	beforeReads = coldReads()
	if _, err := run(ctx, args); !errors.Is(err, storage.ErrUnavailable) || coldReads() != beforeReads {
		t.Fatal("pending renewal allowed a whole-generation payload read")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending renewal published output")
	}
	checkRequests(2)
	setState([]string{lost}, expiry(time.Now().Add(time.Hour)))
	value, err = run(ctx, args)
	must(err)
	receipt := value.(generation.RecoveryReceipt)
	if !receipt.CheckpointMatch || receipt.Generation != checkpoint || receipt.Epoch != trust.Epoch || receipt.Sequence != 1 ||
		receipt.Restored.Files != 2 || receipt.Restored.Bytes != int64(len(content)+len(otherContent)) {
		t.Fatal("wrong whole-generation receipt after renewed retrieval")
	}
	checkAttrs(filepath.Join(dest, "private/selected"), primaryInfo)
	checkAttrs(filepath.Join(dest, "unrelated"), otherInfo)
	for name, want := range map[string][]byte{"private/selected": content, "unrelated": otherContent} {
		data, err := os.ReadFile(filepath.Join(dest, name))
		must(err)
		if !bytes.Equal(data, want) {
			t.Fatal("whole-generation bytes differ after renewed retrieval")
		}
	}
	checkRequests(2)
}
