package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/recoveryaudit"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
	"golang.org/x/sys/unix"
)

func restoreProgressPair(t *testing.T) (int, string) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	containerMust(t, err)
	t.Cleanup(func() { unix.Close(pair[0]); unix.Close(pair[1]) })
	return pair[0], strconv.Itoa(pair[1])
}

func TestCLIRestoreProgressSocketScope(t *testing.T) {
	help, err := run(t.Context(), []string{"help"})
	containerMust(t, err)
	if help.(map[string]any)["restoreProgress"] != "outpost-restore-progress-1" {
		t.Fatal("missing selected restore progress capability")
	}
	var p restoreProgressSocket
	if p.observer() != nil {
		t.Fatal("progress was enabled implicitly")
	}
	for _, s := range []string{"", "0", "2", "-1", "03", " 3", "1048577"} {
		if p.set(s) == nil {
			t.Fatal("accepted invalid observer argument")
		}
	}
	stream, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	containerMust(t, err)
	defer unix.Close(stream[0])
	defer unix.Close(stream[1])
	if p.set(strconv.Itoa(stream[1])) == nil {
		t.Fatal("accepted a stream")
	}
	fd, other := restoreProgressPair(t)
	containerMust(t, unix.Bind(fd, &unix.SockaddrUnix{Name: ""}))
	if p.set(strconv.Itoa(fd)) == nil || p.set(other) == nil {
		t.Fatal("accepted a named socket")
	}
	_, value := restoreProgressPair(t)
	containerMust(t, p.set(value))
	if p.set(value) == nil {
		t.Fatal("accepted a duplicate observer")
	}
	for _, args := range [][]string{
		{"list-peer"}, {"list-external"}, {"restore-replica"}, {"release-peer-restore"}, {"source-run"},
		{"restore-external"}, {"restore-external", "--input", "/private/selection.json"},
		{"restore-external", "--version", storage.Hash([]byte("version")), "--restore-progress-fd", value},
		{"restore-peer", "--restore-progress-fd", value},
	} {
		if _, err := run(t.Context(), append(args, "--restore-progress-fd", value)); !errors.Is(err, errUsage) {
			t.Fatalf("unexpected observer admission for %s: %v", args[0], err)
		}
	}
}

func checkRestoreSamples(t *testing.T, fd, total, last int) {
	t.Helper()
	var raw [256]byte
	for n := 0; n <= last; n++ {
		size, _, err := unix.Recvfrom(fd, raw[:], unix.MSG_DONTWAIT)
		containerMust(t, err)
		want := fmt.Sprintf(`{"format":"outpost-restore-progress-1","checked":%d,"total":%d}`, n, total)
		if string(raw[:size]) != want {
			t.Fatal("unexpected restore count or private fields")
		}
	}
	if _, _, err := unix.Recvfrom(fd, raw[:], unix.MSG_DONTWAIT); !errors.Is(err, unix.EAGAIN) {
		t.Fatal("unexpected additional sample", err)
	}
}

func TestCLIRestoreProgressDoesNotBlockOrFailRecovery(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	containerMust(t, err)
	defer unix.Close(pair[1])
	var p restoreProgressSocket
	containerMust(t, p.set(strconv.Itoa(pair[1])))
	observe := p.observer()
	containerMust(t, observe(0, 0))
	checkRestoreSamples(t, pair[0], 0, 0)
	for n := 0; n <= 3; n++ {
		containerMust(t, observe(n, 3))
	}
	checkRestoreSamples(t, pair[0], 3, 3)
	containerMust(t, unix.SetsockoptInt(pair[1], unix.SOL_SOCKET, unix.SO_SNDBUF, 4096))
	for n := 0; n < 512; n++ {
		containerMust(t, observe(n, 512))
	}
	if err = unix.Send(pair[1], []byte{0}, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL); !errors.Is(err, unix.EAGAIN) {
		t.Fatal("observer did not saturate", err)
	}
	containerMust(t, unix.Close(pair[0]))
	containerMust(t, observe(512, 512))
}

// Copy the same two-kit fixture to a private external backend. Interrupt
// only the first selected data read, after stage creation and before rename.
func progressExternalReader(t *testing.T, f cliRecoveryFixture, pending *atomic.Bool, cancel context.CancelFunc) string {
	t.Helper()
	ctx := t.Context()
	trust := f.meta.Trust
	ns := storage.Hash([]byte(trust.Domain + "/" + trust.Repository))
	server := teststore.New(t, teststore.Options{
		Kind: "webdav", Namespace: ns,
		Logins: map[string]teststore.Login{"fixture-writer": {Secret: "synthetic-write-secret"}, "fixture-reader": {Secret: "synthetic-read-secret"}},
		Before: func(w http.ResponseWriter, r *http.Request, actor, key string, body []byte) bool {
			if actor != "fixture-reader" || r.Method != http.MethodGet || !pending.Load() {
				return false
			}
			stages, _ := filepath.Glob(filepath.Join(f.dir, "restored", ".outpost-restore-*"))
			if len(stages) != 0 && pending.CompareAndSwap(true, false) {
				cancel()
				w.WriteHeader(http.StatusServiceUnavailable)
				return true
			}
			return false
		},
	})
	profile := storage.Profile{Kind: "webdav", Endpoint: server.Endpoint(), Namespace: ns, MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 1000, Attempts: 1, TimeoutMillis: 5000, CredentialScope: "namespace", NoDelete: true}
	expires := time.Now().Add(time.Hour).Unix()
	backend, err := storage.New(profile, storage.Credentials{Access: "fixture-writer", Secret: "synthetic-write-secret", ExpiresUnix: expires}, server.Roots)
	containerMust(t, err)
	defer backend.Close()
	replica, err := generation.Open(filepath.Join(f.dir, "holder"), trust, false)
	containerMust(t, err)
	defer replica.Close()
	raw, err := replica.Catalog(ctx, f.req.Generation)
	containerMust(t, err)
	refs, err := generation.Dependencies(raw, trust)
	containerMust(t, err)
	for _, ref := range refs {
		data, err := replica.ReadObject(ctx, f.req.Generation, ref)
		containerMust(t, err)
		containerMust(t, backend.PutBlob(ctx, ref, data))
	}
	containerMust(t, backend.Publish(ctx, raw, trust))
	ca := filepath.Join(f.dir, "private", "external.crt")
	containerMust(t, writeNew(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.HTTP.Certificate().Raw})))
	credential := filepath.Join(f.dir, "private", "external-reader.json")
	containerJSON(t, credential, map[string]any{"access": "fixture-reader", "secret": "synthetic-read-secret", "expiresUnix": expires})
	path := filepath.Join(f.dir, "private", "external.json")
	containerJSON(t, path, externalRecoveryProfile{Format: externalRecoveryFormat, Target: profile.ID(), Profile: profile, CredentialFile: credential, CAFile: ca})
	return path
}

func TestCLIRestoreProgressSelectedTransfers(t *testing.T) {
	f := newCLIRecoveryFixture(t)
	owner, err := filekit.ReadOwner(filepath.Join(f.dir, "recovery-private", "owner.json"))
	containerMust(t, err)
	source, err := filekit.OpenStore(filepath.Join(f.dir, "source-store"), owner, false)
	containerMust(t, err)
	_, desc, err := source.LoadVersion(f.meta.Version)
	containerMust(t, err)
	containerMust(t, source.Close())
	blocks := len(desc.Blocks)
	if blocks == 0 {
		t.Fatal("fixture has no payload")
	}
	interrupted, cancel := context.WithCancel(t.Context())
	defer cancel()
	var pending atomic.Bool
	external := progressExternalReader(t, f, &pending, cancel)
	for _, name := range []string{"peer", "interrupted", "external"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			command := "restore-external"
			args := []string{"--bootstrap", external, "--trust", filepath.Join(f.dir, "recovery-private", "trust.json")}
			if name == "peer" {
				command = "restore-peer"
				args = []string{"--bootstrap", f.bootstrap, "--input", f.input}
			} else if name == "interrupted" {
				ctx = interrupted
				pending.Store(true)
				defer pending.Store(false)
			}
			fd, value := restoreProgressPair(t)
			out := filepath.Join(f.dir, "restored", name)
			op := storage.Hash([]byte(name))
			args = append([]string{command}, args...)
			args = append(args, "--key", f.key, "--generation", f.req.Generation, "--version", f.meta.Version, "--output", out, "--restore-progress-fd", value)
			args = append(args, recoveryAuditArgs(f.audit, op)...)
			_, err := run(ctx, args)
			if name == "interrupted" {
				if code, status := failure(err); interrupted.Err() != context.Canceled || code != "CANCELED" || status != 130 {
					t.Fatalf("interrupted restore returned %s/%d", code, status)
				}
				raw := readRecoveryAuditEvent(t, f.audit, f.key, op, command, f.req.Generation, "SELECTED", "FAILED")
				var event recoveryaudit.Record
				containerMust(t, json.Unmarshal(raw, &event))
				if event.FailureCode != "CANCELED" {
					t.Fatal("cancellation lost in audit")
				}
				if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("canceled restore was published")
				}
				stages, err := filepath.Glob(filepath.Join(f.dir, "restored", ".outpost-restore-*"))
				containerMust(t, err)
				if len(stages) != 0 {
					t.Fatal("staging retained after cancellation")
				}
				checkRestoreSamples(t, fd, blocks, 0)
				return
			}
			containerMust(t, err)
			readRecoveryAuditEvent(t, f.audit, f.key, op, command, f.req.Generation, "SELECTED", "COMPLETE")
			data, err := os.ReadFile(filepath.Join(out, "sample.txt"))
			containerMust(t, err)
			if storage.Hash(data) != f.meta.Digest {
				t.Fatal("selected payload changed")
			}
			checkRestoreSamples(t, fd, blocks, blocks)
		})
	}
}

func TestCLIRestoreProgressInterruptAuditPrecedence(t *testing.T) {
	base := teststore.Root(t)
	dir := filepath.Join(base, "audit")
	containerMust(t, os.Mkdir(dir, 0700))
	for _, tc := range []struct {
		command string
		err     error
		code    string
		status  int
	}{
		{"restore-peer", peer.ErrUnavailable, "CANCELED", 130},
		{"list-peer", peer.ErrUnavailable, "CANCELED", 130},
		{"list-external", storage.ErrUnavailable, "CANCELED", 130},
		{"restore-peer", errors.Join(errPeerReleasePending, context.Canceled), "PEER_RELEASE_PENDING", 7},
		{"restore-peer", nil, "", 0},
		{"restore-external", nil, "", 0},
	} {
		op := storage.Hash([]byte(tc.command + "/" + tc.code))
		a := recoveryAudit{dir: dir, reason: "RECOVERY_DRILL"}
		version := ""
		if tc.command == "restore-peer" || tc.command == "restore-external" {
			version = storage.Hash([]byte("version"))
		}
		containerMust(t, a.configure(tc.command, op, storage.Hash([]byte("checkpoint")), version, ""))
		ctx, cancel := context.WithCancel(t.Context())
		out := filepath.Join(base, op)
		_, err := a.run(ctx, "", out, func() (any, error) {
			if tc.err == nil {
				containerMust(t, os.Mkdir(out, 0700))
			}
			cancel()
			return true, tc.err
		})
		cancel()
		want := "FAILED"
		if tc.err == nil {
			containerMust(t, err)
			want = "COMPLETE"
		} else if code, status := failure(err); code != tc.code || status != tc.status {
			t.Fatalf("wrong interruption result %s/%d", code, status)
		}
		raw, err := os.ReadFile(filepath.Join(dir, op+".json"))
		containerMust(t, err)
		var event recoveryaudit.Record
		containerMust(t, json.Unmarshal(raw, &event))
		if event.Result != want || event.FailureCode != tc.code {
			t.Fatal("audit disagreed with CLI outcome")
		}
	}
}
