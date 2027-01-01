package sourceagent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// Preserve the actual registry response, including the network deadline support
// used by http.ResponseController, while observing the missing-parent refusal.
type standbyReadinessResponse struct {
	http.ResponseWriter
	conflicts *atomic.Int32
}

func (w standbyReadinessResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w standbyReadinessResponse) WriteHeader(code int) {
	if code == http.StatusConflict {
		w.conflicts.Add(1)
	}
	w.ResponseWriter.WriteHeader(code)
}

func TestSourceConsoleStandbyRestoresThreeGenerations(t *testing.T) {
	if os.Getenv("OUTPOST_STANDBY_CONSOLE_FLOW") != "1" {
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
	f := newFixtureWithOptions(t, 3600, nil, nil, fixtureOptions{ConsoleInitializes: true})
	leaf, err := x509.ParseCertificate(f.replicaCertificate.Certificate[0])
	must(t, err)
	alternate := f.grant
	alternate.Ingress = peer.Identity(leaf)
	authority, err := ingress.SignAuthority(alternate, f.ownerSigner)
	must(t, err)
	dir := filepath.Join(f.base, "standby-replica")
	must(t, os.Mkdir(dir, 0700))
	standby, err := generation.Open(dir, alternate.Trust, true)
	must(t, err)
	t.Cleanup(func() { must(t, standby.Close()) })
	registry, err := ingress.OpenRegistry(ctx, ingress.RegistryOptions{
		Directory: filepath.Join(f.base, "standby-registry"), Owner: f.b.Local.Owner, Authority: authority,
		Replica: standby, Certificate: f.replicaCertificate, Roots: f.roots, Limits: sourceFixtureLimits, Initialize: true,
	})
	must(t, err)
	t.Cleanup(func() { must(t, registry.Close()) })
	var lost atomic.Bool
	var readiness, conflicts, admissions atomic.Int32
	registry.Fault = func(point string) error {
		if point == "capture-intent-durable" && lost.CompareAndSwap(false, true) {
			// Drop the first admission response after the real registry save.
			// The HTTP server closes this request without sending a reply.
			panic(http.ErrAbortHandler)
		}
		return nil
	}
	b := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/readiness") {
			readiness.Add(1)
			w = standbyReadinessResponse{w, &conflicts}
		} else if strings.HasSuffix(r.URL.Path, "/intent") {
			admissions.Add(1)
		}
		registry.ServeHTTP(w, r)
	}))
	b.TLS, err = peer.AuthenticatedServerTLS(f.replicaCertificate, f.roots, alternate.Ingress)
	must(t, err)
	b.StartTLS()
	t.Cleanup(b.Close)
	f.b.Standby = true
	f.b.Companion = &CompanionIngress{Endpoint: b.URL, AuthorityFile: filepath.Join(f.base, "standby-authority.json")}
	f.b.Profile.CopyTargets = []string{f.grant.Ingress, alternate.Ingress}
	must(t, os.WriteFile(f.b.Companion.AuthorityFile, authority, 0600))

	// Keep the socket short and every test-created executable and trace private.
	panel, err := os.MkdirTemp(root, "sc-")
	must(t, err)
	t.Cleanup(func() { must(t, os.RemoveAll(panel)) })
	if len(filepath.Join(panel, "console.sock")) >= 108 {
		t.Fatal("shorter OUTPOST_TEST_ROOT required for console.sock")
	}
	trace := filepath.Join(panel, "commands")
	recorder := filepath.Join(panel, "record-cli")
	// Record only subcommand names. No keys, command arguments, output or
	// return codes are read or rewritten by this exec trampoline.
	python, err := exec.LookPath("python3")
	must(t, err)
	if !filepath.IsAbs(python) || strings.ContainsAny(python, " \t\r\n") || len(python) > 110 {
		t.Fatal("short absolute Python interpreter path required for CLI recorder")
	}
	body := fmt.Sprintf(`#!%s -IB
import os,sys
if sys.argv[1] in ("source-next","source-run"):
    with open(%q,"a",encoding="ascii") as log:
        log.write(sys.argv[1]+"\n")
binary=%q
os.execv(binary,[binary,*sys.argv[1:]])
`, python, trace, binary)
	must(t, os.WriteFile(recorder, []byte(body), 0700))
	write := func(name string, value any) string {
		t.Helper()
		document, err := json.Marshal(value)
		must(t, err)
		path := filepath.Join(f.base, name)
		must(t, os.WriteFile(path, document, 0600))
		return path
	}
	profile := write("bootstrap.json", f.b)
	config := write("console.json", map[string]any{
		"format": "outpost-source-console-1", "port": 18765, "directory": panel, "op": recorder, "revision": revision,
		"profiles": []map[string]string{{"id": "documents", "label": "Documents", "target": "Trusted", "bootstrap": profile}},
	})

	var calls string
	drive := func(step, additional string) state {
		t.Helper()
		scoped, cancel := context.WithTimeout(ctx, 210*time.Second)
		defer cancel()
		cmd := exec.CommandContext(scoped, python, "-I", "-B", filepath.Join(scripts, "source_standby_console_flow.py"), config, step)
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
		cmd.WaitDelay = 5 * time.Second
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("standby console %s: %v, %.1400s", step, err, output)
		}
		calls += additional
		got, err := os.ReadFile(trace)
		must(t, err)
		if string(got) != calls {
			t.Fatalf("%s: unexpected source-next or source-run calls", step)
		}
		a, err := Open(ctx, f.b, false)
		must(t, err)
		defer a.Close()
		head, err := a.load()
		must(t, err)
		expected := head.Generation
		if step == "interrupt" {
			intent, err := a.stateIntent(head)
			must(t, err)
			expected = intent.Operation
		}
		if !storage.ID(expected) || string(output) != expected+"\n" {
			t.Fatal("console and signed source head disagree", step)
		}
		return head
	}
	verify := func(s state, sequence uint64, parent, receiver string, grant []byte) {
		t.Helper()
		i, _, err := ingress.VerifyIntent(s.Intent, grant, f.b.Local.Owner, time.Now())
		must(t, err)
		cp, err := capture.VerifyCheckpoint(s.Checkpoint, f.grant.Trust)
		must(t, err)
		saved, err := os.ReadFile(filepath.Join(panel, "documents", fmt.Sprintf("%d.json", sequence)))
		must(t, err)
		if s.Phase != "COMPLETE" || s.Sequence != sequence || i.Sequence != sequence || i.Parent != parent ||
			i.Ingress != receiver || cp.Sequence != sequence || cp.Generation != s.Generation || cp.Operation != i.Operation ||
			len(cp.Copies) != 1 || cp.Copies[0].Target != receiver || cp.Copies[0].Generation != s.Generation ||
			cp.Copies[0].Verification != "ciphertext-readback" || cp.Copies[0].ObservedUnix != cp.Receipt.VerifiedAt ||
			cp.Receipt.Ingress != receiver || !ingress.VerifyReceipt(cp.Receipt, i, grant, s.Intent, f.b.Local.Owner) ||
			!bytes.Equal(s.Checkpoint, saved) {
			t.Fatal("wrong receiver, copy count or predecessor", sequence)
		}
	}
	checkHolder := func(replica *generation.Replica, sequence uint64, id string) {
		t.Helper()
		status, err := replica.Status(ctx)
		must(t, err)
		if status.Conflict != nil || status.HighestSequence != sequence || status.LatestComplete != id {
			t.Fatal("unexpected replica head", sequence)
		}
	}
	syncParent := func(from, to *generation.Replica, head state) {
		t.Helper()
		catalog, err := from.Catalog(ctx, head.Generation)
		must(t, err)
		id, err := to.Receive(ctx, catalog, func(ref generation.Object) ([]byte, error) {
			return from.ReadObject(ctx, head.Generation, ref)
		})
		must(t, err)
		if id != head.Generation {
			t.Fatal("replicated a different predecessor")
		}
		checkHolder(to, head.Sequence, id)
	}

	file := filepath.Join(f.tree, "private.bin")
	initial, err := os.ReadFile(file)
	must(t, err)
	const captureCalls = "source-next\nsource-run\n"
	first := drive("first", captureCalls)
	verify(first, 1, "", f.grant.Ingress, f.authority)
	checkHolder(f.replica, 1, first.Generation)
	checkHolder(standby, 0, "")
	address := f.server.Listener.Addr().String()
	f.server.Close()
	changed := bytes.Clone(initial)
	changed[len(changed)/2] ^= 1
	must(t, os.WriteFile(file, changed, 0640))
	rejected := drive("reject", "source-next\n")
	if conflicts.Load() != 1 || admissions.Load() != 0 || !bytes.Equal(first.Intent, rejected.Intent) ||
		!bytes.Equal(first.Checkpoint, rejected.Checkpoint) {
		t.Fatal("standby did not reject the missing predecessor without admission")
	}
	checkHolder(standby, 0, "")
	checkHolder(f.replica, 1, first.Generation)
	syncParent(f.replica, standby, first)
	active := drive("interrupt", captureCalls)
	intent, _, err := ingress.VerifyIntent(active.Intent, authority, f.b.Local.Owner, time.Now())
	must(t, err)
	if !lost.Load() || admissions.Load() != 1 || active.Phase != "ACTIVE" || active.Sequence != 1 ||
		active.Generation != first.Generation || !bytes.Equal(active.Checkpoint, first.Checkpoint) ||
		intent.Sequence != 2 || intent.Parent != first.Generation || intent.Ingress != alternate.Ingress {
		t.Fatal("failed admission reply did not preserve the active standby operation")
	}
	checkHolder(standby, 1, first.Generation)

	// Bring back the exact primary before resume. It too has the previous
	// generation, but the active operation may no longer change receivers.
	a := httptest.NewUnstartedServer(f.registry)
	must(t, a.Listener.Close())
	a.Listener, err = net.Listen("tcp", address)
	must(t, err)
	a.TLS, err = peer.AuthenticatedServerTLS(f.destination, f.roots, f.grant.Ingress)
	must(t, err)
	a.StartTLS()
	t.Cleanup(a.Close)
	if a.URL != f.b.Endpoint {
		t.Fatal("primary endpoint changed on restart")
	}
	probes := readiness.Load()
	second := drive("resume", "source-run\n")
	verify(second, 2, first.Generation, alternate.Ingress, authority)
	if !bytes.Equal(active.Intent, second.Intent) || readiness.Load() != probes || admissions.Load() < 2 {
		t.Fatal("resumption changed the admitted intent or renegotiated receiver selection")
	}
	checkHolder(f.replica, 1, first.Generation)
	checkHolder(standby, 2, second.Generation)
	syncParent(standby, f.replica, second)
	last := bytes.Clone(changed)
	last[len(last)/3] ^= 2
	must(t, os.WriteFile(file, last, 0640))
	third := drive("third", captureCalls)
	verify(third, 3, second.Generation, f.grant.Ingress, f.authority)
	checkHolder(f.replica, 3, third.Generation)
	checkHolder(standby, 2, second.Generation)

	a.Close()
	b.Close()
	must(t, os.Rename(f.tree, f.tree+"-offline"))
	must(t, os.Rename(f.b.Local.Volume.Root, f.b.Local.Volume.Root+"-offline"))
	owner := f.owner
	owner.SigningKey = nil
	for i, head := range []state{first, second, third} {
		holder := []string{f.replicaPath, dir, f.replicaPath}[i]
		want := [][]byte{initial, changed, last}[i]
		out := filepath.Join(f.base, fmt.Sprintf("standby-restore-%d", i+1))
		receipt, err := generation.RecoverMaterialized(ctx, holder, head.Generation, f.grant.Trust, owner, generation.RecoverySelection{}, out)
		must(t, err)
		got, err := os.ReadFile(filepath.Join(out, "private.bin"))
		must(t, err)
		if !receipt.CheckpointMatch || receipt.Sequence != uint64(i+1) || receipt.Generation != head.Generation ||
			receipt.Restored.Files != 1 || receipt.Restored.Bytes != int64(len(want)) || !bytes.Equal(got, want) {
			t.Fatal("independent standby restore mismatch", i+1)
		}
	}
	t.Log("SOURCE_STANDBY_CONSOLE_PASS copies=1 rejected=true receivers=primary,standby,primary restores=3")
}
