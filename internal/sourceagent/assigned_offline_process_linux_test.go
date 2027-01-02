package sourceagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

// This is an opt-in wall-clock exercise. Only the management listener goes
// away. The separately authenticated ingress must remain reachable throughout.
func TestSourceAssignedOfflineConsoleProcessRestoresBothGenerations(t *testing.T) {
	if os.Getenv("OUTPOST_ASSIGNED_OFFLINE_LONG") != "1" {
		t.Skip("explicit two-interval assigned source exercise required")
	}
	binary, expected := os.Getenv("OUTPOST_FLOW_CURRENT_CLI"), os.Getenv("OUTPOST_FLOW_CURRENT_SHA256")
	revision := os.Getenv("OUTPOST_FLOW_REVISION")
	root, scripts := os.Getenv("OUTPOST_TEST_ROOT"), os.Getenv("OUTPOST_SCHEDULE_SCRIPTS")
	for _, path := range []string{root, scripts, binary} {
		resolved, err := filepath.EvalSymlinks(path)
		must(t, err)
		if !filepath.IsAbs(path) || path != resolved {
			t.Fatal("explicit resolved paths required")
		}
	}
	raw, err := os.ReadFile(binary)
	must(t, err)
	if storage.Hash(raw) != expected || len(revision) != 40 {
		t.Fatal("selected CLI digest or revision mismatch")
	}
	_, err = hex.DecodeString(revision)
	must(t, err)

	ctx := t.Context()
	var service tls.Certificate
	f := newFixtureWithOptions(t, 3600, &service, nil, fixtureOptions{ConsoleInitializes: true})
	for path, name := range map[*string]string{&f.b.Local.CertificateFile: "source.crt", &f.b.Local.PrivateKeyFile: "source.key", &f.b.Local.CAFile: "ca.crt"} {
		dst := filepath.Join(f.base, name)
		must(t, os.Rename(*path, dst))
		*path = dst
	}
	profile := filepath.Join(f.base, "bootstrap.json")
	bootstrap, err := json.Marshal(f.b)
	must(t, err)
	must(t, os.WriteFile(profile, bootstrap, 0600))
	_, policy, mounted := signedAssignmentPolicy(t, f)
	// A full online interval includes repeated assignment polls and signed
	// observations. A receipt is expected only once, on installation.
	calls := make(chan dispatchCall, 128)
	registry, server, client, owner, serviceID := dispatchManagement(t, f, service, policy, calls)
	g := f.grant
	url := server.URL + "/api/v1/tenants/" + g.Tenant + "/nodes/" + g.Ingress + "/domains/" + g.Trust.Domain + "/source-schedule"
	exchange := func(suffix string, order *management.SourceScheduleControl, result any) {
		t.Helper()
		var body io.Reader
		method := http.MethodGet
		if order != nil {
			data, err := json.Marshal(order)
			must(t, err)
			method, body = http.MethodPost, bytes.NewReader(data)
		}
		req, err := http.NewRequestWithContext(ctx, method, url+suffix, body)
		must(t, err)
		if order != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Outpost-Request", "1")
		}
		reply, err := client.Do(req)
		must(t, err)
		defer reply.Body.Close()
		if reply.StatusCode != http.StatusOK {
			t.Fatalf("owner %s returned HTTP %d", method, reply.StatusCode)
		}
		payload, err := io.ReadAll(io.LimitReader(reply.Body, (16<<10)+1))
		must(t, err)
		if len(payload) > 16<<10 || storage.Decode(bytes.TrimSpace(payload), result, 16<<10) != nil {
			t.Fatal("invalid owner readback")
		}
	}
	control := management.SourceScheduleControl{
		Format: "outpost-source-schedule-control-1", OperationID: storage.Hash([]byte("assigned-offline-order")),
		ExpectedRevision: 0, Source: g.Source, Profile: g.Profile, ConfigurationDigest: storage.Hash(policy),
		Enabled: true, IntervalMinutes: 15,
	}
	var installed management.SourceScheduleStatus
	exchange("", &control, &installed)
	if installed.Format != "outpost-source-schedule-status-1" || installed.Service != serviceID || installed.Tenant != g.Tenant ||
		installed.Domain != g.Trust.Domain || installed.Node != g.Ingress || installed.Source != g.Source || installed.Profile != g.Profile ||
		installed.ConfigurationDigest != control.ConfigurationDigest || installed.OperationID != control.OperationID ||
		installed.Phase != "PENDING" || !installed.Enabled || installed.IntervalMinutes != 15 || installed.Revision != 1 ||
		installed.ExpiresUnix != g.ExpiresUnix || installed.AppliedUnix != 0 || installed.LocalRevision != 0 || !storage.ID(installed.OrderDigest) {
		t.Fatal("owner did not issue the expected pending order")
	}

	cycle := func(step int) ([]string, []byte) {
		t.Helper()
		limit := 2 * time.Minute
		if step == 1 || step == 2 {
			limit = 20 * time.Minute
		}
		bounded, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		cmd := exec.CommandContext(bounded, "python3", "-I", "-B", filepath.Join(scripts, "source_assigned_offline_flow.py"),
			binary, revision, profile, server.URL, serviceID, fmt.Sprint(step))
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base, "OUTPOST_ASSIGNED_OFFLINE_LONG=1"}
		out, err := cmd.Output()
		if err != nil && len(out) <= 64 {
			var failure struct {
				Line int `json:"fixtureLine"`
			}
			if json.Unmarshal(out, &failure) == nil && failure.Line > 0 && failure.Line < 1000 {
				t.Fatalf("assigned source process %d failed at fixture line %d", step, failure.Line)
			}
		}
		var history []string
		if err != nil || len(out) > 256 || json.Unmarshal(out, &history) != nil || history == nil {
			t.Fatalf("assigned source process %d failed: %v", step, err)
		}
		pin, err := os.ReadFile(mounted)
		must(t, err)
		if !bytes.Equal(pin, policy) {
			t.Fatal("console replaced the signed receiver policy")
		}
		var polls, receipts, observations int
		var document []byte
		for len(calls) != 0 {
			call := <-calls
			if step == 2 || call.status != http.StatusOK {
				t.Fatalf("unexpected management exchange at step %d", step)
			}
			switch call.route {
			case "GET /assignment":
				polls++
			case "PUT /receipt":
				receipts++
			case "PUT /observation":
				observations++
				document = call.document
			default:
				t.Fatal("unexpected source request")
			}
		}
		wantReceipts := 0
		if step == 0 {
			wantReceipts = 1
		}
		if receipts != wantReceipts || step != 2 && (polls == 0 || len(document) == 0) || step == 3 && observations != 1 {
			t.Fatalf("missing poll or observation, or duplicate installation at step %d", step)
		}
		return history, document
	}

	// Check the local signed schedule and head independently of what the
	// console printed. Installation, each actual pass and reconnect are
	// separate processes using the same private state and pinned service.
	local := func(want uint64, history []string) (ScheduleStatus, Status) {
		t.Helper()
		a, err := Open(ctx, f.b, false)
		must(t, err)
		defer func() { must(t, a.Close()) }()
		s, err := a.ScheduleStatus(ctx)
		must(t, err)
		head, err := a.Status(ctx)
		must(t, err)
		if uint64(len(history)) != want || s.Attempts != want || s.LastSequence != want || head.Sequence != want ||
			head.Profile != g.Profile || s.Profile != g.Profile || s.Phase != "READY" || s.Operation != "" || s.ErrorCode != "" ||
			s.RetryUnix != 0 || head.Generation != s.LastGeneration || s.NextUnix <= time.Now().Unix() ||
			time.Now().Unix() >= s.Config.AssignmentUntilUnix || head.Pending != nil || head.WriterFence != nil {
			t.Fatalf("unexpected local state after %d assigned captures", want)
		}
		if want == 0 {
			if head.Phase != "IDLE" || head.Generation != "" || s.PassID != "" || s.LastCompletedUnix != 0 || s.NextUnix != s.Config.StartUnix {
				t.Fatal("installation performed a capture")
			}
		} else if head.Phase != "COMPLETE" || head.Receiver != g.Ingress || head.Generation != history[want-1] ||
			!storage.ID(s.PassID) || !storage.ID(head.Operation) || !storage.ID(head.Generation) || head.Milestones == nil ||
			head.Milestones.SnapshotUnix > s.LastCompletedUnix || s.NextUnix != s.LastCompletedUnix+900 {
			t.Fatal("console history did not match the committed capture")
		}
		replica, err := f.replica.Status(ctx)
		must(t, err)
		if replica.Conflict != nil || len(replica.Receiving) != 0 || len(replica.Complete) != len(history) ||
			replica.HighestSequence != want || replica.LatestComplete != head.Generation {
			t.Fatal("receiver publication count or latest checkpoint disagrees with source")
		}
		return s, head
	}
	// The owner endpoint verifies the stored source signature and the signed
	// installation receipt. Compare the exact uploaded bytes, not just age.
	readback := func(s ScheduleStatus, document []byte, freshness string) {
		t.Helper()
		var current management.SourceScheduleStatus
		exchange("", nil, &current)
		if current != installed {
			t.Fatal("order or installation receipt changed")
		}
		var view management.SourceObservationView
		exchange("/observation", nil, &view)
		if view.Format != "outpost-source-observation-view-1" || view.Tenant != g.Tenant || view.Node != g.Ingress ||
			view.Domain != g.Trust.Domain || view.Source != g.Source || view.Profile != g.Profile ||
			view.ConfigurationDigest != control.ConfigurationDigest || view.Revision != installed.Revision ||
			view.OrderDigest != installed.OrderDigest || view.State != freshness || view.Observation == nil {
			t.Fatal("owner observation scope or freshness mismatch")
		}
		o := view.Observation
		got, err := json.Marshal(o)
		must(t, err)
		if !bytes.Equal(got, document) || o.Format != sourceorder.ObservationFormat || len(o.Signature) != ed25519.SignatureSize ||
			o.Tenant != g.Tenant || o.Node != g.Ingress || o.Domain != g.Trust.Domain || o.Source != g.Source || o.Profile != g.Profile ||
			o.OperationID != installed.OperationID || o.Revision != installed.Revision || o.OrderDigest != installed.OrderDigest ||
			o.LocalRevision != s.Config.Revision || !o.Enabled || o.Blocked || o.Hold || o.Phase != s.Phase ||
			o.Attempts != s.Attempts || o.LastSequence != s.LastSequence || o.LastGeneration != s.LastGeneration ||
			o.LastCompletedUnix != s.LastCompletedUnix || o.UpdatedUnix != s.UpdatedUnix || o.NextUnix != s.NextUnix ||
			o.ObservedUnix < s.UpdatedUnix || o.ObservedUnix > time.Now().Unix() || o.RetryUnix != 0 || o.ErrorCode != "" {
			t.Fatal("signed observation does not match the installed schedule and accepted generation")
		}
	}

	file := filepath.Join(f.tree, "private.bin")
	initial, err := os.ReadFile(file)
	must(t, err)
	history, document := cycle(0)
	ready, _ := local(0, history)
	installed.Phase, installed.LocalRevision, installed.AppliedUnix = "APPLIED", 2, ready.Config.AssignmentAppliedUnix
	want := Schedule{
		Format: ScheduleFormat, Revision: 2, Enabled: true, IntervalSeconds: 900, RetrySeconds: 60, AttemptSeconds: 600,
		StartUnix: installed.AppliedUnix + 900, AssignmentService: serviceID, AssignmentPolicy: storage.Hash(policy),
		AssignmentDigest: installed.OrderDigest, AssignmentRevision: installed.Revision,
		AssignmentAppliedUnix: installed.AppliedUnix, AssignmentUntilUnix: installed.ExpiresUnix,
	}
	if ready.Config != want || installed.AppliedUnix < installed.IssuedUnix || installed.AppliedUnix >= installed.ExpiresUnix {
		t.Fatal("signed installation did not retain the approved scope and interval")
	}
	readback(ready, document, "CURRENT")
	t.Log("assigned schedule installed, waiting for first interval")
	history, document = cycle(1)
	first, original := local(1, history)
	if first.Config != want || original.Milestones.SnapshotUnix < ready.NextUnix {
		t.Fatal("first capture bypassed the initial assigned interval")
	}
	readback(first, document, "CURRENT")

	// Remove the control listener rather than substituting a cached API
	// response. Keep the receiver live and change only the source payload.
	address := server.Listener.Addr().String()
	client.CloseIdleConnections()
	server.Close()
	changed := bytes.Clone(initial)
	copy(changed[len(changed)/2:], []byte("offline second revision"))
	must(t, os.WriteFile(file, changed, 0640))
	t.Log("control listener closed, waiting for second interval after console restart")
	history, _ = cycle(2)
	second, newer := local(2, history)
	if second.Config != want || history[0] != first.LastGeneration || history[1] == history[0] ||
		second.PassID == first.PassID || original.Operation == newer.Operation || newer.Milestones.SnapshotUnix < first.NextUnix {
		t.Fatal("offline capture did not advance exactly once under the original assignment")
	}

	// Restore the same registry, handler, HTTPS origin and TLS identity. A
	// different process or address taking the port is a hard failure.
	resumed := httptest.NewUnstartedServer(server.Config.Handler)
	must(t, resumed.Listener.Close())
	resumed.Listener, err = net.Listen("tcp", address)
	must(t, err)
	resumed.TLS = server.TLS.Clone()
	resumed.StartTLS()
	t.Cleanup(resumed.Close)
	if resumed.URL != server.URL {
		t.Fatal("management origin changed on return")
	}
	readback(first, document, "STALE")
	replayed, fresh := cycle(3)
	final, head := local(2, replayed)
	if !slices.Equal(replayed, history) || final != second || head.Operation != newer.Operation {
		t.Fatal("reconnection repeated or replaced a completed capture")
	}
	readback(second, fresh, "CURRENT")
	events, _, err := registry.Audit(ctx, owner, g.Tenant, 0, 50)
	must(t, err)
	var orders, receipts int
	for _, event := range events {
		switch event.Action {
		case "SOURCE_SCHEDULE":
			orders++
			if event.Actor != owner.Actor || event.ResultDigest != installed.OrderDigest {
				t.Fatal("order not bound to the owner")
			}
		case "SOURCE_SCHEDULE_RECEIPT":
			receipts++
			if event.Actor != g.Source || event.RequestDigest != installed.OrderDigest || !storage.ID(event.ResultDigest) {
				t.Fatal("installation not bound to the assigned source")
			}
		case "SOURCE_SCHEDULE_REFUSAL":
			t.Fatal("unexpected refusal")
		}
	}
	if orders != 1 || receipts != 1 {
		t.Fatal("assignment or receipt count changed across restarts")
	}
	resumed.Close()
	f.server.Close()
	must(t, os.Remove(file))
	must(t, os.Remove(f.tree))
	reader := f.owner
	reader.SigningKey = nil
	parent := ""
	for i, data := range [][]byte{initial, changed} {
		id, sequence := history[i], uint64(i+1)
		raw, err := f.replica.Catalog(ctx, id)
		must(t, err)
		catalog, err := generation.VerifyCatalog(raw, g.Trust)
		must(t, err)
		if storage.Hash(raw) != id || catalog.Sequence != sequence || catalog.Parent != parent {
			t.Fatal("receiver catalogs do not form the accepted history")
		}
		dst := filepath.Join(f.base, fmt.Sprintf("assigned-restore-%d", sequence))
		got, err := generation.RecoverMaterialized(ctx, f.replicaPath, id, g.Trust, reader, generation.RecoverySelection{}, dst)
		must(t, err)
		content, err := os.ReadFile(filepath.Join(dst, "private.bin"))
		must(t, err)
		if !got.CheckpointMatch || got.Generation != id || got.Sequence != sequence || got.Restored.Files != 1 || !bytes.Equal(content, data) {
			t.Fatalf("independent recovery of version %d did not match", sequence)
		}
		parent = id
	}
	t.Log("SOURCE_ASSIGNED_OFFLINE_LONG_PASS intervalSeconds=900 assignments=1 receipts=1 attempts=2 offlineBackups=1 observedSequence=2 restores=2")
}
