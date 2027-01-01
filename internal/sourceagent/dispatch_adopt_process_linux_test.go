package sourceagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/storage"
)

// Exercise owner requests, the private console forms, a selected CLI and
// source-to-management mTLS. Only the initial local pass transfers data.
func TestSourceTransferPausedScheduleToManagement(t *testing.T) {
	if os.Getenv("OUTPOST_DISPATCH_ADOPT_FLOW") != "1" {
		t.Skip("selected CLI and admitted fixture root required")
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
	f := newFixtureWithOptions(t, 3600, &service, nil, fixtureOptions{
		ConsoleInitializes: true, MaxSourceBytes: 96 << 20, MaxBytes: 128 << 20,
	})
	original, err := os.ReadFile(filepath.Join(f.tree, "private.bin"))
	must(t, err)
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
	calls := make(chan dispatchCall, 32)
	_, server, client, _, serviceID := dispatchManagement(t, f, service, policy, calls)
	g := f.grant
	policyID := storage.Hash(policy)
	path := server.URL + "/api/v1/tenants/" + g.Tenant + "/nodes/" + g.Ingress + "/domains/" + g.Trust.Domain + "/source-schedule"

	exchange := func(control *management.SourceScheduleControl) management.SourceScheduleStatus {
		t.Helper()
		var body io.Reader
		method := http.MethodGet
		if control != nil {
			data, err := json.Marshal(control)
			must(t, err)
			method, body = http.MethodPost, bytes.NewReader(data)
		}
		req, err := http.NewRequestWithContext(ctx, method, path, body)
		must(t, err)
		if control != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Outpost-Request", "1")
		}
		reply, err := client.Do(req)
		must(t, err)
		defer reply.Body.Close()
		if reply.StatusCode != http.StatusOK {
			t.Fatalf("owner %s returned HTTP %d", method, reply.StatusCode)
		}
		var status management.SourceScheduleStatus
		must(t, json.NewDecoder(io.LimitReader(reply.Body, 8192)).Decode(&status))
		if status.Service != serviceID || status.ConfigurationDigest != policyID || status.Source != g.Source ||
			status.Profile != g.Profile || status.Tenant != g.Tenant || status.Node != g.Ingress || status.Domain != g.Trust.Domain {
			t.Fatal("unexpected owner readback scope")
		}
		return status
	}

	issue := func(previous uint64) management.SourceScheduleStatus {
		t.Helper()
		control := management.SourceScheduleControl{
			Format: "outpost-source-schedule-control-1", OperationID: storage.Hash([]byte(fmt.Sprint("adoption-order-", previous+1))),
			ExpectedRevision: previous, Source: g.Source, Profile: g.Profile,
			ConfigurationDigest: policyID, Enabled: true, IntervalMinutes: 15,
		}
		status := exchange(&control)
		if status.Phase != "PENDING" || status.Revision != previous+1 || status.OperationID != control.OperationID ||
			!status.Enabled || status.IntervalMinutes != 15 || status.AppliedUnix != 0 || !storage.ID(status.OrderDigest) {
			t.Fatal("new enabled order was not pending in the centre")
		}
		return status
	}

	cycle := func(step int) {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 100*time.Second)
		defer cancel()
		cmd := exec.CommandContext(bounded, "python3", "-I", "-B", filepath.Join(scripts, "source_dispatch_flow.py"),
			binary, revision, profile, server.URL, serviceID, fmt.Sprint(step), "adopt")
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base}
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != "ok\n" {
			t.Fatalf("adoption cycle %d: %v, %.1400s", step, err, out)
		}
		var reads, receipts, observations int
		for len(calls) != 0 {
			call := <-calls
			if call.status != http.StatusOK {
				t.Fatalf("adoption cycle %d: %s returned HTTP %d", step, call.route, call.status)
			}
			switch call.route {
			case "GET /assignment":
				reads++
			case "PUT /receipt":
				receipts++
			case "PUT /observation":
				observations++
			default:
				t.Fatalf("unexpected source request %s", call.route)
			}
		}
		if reads < 1 || step < 3 && (receipts != 0 || observations != 0) || step == 3 && (receipts != 1 || observations < 1) {
			t.Fatalf("adoption cycle %d: assignments=%d receipts=%d observations=%d", step, reads, receipts, observations)
		}
		pin, err := os.ReadFile(mounted)
		must(t, err)
		if !bytes.Equal(pin, policy) {
			t.Fatal("transfer replaced the locally pinned receiver policy")
		}
	}

	type durable struct {
		schedule   ScheduleStatus
		checkpoint []byte
		history    json.RawMessage
	}
	read := func() durable {
		t.Helper()
		a, err := Open(ctx, f.b, false)
		must(t, err)
		defer func() { must(t, a.Close()) }()
		s, err := a.ScheduleStatus(ctx)
		must(t, err)
		head, err := a.Status(ctx)
		must(t, err)
		checkpoint, err := a.Checkpoint(ctx)
		must(t, err)
		cp, err := capture.VerifyCheckpoint(checkpoint, g.Trust)
		must(t, err)
		if head.Phase != "COMPLETE" || head.Sequence != 1 || head.Generation != s.LastGeneration || cp.Sequence != 1 ||
			cp.Generation != head.Generation || cp.Receipt.Ingress != g.Ingress || s.Attempts != 1 || s.LastSequence != 1 ||
			s.Config.AttemptSeconds != 1500 || s.Config.IntervalSeconds != 900 || s.Operation != "" || !storage.ID(s.PassID) ||
			s.ErrorCode != "" || s.RetryUnix != 0 || s.LastCompletedUnix == 0 {
			t.Fatal("the transferred schedule changed the accepted generation or attempt budget")
		}
		save, err := os.ReadFile(filepath.Join(f.base, "console", "state.json"))
		must(t, err)
		var view struct {
			History json.RawMessage
		}
		must(t, json.Unmarshal(save, &view))
		var entries []struct {
			Sequence   uint64
			Generation string
		}
		must(t, json.Unmarshal(view.History, &entries))
		if len(entries) != 1 || entries[0].Sequence != 1 || entries[0].Generation != head.Generation {
			t.Fatal("unexpected console history")
		}
		inventory, err := f.replica.Inventory(ctx)
		must(t, err)
		if len(inventory) != 1 || inventory[0].Sequence != 1 || inventory[0].Generation != head.Generation {
			t.Fatal("unexpected receiver publications")
		}
		return durable{s, checkpoint, view.History}
	}

	old := issue(0)
	cycle(1)
	adopted := read()
	if adopted.schedule.Phase != "PAUSED" || adopted.schedule.Config.Enabled || adopted.schedule.Config.managed() || exchange(nil) != old {
		t.Fatal("adoption installed the previously issued assignment")
	}
	cycle(2)
	released := read()
	if released.schedule != adopted.schedule || !bytes.Equal(released.checkpoint, adopted.checkpoint) ||
		!bytes.Equal(released.history, adopted.history) || exchange(nil) != old {
		t.Fatal("restart or release changed the paused job or acknowledged the old order")
	}

	fresh := issue(old.Revision)
	cycle(3)
	latest := read()
	status := latest.schedule
	cfg := status.Config
	fresh.Phase, fresh.LocalRevision, fresh.AppliedUnix = "APPLIED", cfg.Revision, cfg.AssignmentAppliedUnix
	if !bytes.Equal(latest.checkpoint, adopted.checkpoint) || !bytes.Equal(latest.history, adopted.history) ||
		status.PassID != adopted.schedule.PassID || status.LastCompletedUnix != adopted.schedule.LastCompletedUnix ||
		status.Phase != "READY" || !cfg.Enabled || cfg.AssignmentRevision != 2 || cfg.AssignmentDigest != fresh.OrderDigest ||
		cfg.AssignmentPolicy != policyID || cfg.AssignmentService != serviceID || cfg.AssignmentAppliedUnix < fresh.IssuedUnix ||
		cfg.StartUnix != cfg.AssignmentAppliedUnix+900 || status.NextUnix != cfg.StartUnix || exchange(nil) != fresh {
		t.Fatal("only the newer order should install without replacing the accepted generation")
	}

	server.Close()
	f.server.Close()
	must(t, os.Rename(f.tree, f.tree+"-offline"))
	dst := filepath.Join(f.base, "adopted-restore")
	result, err := generation.RecoverMaterialized(ctx, f.replicaPath, status.LastGeneration, g.Trust, f.owner, generation.RecoverySelection{}, dst)
	must(t, err)
	restored, err := os.ReadFile(filepath.Join(dst, "private.bin"))
	must(t, err)
	if !result.CheckpointMatch || !bytes.Equal(restored, original) {
		t.Fatal("the pre-transfer generation is no longer independently recoverable")
	}
	t.Log("SOURCE_SCHEDULE_ADOPT_PASS priorCapture=true oldOrderFenced=true newerOrderAcknowledged=true restores=1")
}
