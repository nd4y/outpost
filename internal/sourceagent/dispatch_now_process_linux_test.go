package sourceagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/storage"
)

// TestSourceOwnerStartOnAdmissionConsoleProcess exercises the private console
// with the selected CLI, a real management registry and a separate receiver.
func TestSourceOwnerStartOnAdmissionConsoleProcess(t *testing.T) {
	checkSourceOwnerStartOnAdmission(t, false)
}

func TestSourcePausedAssignmentReplaysUnacceptedReceipt(t *testing.T) {
	checkSourceOwnerStartOnAdmission(t, true)
}

func checkSourceOwnerStartOnAdmission(t *testing.T, paused bool) {
	t.Helper()
	if os.Getenv("OUTPOST_DISPATCH_NOW_FLOW") != "1" {
		t.Skip("explicit owner start, selected CLI and admitted fixture root required")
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
	calls := make(chan dispatchCall, 128)
	registry, original, _, owner, serviceID := dispatchManagement(t, f, service, policy, calls)

	g := f.grant
	prefix := "/api/v1/tenants/" + g.Tenant + "/nodes/" + g.Ingress + "/domains/" + g.Trust.Domain + "/source-schedule"
	handler, tlsConfig := original.Config.Handler, original.TLS.Clone()
	original.Close()
	type receiptRequest struct {
		document []byte
		lost     bool
		accepted bool
	}
	receipts := make(chan receiptRequest, 16)
	var returnReceipt, sourceOffline atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != prefix+"/receipt" {
			if sourceOffline.Load() && peer.Identity(r.TLS.PeerCertificates[0]) == g.Source {
				http.Error(w, "control unavailable", http.StatusServiceUnavailable)
				return
			}
			handler.ServeHTTP(w, r)
			return
		}
		upload, err := io.ReadAll(io.LimitReader(r.Body, (8<<10)+1))
		if err != nil {
			t.Error("could not read the bounded receipt request")
			http.Error(w, "unexpected receipt", http.StatusInternalServerError)
			return
		}
		var request struct {
			Format   string `json:"format"`
			Document []byte `json:"document"`
		}
		if storage.Decode(upload, &request, 8<<10) != nil ||
			request.Format != "outpost-source-assignment-ack-1" || len(request.Document) == 0 {
			t.Error("invalid receipt fixture request")
			http.Error(w, "unexpected receipt", http.StatusInternalServerError)
			return
		}
		lost := !returnReceipt.Load()
		accepted := !lost || !paused
		response := httptest.NewRecorder()
		if accepted {
			r.Body = io.NopCloser(bytes.NewReader(upload))
			handler.ServeHTTP(response, r)
			if response.Code != http.StatusOK {
				t.Error("management did not accept the signed receipt")
				http.Error(w, "unexpected receipt", http.StatusInternalServerError)
				return
			}
		} else {
			// The source loses management before this receipt reaches the
			// registry. Owner reads remain available to prove no acceptance.
			sourceOffline.Store(true)
		}
		if lost {
			// Drop the TLS connection before sending any response bytes.
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error("cannot interrupt the accepted receipt response")
				http.Error(w, "fixture transport unavailable", http.StatusInternalServerError)
				return
			}
			_ = conn.Close()
		}
		select {
		case receipts <- receiptRequest{document: request.Document, lost: lost, accepted: accepted}:
		default:
			t.Error("unexpected extra receipt uploads")
		}
		if !lost {
			for name, values := range response.Header() {
				w.Header()[name] = values
			}
			w.WriteHeader(response.Code)
			_, _ = w.Write(response.Body.Bytes())
		}
	}))
	server.TLS = tlsConfig
	server.StartTLS()
	t.Cleanup(server.Close)
	client, _, err := peer.AuthenticatedHTTP(server.URL, f.replicaCertificate, f.roots, owner.Actor, serviceID,
		peer.Limits{Concurrency: 1, Attempts: 1, Timeout: 8 * time.Second})
	must(t, err)
	t.Cleanup(client.CloseIdleConnections)
	exchange := func(suffix string, control *management.SourceScheduleControl, result any) {
		t.Helper()
		var body io.Reader
		method := http.MethodGet
		if control != nil {
			data, err := json.Marshal(control)
			must(t, err)
			method, body = http.MethodPost, bytes.NewReader(data)
		}
		req, err := http.NewRequestWithContext(ctx, method, server.URL+prefix+suffix, body)
		must(t, err)
		if control != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Outpost-Request", "1")
		}
		reply, err := client.Do(req)
		must(t, err)
		defer reply.Body.Close()
		data, err := io.ReadAll(io.LimitReader(reply.Body, (16<<10)+1))
		must(t, err)
		if reply.StatusCode != http.StatusOK || storage.Decode(bytes.TrimSpace(data), result, 16<<10) != nil {
			t.Fatalf("unexpected owner %s result, HTTP %d", method, reply.StatusCode)
		}
	}

	cycle := func(step string, limit time.Duration) string {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		cmd := exec.CommandContext(bounded, "python3", "-I", "-B", filepath.Join(scripts, "source_dispatch_now_flow.py"),
			binary, revision, profile, server.URL, serviceID, step)
		cmd.Dir = f.base
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + root, "HOME=" + f.base, "OUTPOST_DISPATCH_NOW_FLOW=1"}
		out, err := cmd.Output()
		var result struct {
			Generation  string `json:"generation,omitempty"`
			FixtureLine int    `json:"fixtureLine,omitempty"`
		}
		if len(out) > 160 || json.Unmarshal(out, &result) != nil {
			t.Fatalf("source process %s returned no fixture result: %v", step, err)
		}
		if err != nil || result.FixtureLine != 0 {
			t.Fatalf("source process %s failed at fixture line %d: %v", step, result.FixtureLine, err)
		}
		pin, err := os.ReadFile(mounted)
		must(t, err)
		if !bytes.Equal(pin, policy) {
			t.Fatal("source replaced its enrolled policy")
		}
		return result.Generation
	}

	local := func() (ScheduleStatus, Status) {
		t.Helper()
		agent, err := Open(ctx, f.b, false)
		must(t, err)
		defer func() { must(t, agent.Close()) }()
		schedule, err := agent.ScheduleStatus(ctx)
		must(t, err)
		head, err := agent.Status(ctx)
		must(t, err)
		return schedule, head
	}
	noCopy := func() {
		t.Helper()
		status, err := f.replica.Status(ctx)
		must(t, err)
		if status.HighestSequence != 0 || len(status.Complete) != 0 || len(status.Receiving) != 0 {
			t.Fatal("local consent alone published a copy")
		}
	}
	file := filepath.Join(f.tree, "private.bin")
	payload, err := os.ReadFile(file)
	must(t, err)
	if cycle("consent", time.Minute) != "" {
		t.Fatal("consent returned a generation before any owner order")
	}
	before, idle := local()
	if before.Config.Revision != 1 || before.Config.Enabled || before.Config.AssignmentStartNow ||
		before.Config.IntervalSeconds != 900 || before.Phase != "PAUSED" || before.Attempts != 0 ||
		idle.Phase != "IDLE" || idle.Sequence != 0 || len(receipts) != 0 {
		t.Fatal("first local consent did not leave an empty paused schedule")
	}
	noCopy()

	control := management.SourceScheduleControl{
		Format: "outpost-source-schedule-control-2", OperationID: storage.Hash([]byte("owner start on admission")),
		ExpectedRevision: 0, Source: g.Source, Profile: g.Profile, ConfigurationDigest: storage.Hash(policy),
		Enabled: true, StartNow: true, IntervalMinutes: 15,
	}
	started := time.Now()
	var queued management.SourceScheduleStatus
	exchange("", &control, &queued)
	if queued.Format != "outpost-source-schedule-status-2" || queued.Tenant != g.Tenant || queued.Node != g.Ingress ||
		queued.Domain != g.Trust.Domain || queued.Source != g.Source || queued.Profile != g.Profile ||
		queued.Service != serviceID || queued.ConfigurationDigest != control.ConfigurationDigest ||
		queued.OperationID != control.OperationID || queued.Revision != 1 || queued.Phase != "PENDING" ||
		!queued.Enabled || !queued.StartNow || queued.IntervalMinutes != 15 || !storage.ID(queued.OrderDigest) {
		t.Fatal("owner did not issue the exact pending start-on-admission order")
	}
	firstStep := "lost-reply"
	if paused {
		firstStep = "unaccepted"
	}
	id := cycle(firstStep, 145*time.Second)
	elapsed := time.Since(started)
	if !storage.ID(id) || elapsed > 150*time.Second {
		t.Fatalf("immediate first copy did not complete within 150 seconds: %s", elapsed)
	}

	schedule, head := local()
	applied := queued
	applied.Phase, applied.AppliedUnix, applied.LocalRevision = "APPLIED", schedule.Config.AssignmentAppliedUnix, schedule.Config.Revision
	var installed management.SourceScheduleStatus
	exchange("", nil, &installed)
	wantInstalled := applied
	if paused {
		wantInstalled = queued
	}
	want := Schedule{
		Format: ScheduleFormat, Revision: 2, Enabled: true, IntervalSeconds: 900, RetrySeconds: 60, AttemptSeconds: 600,
		StartUnix: applied.AppliedUnix, AssignmentService: serviceID, AssignmentPolicy: storage.Hash(policy),
		AssignmentDigest: applied.OrderDigest, AssignmentRevision: applied.Revision, AssignmentAppliedUnix: applied.AppliedUnix,
		AssignmentUntilUnix: applied.ExpiresUnix, AssignmentStartNow: true,
	}
	if installed != wantInstalled || schedule.Config != want || applied.AppliedUnix < applied.IssuedUnix ||
		schedule.LastSequence != 1 || schedule.LastGeneration != id || schedule.Attempts != 1 ||
		schedule.Phase != "READY" || schedule.Operation != "" || schedule.ErrorCode != "" || schedule.RetryUnix != 0 ||
		!storage.ID(schedule.PassID) || schedule.LastCompletedUnix < applied.AppliedUnix ||
		schedule.NextUnix != schedule.LastCompletedUnix+900 || schedule.NextUnix <= time.Now().Unix() ||
		head.Phase != "COMPLETE" || head.Generation != id || head.Sequence != 1 || head.Pending != nil ||
		head.Receiver != g.Ingress || !storage.ID(head.Operation) || head.Milestones == nil ||
		head.Milestones.SnapshotUnix < applied.AppliedUnix || head.Milestones.SnapshotUnix > schedule.LastCompletedUnix {
		t.Fatal("capture or accepted receipt disagrees with the original assignment")
	}

	if paused {
		if !sourceOffline.Load() || cycle("hold-offline", time.Minute) != id {
			t.Fatal("local hold while disconnected changed the console generation")
		}
		exchange("", nil, &installed)
		if installed != queued {
			t.Fatal("registry acknowledged the blocked receipt before reconnection")
		}
		held, heldHead := local()
		want := schedule.Config
		want.Revision++
		want.Enabled = false
		if held.Config != want || held.Phase != "PAUSED" || held.LastSequence != 1 || held.LastGeneration != id ||
			held.Attempts != 1 || held.LastCompletedUnix != schedule.LastCompletedUnix || heldHead.Operation != head.Operation {
			t.Fatal("offline hold changed the original backup or installation scope")
		}
		schedule = held
	}

	var firstReceipt []byte
	var droppedACKs int
	for len(receipts) > 0 {
		upload := <-receipts
		if !upload.lost || upload.accepted == paused || firstReceipt != nil && !bytes.Equal(upload.document, firstReceipt) {
			t.Fatal("source changed its receipt or the transport crossed the wrong acceptance boundary")
		}
		firstReceipt = upload.document
		droppedACKs++
	}
	if droppedACKs == 0 {
		t.Fatal("the fixture did not interrupt a receipt response")
	}

	returnReceipt.Store(true)
	sourceOffline.Store(false)
	restartStep := "restart"
	if paused {
		restartStep = "restart-held"
	}
	if again := cycle(restartStep, 90*time.Second); again != id {
		t.Fatal("restart changed the console generation")
	}
	if len(receipts) != 1 {
		t.Fatal("restart did not deliver the durable receipt exactly once")
	}
	replay := <-receipts
	if replay.lost || !replay.accepted || !bytes.Equal(replay.document, firstReceipt) {
		t.Fatal("restart did not resend the identical signed receipt")
	}
	final, accepted := local()
	if final != schedule || accepted.Sequence != 1 || accepted.Generation != id || accepted.Operation != head.Operation {
		t.Fatal("receipt replay repeated or changed the first backup")
	}
	var current management.SourceScheduleStatus
	exchange("", nil, &current)
	var view management.SourceObservationView
	exchange("/observation", nil, &view)
	observation := view.Observation
	if current != applied || view.State != "CURRENT" || view.OrderDigest != applied.OrderDigest || observation == nil ||
		observation.OrderDigest != applied.OrderDigest || observation.OperationID != applied.OperationID ||
		observation.LastGeneration != id || observation.LastSequence != 1 || observation.Attempts != 1 ||
		observation.NextUnix != schedule.NextUnix || observation.LastCompletedUnix != schedule.LastCompletedUnix ||
		observation.LocalRevision != schedule.Config.Revision || observation.Hold != paused || observation.Enabled == paused ||
		observation.Phase != schedule.Phase || !paused && observation.Blocked {
		t.Fatal("management readback did not confirm the original copy and local hold separately from the ACK")
	}
	if paused {
		if cycle("release", time.Minute) != id || cycle("restart-released", time.Minute) != id {
			t.Fatal("releasing the local hold rearmed the already reviewed instruction")
		}
		released, releasedHead := local()
		if released != schedule || releasedHead.Sequence != 1 || releasedHead.Generation != id ||
			releasedHead.Operation != head.Operation || len(receipts) != 0 {
			t.Fatal("release or restart changed the preserved capture or receipt")
		}
	}
	resident, err := f.replica.Status(ctx)
	must(t, err)
	if resident.Conflict != nil || resident.HighestSequence != 1 || len(resident.Receiving) != 0 ||
		len(resident.Complete) != 1 || resident.Complete[0] != id || resident.LatestComplete != id {
		t.Fatal("receiver did not retain exactly one complete generation")
	}
	events, _, err := registry.Audit(ctx, owner, g.Tenant, 0, 50)
	must(t, err)
	var orders, acks int
	for _, event := range events {
		switch event.Action {
		case "SOURCE_SCHEDULE":
			orders++
			if event.Actor != owner.Actor || event.ResultDigest != applied.OrderDigest {
				t.Fatal("owner audit did not bind the original order")
			}
		case "SOURCE_SCHEDULE_RECEIPT":
			acks++
			if event.Actor != g.Source || event.RequestDigest != applied.OrderDigest ||
				event.ResultDigest != storage.Hash(firstReceipt) {
				t.Fatal("receipt audit did not bind the original source and receipt")
			}
		}
	}
	if orders != 1 || acks != 1 {
		t.Fatal("replay changed the number of recorded orders or installation ACKs")
	}
	client.CloseIdleConnections()
	server.Close()
	f.server.Close()
	must(t, os.Remove(file))
	must(t, os.Remove(f.tree))
	reader := f.owner
	reader.SigningKey = nil
	dst := filepath.Join(f.base, "owner-start-offline-restore")
	got, err := generation.RecoverMaterialized(ctx, f.replicaPath, id, g.Trust, reader, generation.RecoverySelection{}, dst)
	must(t, err)
	content, err := os.ReadFile(filepath.Join(dst, "private.bin"))
	must(t, err)
	if !got.CheckpointMatch || got.Generation != id || got.Sequence != 1 || got.Restored.Files != 1 || !bytes.Equal(content, payload) {
		t.Fatal("independent restore did not match the first scheduled copy")
	}
	if paused {
		t.Logf("SOURCE_PAUSED_ACK_PASS assignments=1 droppedACKs=%d replayedACKs=1 receipts=1 holdObservations=1 floor=1 captures=1 restores=1", droppedACKs)
	} else {
		t.Logf("SOURCE_DISPATCH_NOW_PASS intervalSeconds=900 elapsedMS=%d assignments=1 receipts=1 captures=1 restores=1", elapsed.Milliseconds())
	}
}
