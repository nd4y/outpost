package management

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/recovery"
)

func runningRestoreBlockSample(now int64) CommandObservation {
	return CommandObservation{
		Operation: id("block-operation"), EnvelopeDigest: id("block-envelope"), Generation: id("block-generation"),
		Kind: "restore", Phase: "RUNNING", StartedUnix: now - 5, Attempts: 2, CleanupPending: true,
		VerifiedObjects: 2, TotalObjects: 3,
	}
}

func TestRestoreProgressAttemptBounds(t *testing.T) {
	const now = 1234567
	sample := runningRestoreBlockSample(now)
	const limit = uint64(filekit.MaxBlocks) * filekit.MaxRecoveryKits
	for _, pair := range [][2]uint64{{0, 0}, {0, 1}, {1, 1}, {limit - 1, limit}, {limit, limit}} {
		good := sample
		good.VerifiedObjects, good.TotalObjects = pair[0], pair[1]
		must(t, good.Validate(now))
	}
	// Preserve a legacy unmeasured observation, including its retry wait.
	old := sample
	old.VerifiedObjects, old.TotalObjects = 0, 0
	old.Phase, old.ErrorCode, old.NextAttemptMillis = "RETRY_WAIT", "IO_ERROR", (now+1)*1000
	must(t, old.Validate(now))
	for name, change := range map[string]func(*CommandObservation){
		"invalid id":             func(c *CommandObservation) { c.Generation = "" },
		"unknown total":          func(c *CommandObservation) { c.TotalObjects = 0 },
		"beyond plan":            func(c *CommandObservation) { c.VerifiedObjects = 4 },
		"impossible plan":        func(c *CommandObservation) { c.TotalObjects = limit + 1 },
		"not begun":              func(c *CommandObservation) { c.Attempts = 0 },
		"no cleanup":             func(c *CommandObservation) { c.CleanupPending = false },
		"waiting":                func(c *CommandObservation) { c.Phase = "RETRY_WAIT" },
		"queued":                 func(c *CommandObservation) { c.Phase = "QUEUED" },
		"failed":                 func(c *CommandObservation) { c.Phase = "FAILED"; c.ErrorCode = "IO_ERROR"; c.FinishedUnix = now },
		"next attempt":           func(c *CommandObservation) { c.NextAttemptMillis = (now + 1) * 1000 },
		"error":                  func(c *CommandObservation) { c.ErrorCode = "IO_ERROR" },
		"premature result":       func(c *CommandObservation) { c.ResultDigest = id("result") },
		"premature receipt":      func(c *CommandObservation) { c.Restore = &recovery.Receipt{} },
		"premature verification": func(c *CommandObservation) { c.VerifiedUnix = now; c.Verification = "DECRYPTED" },
		"wrong command":          func(c *CommandObservation) { c.Kind = "maintenance"; c.Generation = ""; c.CleanupPending = false },
	} {
		bad := sample
		change(&bad)
		if bad.Validate(now) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRestoreProgressSignedStatusIsNotCompletion(t *testing.T) {
	h := newHTTPFixture(t)
	r, _, client := reporterFixture(t, h)
	defer r.Close()
	ctx := context.Background()
	now := time.Now().Unix() - 20
	sample := runningRestoreBlockSample(now)
	sample.VerifiedObjects = sample.TotalObjects
	snapshot := reporterSnapshot(t, h.f, now)
	snapshot.Commands = []CommandObservation{sample}
	raw, err := r.Enqueue(ctx, snapshot)
	must(t, err)
	report, err := VerifyReport(raw, h.f.e, time.Now())
	must(t, err)
	if report.Format != RecoveryReportFormat || !reflect.DeepEqual(report.Commands, snapshot.Commands) {
		t.Fatal("lost signed progress")
	}
	bad := report
	bad.Commands = append([]CommandObservation(nil), report.Commands...)
	bad.Commands[0].Attempts = 0
	if _, err = SignReport(bad, h.f.e, h.f.node, time.Now()); err == nil {
		t.Fatal("signed invalid attempt")
	}
	_, err = r.Deliver(ctx, client)
	must(t, err)
	base := h.base() + "/domains/" + id("domain")
	status, body := h.request(t, h.viewer, "GET", base+"/command-status?limit=1", nil)
	if status != 200 {
		t.Fatal("progress page", status)
	}
	var page struct {
		Format, State string
		ObservedUnix  int64
		Items         []CommandObservation
	}
	must(t, json.Unmarshal(body, &page))
	if page.Format != "outpost-management-command-status-2" || page.State != "STALE" || page.ObservedUnix != now || !reflect.DeepEqual(page.Items, snapshot.Commands) {
		t.Fatalf("progress lost or refreshed %+v", page)
	}
	status, body = h.request(t, h.viewer, "GET", base+"/verified-restores", nil)
	if status != 200 {
		t.Fatal("verified restores", status)
	}
	var verified struct{ Items []VerifiedRestore }
	must(t, json.Unmarshal(body, &verified))
	if verified.Items == nil || len(verified.Items) != 0 {
		t.Fatal("staged blocks appeared as a verified restore")
	}
	for _, path := range []string{base + "/command-status", h.base() + "/domains/" + id("foreign-domain") + "/command-status"} {
		actor := h.unknown
		if path != base+"/command-status" {
			actor = h.viewer
		}
		if code, _ := h.request(t, actor, "GET", path, nil); code == 200 {
			t.Fatal("unscoped progress")
		}
	}
}
