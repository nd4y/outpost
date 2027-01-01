package management

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

// Keep the holder, report and command history independent of browser scenarios
// that replace policies, rotate enrollments or publish newer observations.
func latestLogicalBrowserFixture(t *testing.T, dir string) map[string]any {
	t.Helper()
	h := newHTTPFixtureWithReportAge(t, false, 10*time.Minute)
	h.handler.(*httpService).origin = h.server.URL
	h.handler.(*httpService).timeout = 5 * time.Second
	f := h.f
	cfg, request, node := commandFixture(t, f)
	request.Kind = "restore"
	request.Generation = id("generation")
	request.Preset = id("latest-logical-preset")
	record := func(operation string, versions []string, size int64) CommandObservation {
		t.Helper()
		request.Operation, request.Versions = id(operation), versions
		observation, ack := admitVerifiedRestoreBytes(t, f, node, request, false, size)
		_, err := f.r.AcknowledgeCommand(t.Context(), node, f.e.Tenant, f.e.Node, request.Operation, ack)
		must(t, err)
		return observation
	}
	whole := record("latest-logical-whole", nil, verifiedRestoreLogicalBytes)
	// Whole restorations win equal-second ties. Let the registry assign a
	// strictly later admission time to the selective restore.
	time.Sleep(time.Until(time.Unix(whole.VerifiedUnix+1, 0)))
	selected := record("latest-logical-selected", []string{id("latest-logical-version")}, 1024)

	report, err := VerifyReport(f.report(t, 1, time.Now().Unix()), f.e, time.Now())
	must(t, err)
	report.Format = RecoveryReportFormat
	report.ConfigurationRevision = cfg.Revision
	report.InventoryState = "OBSERVED"
	report.Generations[0].LogicalBytes = nil
	report.Commands = []CommandObservation{whole, selected}
	raw, err := SignReport(report, f.e, f.node, time.Now())
	must(t, err)
	_, err = f.r.PublishReport(t.Context(), f.e.Node, f.e.Tenant, f.e.Node, raw)
	must(t, err)

	private, err := os.MkdirTemp(dir, "latest-logical-")
	must(t, err)
	certPath, keyPath := filepath.Join(private, "viewer.crt"), filepath.Join(private, "viewer.key")
	transport := h.viewer.Transport.(*http.Transport).Clone()
	cert := transport.TLSClientConfig.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	must(t, err)
	defer clear(key)
	must(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600))
	must(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))

	// Exercise the exact pair exported to the browser against the fixture CA.
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	must(t, err)
	transport.TLSClientConfig.Certificates = []tls.Certificate{pair}
	defer transport.CloseIdleConnections()
	viewer := *h.viewer
	viewer.Transport = transport
	viewer.Timeout = 6 * time.Second
	checkLatestLogicalBrowser(t, h, &viewer, storage.Hash(raw), whole, selected)
	return map[string]any{
		"url": h.server.URL, "viewer": map[string]string{"certPath": certPath, "keyPath": keyPath},
		"node": f.e.Node, "domain": request.Domain, "tenant": f.e.Tenant, "generation": request.Generation,
		"bytes": strconv.FormatInt(verifiedRestoreLogicalBytes, 10), "measuredUnix": whole.VerifiedUnix,
	}
}

func checkLatestLogicalBrowser(t *testing.T, h *httpFixture, viewer *http.Client, digest string, whole, selected CommandObservation) {
	t.Helper()
	get := func(resource string, out any) {
		t.Helper()
		status, body := h.request(t, viewer, http.MethodGet, h.base()+"/domains/"+h.f.e.Domains[0].Domain+"/"+resource, nil)
		if status != http.StatusOK {
			t.Fatalf("viewer GET %s returned %d", resource, status)
		}
		must(t, json.Unmarshal(body, out))
	}
	var policy DomainPolicy
	get("policy", &policy)
	if policy.ConfigurationState != "ACTIVE" || policy.TransferState != "ACTIVE" || policy.OfflineUntilUnix <= time.Now().Unix() ||
		!slices.Contains(policy.Placement.Holders, h.f.e.Node) || !slices.Contains(policy.Nodes, PolicyNode{ID: h.f.e.Node, Class: "trusted"}) {
		t.Fatal("viewer lacks an active trusted holder")
	}
	var report ReportView
	get("report", &report)
	if report.DocumentDigest != digest || report.State != "CURRENT" || report.InventoryState != "OBSERVED" ||
		report.ConfigurationRevision != policy.ConfigurationRevision || len(report.Generations) != 1 || len(report.Commands) != 2 {
		t.Fatal("expected current local inventory and both restores in one signed report")
	}
	g := report.Generations[0]
	if g.Target != policy.Node || g.Generation != whole.Generation || g.Status != "COMPLETE" ||
		g.MetadataState != "" || g.CreatedUnix > whole.VerifiedUnix || g.LogicalBytes != nil {
		t.Fatal("unexpected local generation or legacy logical size")
	}
	for i, want := range []CommandObservation{whole, selected} {
		c := report.Commands[i]
		if c.Operation != want.Operation || c.Restore == nil || !c.Restore.Restored.CheckpointMatch ||
			c.Restore.Restored.Epoch != policy.WriterEpoch || c.Restore.Restored.Sequence != g.Sequence ||
			c.Restore.Restored.Restored.Bytes != want.Restore.Restored.Restored.Bytes {
			t.Fatal("restore does not match the holder, checkpoint or exact byte count")
		}
	}
	var proof struct {
		DocumentDigest string
		Items          []VerifiedRestore
	}
	get("verified-restores", &proof)
	if proof.DocumentDigest != digest || len(proof.Items) != 1 {
		t.Fatal("expected a single projection of the same report")
	}
	item := proof.Items[0]
	want := LogicalMeasurement{Operation: whole.Operation, LogicalBytes: verifiedRestoreLogicalBytes, MeasuredUnix: whole.VerifiedUnix}
	if item.Generation != g.Generation || item.Target != g.Target || item.Scope != "SELECTED_VERSIONS" ||
		item.Operation != selected.Operation || item.VerifiedUnix != selected.VerifiedUnix || item.VerifiedUnix <= whole.VerifiedUnix ||
		item.LogicalMeasurement == nil || *item.LogicalMeasurement != want {
		t.Fatal("selective restore did not retain the earlier whole-generation measurement")
	}
}

func TestManagementLatestLogicalBrowserFixture(t *testing.T) {
	meta := latestLogicalBrowserFixture(t, t.TempDir())
	if meta["bytes"] != "9007199254740993" || meta["generation"] != id("generation") || meta["measuredUnix"].(int64) <= 0 {
		t.Fatal("browser metadata lost the exact measurement")
	}
}
