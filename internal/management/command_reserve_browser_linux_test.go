package management

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The browser submits the only command. The proxy fixture controls the load,
// leaving this loopback service and its command-admission path unchanged.
func TestManagementCommandReserveBrowserFixture(t *testing.T) {
	dir := os.Getenv("OUTPOST_RESERVE_FIXTURE")
	if dir == "" {
		t.Skip("isolated command reserve browser runner only")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("absolute fixture output required")
	}
	must(t, os.Mkdir(dir, 0700))
	private := filepath.Join(dir, "private")
	must(t, os.Mkdir(private, 0700))

	h := newHTTPFixtureWithBrowserRoles(t, false, 5*time.Second, true)
	service := h.handler.(*httpService)
	service.origin = h.server.URL
	service.timeout = 5 * time.Second
	f := h.f
	cfg, pause, _ := commandFixture(t, f)
	observed := time.Now().Unix() - 20
	signed := f.report(t, 1, observed)
	_, err := f.r.PublishReport(t.Context(), f.e.Node, f.e.Tenant, f.e.Node, signed)
	must(t, err)

	checkBrowserRole(t, h, cfg, h.operator, "operator", "pause", "resume", "retry", "scrub")
	base := h.base() + "/domains/" + pause.Domain
	status, raw := h.request(t, h.operator, http.MethodGet, base+"/policy", nil)
	var policy DomainPolicy
	must(t, json.Unmarshal(raw, &policy))
	if status != http.StatusOK || policy.ConfigurationState != "ACTIVE" || policy.TransferState != "ACTIVE" {
		t.Fatal("inactive operator policy")
	}
	status, raw = h.request(t, h.operator, http.MethodGet, base+"/report", nil)
	var report ReportView
	must(t, json.Unmarshal(raw, &report))
	if status != http.StatusOK || report.State != "STALE" || report.ObservedUnix != observed ||
		report.ConfigurationRevision != cfg.Revision || report.Domain != pause.Domain || report.Node != f.e.Node {
		t.Fatal("expected the original stale report for the active domain")
	}

	cert := h.operator.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	must(t, err)
	writePEM := func(name, kind string, der []byte) {
		t.Helper()
		data := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
		must(t, os.WriteFile(filepath.Join(private, name), data, 0600))
	}
	writePEM("ca.crt", "CERTIFICATE", h.caDER)
	writePEM("client.crt", "CERTIFICATE", cert.Certificate[0])
	writePEM("client.key", "PRIVATE KEY", key)
	meta, err := json.Marshal(map[string]string{
		"url": h.server.URL, "tenant": f.e.Tenant, "node": f.e.Node, "domain": pause.Domain,
	})
	must(t, err)
	ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	tmp := filepath.Join(dir, "ready.tmp")
	must(t, os.WriteFile(tmp, meta, 0600))
	must(t, os.Rename(tmp, filepath.Join(dir, "ready.json")))

	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.NewTimer(6 * time.Minute)
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			t.Fatal("command reserve browser runner deadline")
		case <-tick.C:
			if _, err := os.Lstat(filepath.Join(dir, "stop")); err == nil {
				return
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
	}
}
