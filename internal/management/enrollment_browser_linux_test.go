package management

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

// The browser is the only writer of these two successors. Revocation must
// never affect the roles, reports or receipts used by the other exercises.
func enrollmentBrowserFixture(t *testing.T, dir string) map[string]any {
	t.Helper()
	h := newHTTPFixtureWithReportAge(t, false, 5*time.Second)
	h.handler.(*httpService).origin = h.server.URL
	h.handler.(*httpService).timeout = 5 * time.Second
	f := h.f
	cfg := domainPolicyFixture(t, h)
	report, err := VerifyReport(f.report(t, 1, time.Now().Unix()-20), f.e, time.Now())
	must(t, err)
	report.ConfigurationRevision = cfg.Revision
	raw, err := SignReport(report, f.e, f.node, time.Now())
	must(t, err)
	_, err = f.r.PublishReport(t.Context(), f.e.Node, f.e.Tenant, f.e.Node, raw)
	must(t, err)

	files := func(role string, client *http.Client) map[string]string {
		t.Helper()
		cert := client.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
		key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		must(t, err)
		defer clear(key)
		stem := filepath.Join(dir, "enrollment-"+role)
		must(t, os.WriteFile(stem+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600))
		must(t, os.WriteFile(stem+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
		return map[string]string{"certPath": stem + ".crt", "keyPath": stem + ".key"}
	}
	document := func(name string, next Enrollment) map[string]string {
		t.Helper()
		raw, err := SignEnrollment(next, f.owner)
		must(t, err)
		path := filepath.Join(dir, "enrollment-"+name+".json")
		must(t, os.WriteFile(path, raw, 0600))
		return map[string]string{"file": path, "digest": storage.Hash(raw)}
	}
	renew := f.e
	renew.Revision++
	renew.ExpiresUnix += 3600
	revoke := renew
	revoke.Revision++
	revoke.Revoked = true
	return map[string]any{
		"url": h.server.URL, "tenant": f.e.Tenant, "node": f.e.Node, "domain": f.e.Domains[0].Domain,
		"otherDomain": f.e.Domains[1].Domain, "domains": f.e.Domains, "revision": f.e.Revision,
		"owner": files("owner", h.owner), "viewer": files("viewer", h.viewer),
		"renew": document("renew", renew), "revoke": document("revoke", revoke),
	}
}
