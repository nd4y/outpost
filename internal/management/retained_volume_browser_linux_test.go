package management

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
)

// This server owns its mTLS identities and a real two-generation inventory.
// Keep the signed report fresh even when the browser exercises this form last.
func retainedVolumeBrowserFixture(t *testing.T, dir string) map[string]any {
	t.Helper()
	const maxAge = 10 * time.Minute
	v := newRetainedVolumeFixtureWithAge(t, "push", 2, maxAge, maxAge)
	service := v.handler.(*httpService)
	service.origin = v.server.URL
	service.timeout = 5 * time.Second
	v.cfg.Domains[0].PeerReadbackMaxAgeSeconds = int64(maxAge / time.Second)
	acceptCompleteObservationReport(t, v.f, v.report)

	ctx, f := t.Context(), v.f
	req := v.requestFor(t, v.cfg)
	current, err := f.r.DomainPolicy(ctx, f.p, f.e.Tenant, f.e.Node, req.Route.Domain)
	must(t, err)
	if current.ConfigurationState != "ACTIVE" || current.TransferState != "ACTIVE" ||
		current.ConfigurationRevision != req.Mutation.Expected || current.ConfigurationRevision != v.report.ConfigurationRevision {
		t.Fatal("browser policy does not match the retained inventory")
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, "retained-volume-"+name)
		must(t, os.WriteFile(path, data, 0600))
		return path
	}
	client := func(role string, c *http.Client) map[string]string {
		t.Helper()
		cert := c.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
		key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		must(t, err)
		defer clear(key)
		return map[string]string{
			"certPath": write(role+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
			"keyPath":  write(role+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		}
	}
	var files, generations []string
	var catalogBytes int
	for i, raw := range req.Catalogs {
		files = append(files, write(fmt.Sprintf("catalog-%d.json", i+1), raw))
		generations = append(generations, storage.Hash(raw))
		catalogBytes += len(raw)
	}
	slices.Sort(generations)
	return map[string]any{
		"url": v.server.URL, "owner": client("owner", v.owner), "viewer": client("viewer", v.viewer),
		"tenant": current.Tenant, "node": current.Node, "domain": current.Domain,
		"configurationRevision": current.ConfigurationRevision, "candidateRevision": v.cfg.Revision,
		"config": write("policy.json", req.Mutation.Document), "candidateDigest": storage.Hash(req.Mutation.Document),
		"catalogs": files, "route": req.Route, "generations": generations,
		"uniqueObjects": 3, "uniqueObjectBytes": 19 + 71 + 23, "catalogBytes": catalogBytes,
		"observedUnix": v.report.ObservedUnix, "reportSequence": v.report.Sequence,
	}
}
