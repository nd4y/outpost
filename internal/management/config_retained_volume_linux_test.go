package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

type retainedVolumeFixture struct {
	*httpFixture
	cfg      control.Config
	peer     Enrollment
	writer   ed25519.PrivateKey
	report   Report
	catalogs [][]byte
}

// Each new version has a different root and shares the same 71-byte object.
// Keep the two independent signatures (catalog writer and reporting node).
func newRetainedVolumeFixture(t *testing.T, mode string, count int) *retainedVolumeFixture {
	t.Helper()
	return newRetainedVolumeFixtureWithAge(t, mode, count, 2*time.Minute, time.Minute)
}

func newRetainedVolumeFixtureWithAge(t *testing.T, mode string, count int, reportAge, sourceAge time.Duration) *retainedVolumeFixture {
	t.Helper()
	h := newHTTPFixtureWithReportAge(t, false, reportAge)
	cfg, peer, first, report, writer := retainedPeerCandidateWithWriter(t, h.f, mode, 0, sourceAge)
	v := &retainedVolumeFixture{h, cfg, peer, writer, report, [][]byte{first}}
	next, err := generation.VerifyCatalog(first, cfg.Domains[0].Trust)
	must(t, err)
	next.SnapshotUnix++
	for n := 2; n <= count; n++ {
		next.Sequence = uint64(n)
		next.Parent = storage.Hash(v.catalogs[n-2])
		next.Kits[0].Version = id(fmt.Sprintf("retained-version-%d", n))
		next.Kits[0].Root = generation.Object{ID: id(fmt.Sprintf("retained-root-%d", n)), Bytes: 23}
		raw, err := generation.SignCatalog(next, writer)
		must(t, err)
		item := report.Generations[0]
		item.Generation, item.Sequence, item.CreatedUnix = storage.Hash(raw), next.Sequence, next.SnapshotUnix
		v.report.Generations = append(v.report.Generations, item)
		v.catalogs = append(v.catalogs, raw)
	}
	return v
}

func (v *retainedVolumeFixture) requestFor(t *testing.T, cfg control.Config) RetainedVolumeRequest {
	t.Helper()
	var expected uint64
	if cfg.Node == v.f.e.Node {
		expected = 1
	}
	return RetainedVolumeRequest{
		Mutation: configurationMutation(t, v.f, cfg, "all-retained-generations", expected),
		Route:    v.cfg.Replication[0], Catalogs: slices.Clone(v.catalogs),
	}
}

func (v *retainedVolumeFixture) post(t *testing.T, client *http.Client, node string, body any, success bool) RetainedVolumePreview {
	t.Helper()
	path := "/api/v1/tenants/" + v.f.e.Tenant + "/nodes/" + node + "/configuration/preview?include=retained-peer-volume"
	before, err := v.f.r.store.Read("registry.json")
	must(t, err)
	status, raw := v.request(t, client, http.MethodPost, path, body)
	after, err := v.f.r.store.Read("registry.json")
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("retained preview changed the registry")
	}
	if !success {
		var failure httpFailure
		must(t, json.Unmarshal(raw, &failure))
		want, err := json.Marshal(failure)
		must(t, err)
		if status < 400 || status >= 500 || failure.Format != "outpost-management-error-1" ||
			failure.Code == "" || !bytes.Equal(bytes.TrimSpace(raw), want) {
			t.Fatalf("expected a refusal without a partial projection, got status %d", status)
		}
		return RetainedVolumePreview{}
	}
	if status != http.StatusOK {
		t.Fatalf("retained preview status %d", status)
	}
	var got RetainedVolumePreview
	must(t, json.Unmarshal(raw, &got))
	for _, private := range []string{"recipient.invalid", id("retained-object"), id("retained-root"), id("retained-file")} {
		if bytes.Contains(raw, []byte(private)) {
			t.Fatal("preview exposed private catalog or route details")
		}
	}
	return got
}

func (v *retainedVolumeFixture) check(t *testing.T, cfg control.Config, req RetainedVolumeRequest) {
	t.Helper()
	got := v.post(t, v.owner, cfg.Node, req, true)
	want := DeclaredRetainedVolume{
		Route: cfg.Replication[0], ReportSequence: v.report.Sequence, ObservedUnix: v.report.ObservedUnix,
		UniqueObjects: len(req.Catalogs) + 1, UniqueObjectBytes: 19 + 71 + 23*int64(len(req.Catalogs)-1),
	}
	for _, raw := range req.Catalogs {
		want.Generations = append(want.Generations, storage.Hash(raw))
		want.CatalogBytes += len(raw)
	}
	slices.Sort(want.Generations)
	if got.Format != RetainedVolumePreviewFormat || !reflect.DeepEqual(got.RetainedVolume, want) ||
		got.UploadVolumes == nil || len(got.UploadVolumes) != 0 || got.Preview.Node != cfg.Node ||
		got.Preview.CurrentRevision != req.Mutation.Expected || got.Preview.CandidateRevision != cfg.Revision ||
		got.Preview.CandidateDigest != storage.Hash(req.Mutation.Document) ||
		got.Preview.EstimatedBytes != nil || got.Preview.CapacityState != "UNKNOWN" {
		t.Fatal("wrong retained union, source evidence, or candidate projection")
	}
}

func TestManagementRetainedVolumePreviewCountsSharedObjectsOnce(t *testing.T) {
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			v := newRetainedVolumeFixture(t, mode, 2)
			v.report.ObservedUnix -= 5
			slices.Reverse(v.report.Generations)
			acceptCompleteObservationReport(t, v.f, v.report)
			for _, node := range []string{v.cfg.Node, v.peer.Node} {
				cfg := v.cfg
				cfg.Node = node
				req := v.requestFor(t, cfg)
				v.check(t, cfg, req)
				slices.Reverse(req.Catalogs)
				v.check(t, cfg, req)
			}
		})
	}
}

func TestManagementRetainedVolumePreviewRequiresExactInventory(t *testing.T) {
	v := newRetainedVolumeFixture(t, "push", 3)
	req := v.requestFor(t, v.cfg)
	post := func(ok bool) {
		t.Helper()
		v.post(t, v.owner, v.cfg.Node, req, ok)
	}
	post(false) // No report yet.
	complete := v.report.Generations
	publish := func(items []Generation, state string, revision uint64, age int64) {
		t.Helper()
		v.report.Generations = items
		v.report.InventoryState, v.report.ConfigurationRevision = state, revision
		v.report.ObservedUnix = time.Now().Unix() - age
		acceptCompleteObservationReport(t, v.f, v.report)
		v.report.Sequence++
	}
	publish(complete, "OBSERVED", 1, 140)
	post(false)
	publish(complete, "OBSERVED", 1, 80) // Fresh for HTTP, stale for the source domain.
	post(false)
	publish(complete, "OBSERVED", 1, 30)
	strict := v.cfg
	strict.Domains = slices.Clone(strict.Domains)
	strict.Domains[0].PeerReadbackMaxAgeSeconds = 10
	v.post(t, v.owner, strict.Node, v.requestFor(t, strict), false)
	post(true)
	publish(complete, "UNKNOWN", 1, 0)
	post(false)
	publish(complete, "OBSERVED", 2, 0)
	post(false)
	for _, change := range []func(*Generation){
		func(g *Generation) { g.Status = "INCOMPLETE" },
		func(g *Generation) {
			g.Status, g.MetadataState = "CORRUPT", "UNAVAILABLE"
			g.CreatedUnix, g.Objects = 0, 0
		},
		func(g *Generation) { g.CreatedUnix++ },
		func(g *Generation) { g.Sequence++ },
		func(g *Generation) { g.Objects++ },
	} {
		items := slices.Clone(complete)
		change(&items[2])
		publish(items, "OBSERVED", 1, 0)
		post(false)
		if items[2].Status != "COMPLETE" {
			partial := req
			partial.Catalogs = v.catalogs[:2]
			v.post(t, v.owner, v.cfg.Node, partial, false)
		}
	}
	foreign := complete[0]
	foreign.Target = v.peer.Node
	publish(append(slices.Clone(complete), foreign), "OBSERVED", 1, 0)
	post(false)
	publish(complete, "OBSERVED", 1, 0)
	post(true)
	req.Catalogs = v.catalogs[:2]
	post(false)
	req.Catalogs = [][]byte{v.catalogs[0], v.catalogs[1], v.catalogs[1]}
	post(false)
	req.Catalogs = v.catalogs
	publish([]Generation{complete[0], complete[2]}, "OBSERVED", 1, 0)
	post(false) // Extra, even though the catalog is signed and fills a gap.
	req.Catalogs = [][]byte{v.catalogs[2], v.catalogs[0]}
	post(true) // The middle generation may have been retired.
}

func TestManagementRetainedVolumePreviewRejectsConflictingSignedEvidence(t *testing.T) {
	v := newRetainedVolumeFixture(t, "pull", 2)
	cfg := v.cfg
	cfg.Node = v.peer.Node
	req := v.requestFor(t, cfg)
	_, foreign, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	for _, tc := range []struct {
		name   string
		change func(*generation.Catalog)
	}{
		{"writer", nil},
		{"repository", func(c *generation.Catalog) { c.Repository = id("another-repository") }},
		{"domain", func(c *generation.Catalog) { c.Domain = id("another-domain") }},
		{"epoch", func(c *generation.Catalog) { c.Epoch++ }},
		{"parent", func(c *generation.Catalog) { c.Parent = id("different-parent") }},
		{"sequence", func(c *generation.Catalog) { c.Sequence, c.Parent = 1, "" }},
		{"object-size", func(c *generation.Catalog) { c.Kits[0].Objects[0].Bytes++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := generation.VerifyCatalog(v.catalogs[1], cfg.Domains[0].Trust)
			must(t, err)
			writer := v.writer
			if tc.change == nil {
				writer = foreign
			} else {
				tc.change(&c)
			}
			raw, err := generation.SignCatalog(c, writer)
			must(t, err)
			// Bind the report to these very bytes. A check of only the
			// declared IDs would otherwise suffice to reject the fixture.
			req.Catalogs[1] = raw
			item := &v.report.Generations[1]
			item.Generation, item.Sequence = storage.Hash(raw), c.Sequence
			acceptCompleteObservationReport(t, v.f, v.report)
			v.report.Sequence++
			v.post(t, v.owner, cfg.Node, req, false)
		})
	}
}

func TestManagementRetainedVolumePreviewRequiresExactSignedRoute(t *testing.T) {
	v := newRetainedVolumeFixture(t, "push", 2)
	acceptCompleteObservationReport(t, v.f, v.report)
	req := v.requestFor(t, v.cfg)
	v.check(t, v.cfg, req)
	v.post(t, v.viewer, v.cfg.Node, req, false)
	v.post(t, v.owner, v.peer.Node, req, false)
	for _, change := range []func(*control.Replication){
		func(r *control.Replication) { r.Mode = "pull" },
		func(r *control.Replication) { r.From, r.To = r.To, r.From },
		func(r *control.Replication) { r.Domain = id("another-domain") },
		func(r *control.Replication) { r.To = id("unassigned-recipient") },
		func(r *control.Replication) { r.Epoch++ },
		func(r *control.Replication) { r.PeerRevision++ },
		func(r *control.Replication) { r.Repair = true },
	} {
		wrong := req
		change(&wrong.Route)
		v.post(t, v.owner, v.cfg.Node, wrong, false)
	}
	foreign := v.cfg
	foreign.Domains = slices.Clone(v.cfg.Domains)
	maintenance, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	foreign.Domains[0].Trust.Maintenance = maintenance
	v.post(t, v.owner, foreign.Node, v.requestFor(t, foreign), false)
	conflict := v.cfg
	conflict.Jobs = []control.Job{req.Route.Job(v.cfg.Domains[0].Trust, storage.Hash(req.Catalogs[1]))}
	v.post(t, v.owner, conflict.Node, v.requestFor(t, conflict), false)
	placementOnly := v.cfg
	placementOnly.Replication = nil
	v.post(t, v.owner, placementOnly.Node, v.requestFor(t, placementOnly), false)

	v.peer.Revision++
	v.peer.Revoked = true
	revoked, err := SignEnrollment(v.peer, v.f.owner)
	must(t, err)
	v.f.r.Fault = interruptAt("management-enrollment-intent-durable")
	_, err = v.f.r.ApplyEnrollment(t.Context(), v.f.p, id("pending-recipient-revocation"), "REVOKE", revoked, v.peer.Revision-1)
	v.f.r.Fault = nil
	if err == nil {
		t.Fatal("expected a pending recipient revocation")
	}
	v.post(t, v.owner, v.cfg.Node, req, false)
}

func TestManagementRetainedVolumePreviewRejectsAmbiguousInputs(t *testing.T) {
	v := newRetainedVolumeFixture(t, "push", 1)
	acceptCompleteObservationReport(t, v.f, v.report)
	req := v.requestFor(t, v.cfg)
	encoded, err := json.Marshal(req)
	must(t, err)
	wrong := func(change func(map[string]any)) {
		t.Helper()
		var doc map[string]any
		must(t, json.Unmarshal(encoded, &doc))
		change(doc)
		v.post(t, v.owner, v.cfg.Node, doc, false)
	}
	wrong(func(m map[string]any) { m["route"].(map[string]any)["repair"] = nil })
	wrong(func(m map[string]any) { m["route"].(map[string]any)["Repair"] = false })
	wrong(func(m map[string]any) { m["mutation"].(map[string]any)["previewDigest"] = nil })
	wrong(func(m map[string]any) { m["Catalogs"] = m["catalogs"]; delete(m, "catalogs") })
	wrong(func(m map[string]any) {
		var numbers []int
		for _, b := range req.Catalogs[0] {
			numbers = append(numbers, int(b))
		}
		m["catalogs"] = [][]int{numbers}
	})
	wrong(func(m map[string]any) { catalog := m["catalogs"].([]any); catalog[0] = catalog[0].(string) + "\n" })
	v.check(t, v.cfg, req)
}

func TestManagementRetainedVolumePreviewRejectsWrongParentAcrossGap(t *testing.T) {
	v := newRetainedVolumeFixture(t, "pull", 3)
	req := v.requestFor(t, v.cfg)
	c, err := generation.VerifyCatalog(v.catalogs[2], v.cfg.Domains[0].Trust)
	must(t, err)
	c.Parent = storage.Hash(v.catalogs[0])
	third, err := generation.SignCatalog(c, v.writer)
	must(t, err)
	v.report.Generations = []Generation{v.report.Generations[0], v.report.Generations[2]}
	v.report.Generations[1].Generation = storage.Hash(third)
	acceptCompleteObservationReport(t, v.f, v.report)
	req.Catalogs = [][]byte{v.catalogs[0], third}
	v.post(t, v.owner, v.cfg.Node, req, false)
}

func TestManagementRetainedVolumePreviewCatalogBoundaries(t *testing.T) {
	v := newRetainedVolumeFixture(t, "pull", generation.MaxGenerations)
	cfg := v.cfg
	cfg.Node = v.peer.Node
	req := v.requestFor(t, cfg)
	one := v.report
	one.Generations = one.Generations[:1]
	acceptCompleteObservationReport(t, v.f, one)
	req.Catalogs = v.catalogs[:1]
	v.check(t, cfg, req)
	v.report.Sequence++
	acceptCompleteObservationReport(t, v.f, v.report)
	req.Catalogs = slices.Clone(v.catalogs)
	slices.Reverse(req.Catalogs)
	v.check(t, cfg, req)
	req.Catalogs = append(req.Catalogs, req.Catalogs[0])
	v.post(t, v.owner, cfg.Node, req, false)

	// The admission check bounds raw bytes before inspecting signatures.
	// Reuse one buffer so this boundary test needs only one catalog chunk.
	chunk := make([]byte, generation.MaxCatalog/generation.MaxGenerations)
	limit := make([][]byte, generation.MaxGenerations)
	for i := range limit {
		limit[i] = chunk
	}
	if !validRetainedCatalogSizes(limit) {
		t.Fatal("rejected the exact count and aggregate byte limits")
	}
	tooMany := make([][]byte, generation.MaxGenerations+1)
	for i := range tooMany {
		tooMany[i] = chunk[:1]
	}
	for _, invalid := range [][][]byte{nil, {}, {nil}, {chunk, {}}, tooMany} {
		if validRetainedCatalogSizes(invalid) {
			t.Fatal("accepted a missing catalog or excessive catalog count")
		}
	}
	limit[len(limit)-1] = make([]byte, len(chunk)+1)
	if validRetainedCatalogSizes(limit) {
		t.Fatal("accepted the aggregate limit plus one byte")
	}
}
