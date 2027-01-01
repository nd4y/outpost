package management

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
)

// Both endpoints are enrolled and the source already permits the route, but
// the replication rule and the recipient's configuration are still proposals.
func retainedPeerCandidate(t *testing.T, f *fixture, mode string, sourceUntil int64) (control.Config, Enrollment, []byte, Report) {
	t.Helper()
	cfg, peer, signed, report, _ := retainedPeerCandidateWithWriter(t, f, mode, sourceUntil, time.Minute)
	return cfg, peer, signed, report
}

func retainedPeerCandidateWithWriter(t *testing.T, f *fixture, mode string, sourceUntil int64, sourceAge time.Duration) (control.Config, Enrollment, []byte, Report, ed25519.PrivateKey) {
	t.Helper()
	ctx := t.Context()
	f.enroll(t)
	peer := f.e
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	peer.Node, peer.PublicKey = identity(pub), pub
	raw, err := SignEnrollment(peer, f.owner)
	must(t, err)
	_, err = f.r.ApplyEnrollment(ctx, f.p, id("new-recipient"), "INITIAL_ENROLLMENT", raw, 0)
	must(t, err)
	cfg := configFixture(t, f)
	now := time.Now().Unix()
	cfg.NotBefore = now - 240
	cfg.Nodes = append(cfg.Nodes, policy.Node{ID: peer.Node, Class: "trusted", Endpoint: "https://recipient.invalid"})
	d := &cfg.Domains[0]
	writer, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	d.Trust.Writer = writer
	d.OfflineUntilUnix = sourceUntil
	d.PeerReadbackMaxAgeSeconds = int64(sourceAge / time.Second)
	d.Placement.Holders = append(d.Placement.Holders, peer.Node)
	d.Placement.Edges = []policy.Edge{{From: cfg.Node, To: peer.Node, Mode: mode}}
	initial := configurationMutation(t, f, cfg, "permitted-edge", 0)
	preview, err := f.r.PreviewConfiguration(ctx, f.p, f.e.Tenant, cfg.Node, initial)
	must(t, err)
	initial.PreviewDigest = preview.CandidateDigest
	_, err = f.r.ApplyConfiguration(ctx, f.p, f.e.Tenant, cfg.Node, initial)
	must(t, err)

	catalog := generation.Catalog{
		Format: generation.Format, KitFormat: generation.KitFormat, Domain: d.Trust.Domain,
		Repository: d.Trust.Repository, Epoch: d.Trust.Epoch, Sequence: 1, SnapshotUnix: now - 200, Policy: 1,
		Kits: []generation.Kit{{
			File: id("retained-file"), Version: id("retained-version"),
			Root:    generation.Object{ID: id("retained-root"), Bytes: 19},
			Objects: []generation.Object{{ID: id("retained-object"), Bytes: 71}},
		}},
	}
	signed, err := generation.SignCatalog(catalog, key)
	must(t, err)
	report := completeObservationReport(f, 1, cfg.Revision, now)
	item := &report.Generations[0]
	item.Generation, item.Sequence, item.CreatedUnix, item.Objects = storage.Hash(signed), catalog.Sequence, catalog.SnapshotUnix, 2
	cfg.Revision++
	d.OfflineUntilUnix = 0
	d.PeerReadbackMaxAgeSeconds = 0
	cfg.Replication = []control.Replication{{Domain: d.Trust.Domain, From: cfg.Node, To: peer.Node, Mode: mode, Epoch: 5, PeerRevision: 1}}
	return cfg, peer, signed, report, key
}

func TestManagementConfigurationPreviewUsesRetainedReplicationCatalog(t *testing.T) {
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			h := newHTTPFixtureWithReportAge(t, false, 2*time.Minute)
			f := h.f
			cfg, peer, catalog, report := retainedPeerCandidate(t, f, mode, 0)
			gen := storage.Hash(catalog)
			rule := cfg.Replication[0]
			job := rule.Job(cfg.Domains[0].Trust, gen)
			check := func(candidate control.Config, op string, want int) {
				t.Helper()
				var expected uint64
				if candidate.Node == f.e.Node {
					expected = 1
				}
				input := configurationMutation(t, f, candidate, "replication-preview", expected)
				req := PeerVolumeRequest{Mutation: input, PeerOperation: op, Catalog: catalog}
				path := "/api/v1/tenants/" + f.e.Tenant + "/nodes/" + candidate.Node + "/configuration/preview?include=declared-peer-volume"
				status, raw := h.request(t, h.owner, http.MethodPost, path, req)
				if status != want {
					t.Fatalf("retained generation preview status %d, want %d", status, want)
				}
				if want != http.StatusOK {
					return
				}
				var got PeerVolumePreview
				must(t, json.Unmarshal(raw, &got))
				volume := DeclaredPeerVolume{Operation: op, Domain: rule.Domain, Generation: gen,
					From: f.e.Node, To: peer.Node, Mode: mode, UniqueObjectBytes: 90, UniqueObjects: 2, CatalogBytes: len(catalog)}
				if got.Format != PeerVolumePreviewFormat || got.PeerVolume != volume || got.Preview.EstimatedBytes != nil ||
					got.Preview.CapacityState != "UNKNOWN" || got.Preview.CandidateDigest != storage.Hash(input.Document) ||
					bytes.Contains(raw, []byte(id("retained-object"))) || bytes.Contains(raw, []byte("recipient.invalid")) {
					t.Fatal("wrong selected generation, leaked metadata or estimate for all history")
				}
			}
			recipient := cfg
			recipient.Node = peer.Node
			check(recipient, job.Operation, http.StatusNotFound)
			publish := func(state string, age int64, item Generation) {
				t.Helper()
				report.InventoryState = state
				report.Generations[0] = item
				report.ObservedUnix = time.Now().Unix() - age
				acceptCompleteObservationReport(t, f, report)
				report.Sequence++
			}
			good := report.Generations[0]
			publish("OBSERVED", 140, good)
			check(cfg, job.Operation, http.StatusNotFound)
			publish("OBSERVED", 80, good) // Within HTTP freshness but outside the source domain's limit.
			check(recipient, job.Operation, http.StatusNotFound)
			publish("UNKNOWN", 0, good)
			check(cfg, job.Operation, http.StatusNotFound)
			wrong := good
			wrong.Status = "INCOMPLETE"
			publish("OBSERVED", 0, wrong)
			check(cfg, job.Operation, http.StatusNotFound)
			wrong = good
			wrong.Target = peer.Node
			publish("OBSERVED", 0, wrong)
			check(recipient, job.Operation, http.StatusNotFound)
			wrong = good
			wrong.Sequence++
			publish("OBSERVED", 0, wrong)
			check(cfg, job.Operation, http.StatusForbidden)
			report.ConfigurationRevision++
			publish("OBSERVED", 0, good)
			check(cfg, job.Operation, http.StatusNotFound)
			report.ConfigurationRevision--
			publish("OBSERVED", 0, good)

			before, err := f.r.store.Read("registry.json")
			must(t, err)
			check(cfg, job.Operation, http.StatusOK)
			check(recipient, job.Operation, http.StatusOK)
			check(cfg, rule.ID(cfg.Domains[0].Trust), http.StatusForbidden)
			check(recipient, rule.Job(cfg.Domains[0].Trust, id("different-generation")).Operation, http.StatusForbidden)
			conflict := cfg
			conflict.Jobs = []control.Job{job}
			check(conflict, job.Operation, http.StatusForbidden)
			conflict.Jobs[0].Generation = id("different-generation")
			check(conflict, job.Operation, http.StatusForbidden)
			foreign := recipient
			foreign.Domains = append([]control.Domain{}, cfg.Domains...)
			maintenance, _, err := ed25519.GenerateKey(rand.Reader)
			must(t, err)
			foreign.Domains[0].Trust.Maintenance = maintenance
			check(foreign, rule.Job(foreign.Domains[0].Trust, gen).Operation, http.StatusForbidden)
			after, err := f.r.store.Read("registry.json")
			must(t, err)
			if !bytes.Equal(before, after) {
				t.Fatal("preview mutated registry state")
			}

			// A pending revocation of the other endpoint fences the preview.
			subject, candidate := peer, cfg
			if mode == "pull" {
				subject, candidate = f.e, recipient
			}
			subject.Revision++
			subject.Revoked = true
			revocation, err := SignEnrollment(subject, f.owner)
			must(t, err)
			f.r.Fault = interruptAt("management-enrollment-intent-durable")
			_, err = f.r.ApplyEnrollment(t.Context(), f.p, id("revoke-endpoint"), "REVOKE", revocation, subject.Revision-1)
			f.r.Fault = nil
			if err == nil {
				t.Fatal("pending revocation was not injected")
			}
			check(candidate, job.Operation, http.StatusConflict)
		})
	}
}

func TestManagementRetainedPeerVolumeRechecksFreshnessDomainAndRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		ctx := t.Context()
		now := time.Now().Unix()
		cfg, peer, catalog, report := retainedPeerCandidate(t, f, "pull", now+9)
		cfg.Node = peer.Node
		acceptCompleteObservationReport(t, f, report)
		admit := func(maxAge time.Duration) (peerVolumeAdmission, error) {
			t.Helper()
			input := configurationMutation(t, f, cfg, "timed-preview", 0)
			candidate, err := control.Verify(input.Document, f.options.Owner, cfg.Node)
			must(t, err)
			job := candidate.Replication[0].Job(candidate.Domains[0].Trust, storage.Hash(catalog))
			req := PeerVolumeRequest{Mutation: input, PeerOperation: job.Operation, Catalog: catalog}
			var admitted peerVolumeAdmission
			err = f.r.store.WithLock(ctx, func() error {
				state, err := f.r.load()
				if err != nil {
					return err
				}
				admitted, err = f.r.admitPeerVolume(ctx, state, f.e.Tenant, candidate, &req, time.Now(), maxAge)
				return err
			})
			return admitted, err
		}
		check := func(admitted peerVolumeAdmission, want error) {
			t.Helper()
			got, err := f.r.peerVolume(ctx, admitted, catalog)
			if !errors.Is(err, want) || want != nil && got != (DeclaredPeerVolume{}) {
				t.Fatalf("catalog verification returned %v, want %v", err, want)
			}
		}

		fresh, err := admit(time.Second)
		must(t, err)
		time.Sleep(time.Second)
		check(fresh, nil) // The cutoff second still counts.
		time.Sleep(time.Second)
		check(fresh, ErrDenied)

		prior, err := admit(time.Minute)
		must(t, err)
		report.Sequence++
		report.ObservedUnix = time.Now().Unix()
		acceptCompleteObservationReport(t, f, report)
		check(prior, ErrConflict)

		cfg.Domains[0].OfflineUntilUnix = now + 5
		local, err := admit(time.Minute)
		must(t, err)
		time.Sleep(3 * time.Second)
		check(local, ErrDenied)
		if _, err := admit(time.Minute); !errors.Is(err, ErrDenied) {
			t.Fatal("expired candidate domain admitted", err)
		}
		cfg.Domains[0].OfflineUntilUnix = 0
		source, err := admit(time.Minute)
		must(t, err)
		time.Sleep(4 * time.Second)
		check(source, ErrDenied)
		if _, err := admit(time.Minute); !errors.Is(err, ErrDenied) {
			t.Fatal("expired source domain admitted", err)
		}
	})
}
