package upload

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

// The expected boundaries are independent of the signing implementation.
// Explicit and omitted unit weights must occupy identical slots.
var handoffSigningCases = []struct {
	name    string
	weights []int
	slot    int64
	allow   bool
}{
	{"single", []int{0}, 300000, true},
	{"single-weighted", []int{4}, 300000, true},
	{"single-over-slot-limit", []int{1}, 300001, false},
	{"unit-boundary", []int{0, 1}, 110000, true},
	{"unit-over", []int{1, 0}, 110001, false},
	{"three-hundred-seconds", []int{0, 0, 0}, 300000, false},
	{"tied-leaders", []int{4, 1, 4}, 110000, true},
	{"tied-over", []int{4, 4, 1}, 110001, false},
	{"two-slots", []int{1, 4, 3}, 55000, true},
	{"two-over", []int{3, 0, 4}, 55001, false},
	{"three-slots", []int{4, 2, 0}, 36666, true},
	{"three-over", []int{2, 4, 0}, 36667, false},
	{"longest-run", []int{0, 1, 4}, 27500, true},
	{"longest-over", []int{4, 0, 0}, 27501, false},
}

func handoffGrant(f *fixture, weights []int, slot int64) Delegation {
	trust := f.authority.Generation
	workers := slices.Clone(f.workers[:len(weights)])
	for i, w := range weights {
		workers[i].Weight = w
	}
	now := time.Now()
	return Delegation{
		Format: DelegationFormat, Trust: trust, Epoch: 1, AllowedClasses: []string{"trusted"}, Workers: workers,
		StartMillis: now.UnixMilli(), ExpiresUnix: now.Add(time.Hour).Unix(), SlotMillis: slot,
		Profile: storage.Profile{
			Kind: "webdav", Endpoint: "https://handoff.invalid", Namespace: storage.Hash([]byte(trust.Domain + "/" + trust.Repository)),
			MaxObjectBytes: 64 << 10, Concurrency: 1, RequestsPerSecond: 10, Attempts: 1, TimeoutMillis: 3000,
			CredentialScope: "namespace", NoDelete: true,
		},
	}
}

func TestHandoffDirectSigningBudget(t *testing.T) {
	f := fixtureBytes(t, 128<<10)
	ctx := t.Context()
	catalog, err := f.replicas[0].Catalog(ctx, f.id)
	must(t, err)
	// A second, synthetic replica has a readable catalog but a missing
	// multipart object. Reading that object would mark the copy damaged.
	refs, err := generation.Dependencies(catalog, f.authority.Generation)
	must(t, err)
	multipart := slices.IndexFunc(refs, func(ref generation.Object) bool { return ref.Bytes > 64<<10 })
	if multipart < 0 {
		t.Fatal("expected a multipart dependency")
	}
	must(t, os.Remove(filepath.Join(f.dirs[1], "objects", refs[multipart].ID)))
	for _, tc := range handoffSigningCases {
		t.Run(tc.name, func(t *testing.T) {
			p := handoffGrant(f, tc.weights, tc.slot).template()
			source := f.replicas[0]
			if !tc.allow {
				source = f.replicas[1]
			}
			raw, err := Build(ctx, source, f.id, p, f.planner)
			reads := 0
			fromCatalog, catalogErr := BuildFromCatalog(ctx, f.authority.Generation, f.id, catalog, p, f.planner,
				func(ctx context.Context, ref generation.Object) ([]byte, error) {
					reads++
					return f.replicas[0].ReadObject(ctx, f.id, ref)
				})
			if !tc.allow {
				if !errors.Is(err, ErrDenied) || !errors.Is(catalogErr, ErrDenied) || raw != nil || fromCatalog != nil || reads != 0 {
					t.Fatalf("refusal must precede payload access: Build=%v BuildFromCatalog=%v reads=%d", err, catalogErr, reads)
				}
				_, err = source.Catalog(ctx, f.id)
				must(t, err)
				return
			}
			must(t, err)
			must(t, catalogErr)
			got, err := Verify(raw, f.authority)
			must(t, err)
			if reads == 0 || !bytes.Equal(raw, fromCatalog) || got.SlotMillis != tc.slot || !reflect.DeepEqual(got.Workers, p.Workers) {
				t.Fatal("direct builders must sign the same multipart plan with unchanged assignments")
			}
		})
	}
	// Balanced assignment has no weights but still requires a handoff.
	balanced := handoffGrant(f, []int{0, 1, 0}, 110000).template()
	balanced.Assignment = BalancedAssignment
	raw, err := Build(ctx, f.replicas[0], f.id, balanced, f.planner)
	must(t, err)
	_, err = Verify(raw, f.authority)
	must(t, err)
	balanced.SlotMillis++
	if raw, err = Build(ctx, f.replicas[0], f.id, balanced, f.planner); !errors.Is(err, ErrDenied) || raw != nil {
		t.Fatal("balanced assignment exceeded the handoff budget", err)
	}
}

func TestHandoffDelegationSigningBudget(t *testing.T) {
	f := fixtureBytes(t, 1024)
	for _, tc := range handoffSigningCases {
		t.Run(tc.name, func(t *testing.T) {
			d := handoffGrant(f, tc.weights, tc.slot)
			raw, err := SignDelegation(d, f.planner)
			if !tc.allow {
				if !errors.Is(err, ErrDenied) || raw != nil {
					t.Fatal("signed an inadmissible delegation", err)
				}
				return
			}
			must(t, err)
			got, err := VerifyDelegation(raw, f.authority)
			must(t, err)
			if got.SlotMillis != tc.slot || !reflect.DeepEqual(got.Workers, d.Workers) {
				t.Fatal("delegation changed slot duration or weights")
			}
		})
	}
}

func TestHandoffHistoricalSignaturesRemainReadable(t *testing.T) {
	f := fixtureBytes(t, 1024)
	ctx := t.Context()
	d := handoffGrant(f, []int{0, 4, 1}, 27500)
	raw, err := Build(ctx, f.replicas[0], f.id, d.template(), f.planner)
	must(t, err)
	// Reproduce both original signing envelopes independently of today's
	// admission checks. No new planning authority is issued on restart.
	d.SlotMillis = 300000
	direct := changePlan(t, f, raw, func(p *Plan) { p.SlotMillis = d.SlotMillis })
	unsigned, err := json.Marshal(d)
	must(t, err)
	d.Signature = ed25519.Sign(f.planner, append([]byte(DelegationFormat+"\x00"), unsigned...))
	grant, err := json.Marshal(d)
	must(t, err)
	old, err := VerifyDelegation(grant, f.authority)
	must(t, err)
	if !reflect.DeepEqual(old, d) {
		t.Fatal("historical delegation changed")
	}
	derived, err := BuildDerived(ctx, f.replicas[0], f.id, grant, f.authority)
	must(t, err)
	for _, tc := range []struct {
		name       string
		raw, grant []byte
	}{{"direct", direct, nil}, {"delegated", derived, grant}} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Verify(tc.raw, f.authority)
			must(t, err)
			if p.SlotMillis != d.SlotMillis || !reflect.DeepEqual(p.Workers, d.Workers) || !bytes.Equal(p.Delegation, tc.grant) {
				t.Fatal("historical plan binding changed")
			}
			dir := filepath.Join(f.base, tc.name)
			must(t, os.Mkdir(dir, 0700))
			j, err := Open(dir, tc.raw, f.workers[0].ID, f.authority, true)
			must(t, err)
			must(t, j.Close())
			saved, err := os.ReadFile(filepath.Join(dir, "plan.json"))
			must(t, err)
			if !bytes.Equal(saved, tc.raw) {
				t.Fatal("journal changed the original plan bytes")
			}
			j, err = Open(dir, saved, f.workers[0].ID, f.authority, false)
			must(t, err)
			defer j.Close()
			state, err := j.Status(ctx)
			must(t, err)
			if state.Plan != storage.Hash(tc.raw) || state.Phase != "PENDING" {
				t.Fatal("historical journal did not reopen with the original digest")
			}
		})
	}
}
