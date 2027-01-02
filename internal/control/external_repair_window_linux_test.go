package control

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/policy"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/upload"
)

func TestExternalRepairWindowSignedBounds(t *testing.T) {
	c, owner := configFixture(t)
	for _, tc := range []struct {
		name     string
		interval int64
		audited  int
		enabled  bool
		repairs  int
		valid    bool
		want     int
	}{
		{"disabled", 0, 0, false, 0, true, 0},
		{"audit only", 2, 16, false, 0, true, 0},
		{"legacy defaults", 2, 0, true, 0, true, 1},
		{"legacy deep audit", 2, 16, true, 0, true, 1},
		{"explicit latest", 2, 0, true, 1, true, 1},
		{"subset", 2, 16, true, 3, true, 3},
		{"maximum", 30 * 24 * 3600, 16, true, 16, true, 16},
		{"no audit", 0, 0, true, 1, false, 0},
		{"legacy without audit", 0, 0, true, 0, false, 0},
		{"no owner permission", 2, 2, false, 2, false, 0},
		{"short interval", 1, 2, true, 2, false, 0},
		{"long interval", 30*24*3600 + 1, 2, true, 2, false, 0},
		{"negative audit", 2, -1, true, 1, false, 0},
		{"excess audit", 2, 17, true, 1, false, 0},
		{"negative repair", 2, 2, true, -1, false, 0},
		{"beyond default audit", 2, 0, true, 2, false, 0},
		{"beyond explicit audit", 2, 3, true, 4, false, 0},
		{"beyond maximum", 2, 16, true, 17, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &c.Domains[0]
			d.ExternalAuditIntervalSeconds, d.ExternalAuditGenerations = tc.interval, tc.audited
			d.ExternalRepairMissing, d.ExternalRepairGenerations = tc.enabled, tc.repairs
			if got := d.ExternalRepairWindow(); got != tc.want {
				t.Fatalf("effective repair window %d, want %d", got, tc.want)
			}
			raw, err := Sign(c, owner)
			if !tc.valid {
				if err == nil {
					t.Fatal("signed invalid repair policy")
				}
				return
			}
			must(t, err)
			signed, err := Verify(raw, owner.Public().(ed25519.PublicKey), c.Node)
			must(t, err)
			got := signed.Domains[0]
			if got.ExternalRepairGenerations != tc.repairs || got.ExternalRepairWindow() != tc.want {
				t.Fatal("signed repair policy changed during verification")
			}
		})
	}
}

func TestExternalRepairWindowLegacyEncodingAndTamper(t *testing.T) {
	type legacyDomain struct {
		Interval  int64             `json:"externalAuditIntervalSeconds"`
		Audit     int               `json:"externalAuditGenerations"`
		Repair    bool              `json:"externalRepairMissing"`
		Trust     generation.Trust  `json:"trust"`
		Planner   ed25519.PublicKey `json:"planner"`
		Placement policy.Placement  `json:"placement"`
	}
	for _, format := range []string{Format, SettlementConfigFormat} {
		c, owner := configFixture(t)
		c.Format = format
		d := &c.Domains[0]
		d.ExternalAuditIntervalSeconds, d.ExternalAuditGenerations, d.ExternalRepairMissing = 60, 4, true
		old, err := json.Marshal(legacyDomain{60, 4, true, d.Trust, d.Planner, d.Placement})
		must(t, err)
		legacy, err := Sign(c, owner)
		must(t, err)
		if !bytes.Contains(legacy, old) || bytes.Contains(legacy, []byte("externalRepairGenerations")) {
			t.Fatal("omitted repair window changed legacy encoding")
		}
		d.ExternalRepairGenerations = 2
		raw, err := Sign(c, owner)
		must(t, err)
		var wire struct {
			Domains []json.RawMessage `json:"domains"`
		}
		must(t, json.Unmarshal(raw, &wire))
		if len(wire.Domains) != 1 || storage.Decode(wire.Domains[0], &legacyDomain{}, MaxConfig) == nil {
			t.Fatal("strict legacy reader silently accepted expanded repair authority")
		}
		// Both values fit the audit window. Only the owner signature distinguishes them.
		altered := bytes.Replace(raw, []byte(`"externalRepairGenerations":2`), []byte(`"externalRepairGenerations":3`), 1)
		if bytes.Equal(raw, altered) {
			t.Fatal("missing explicit repair field")
		}
		if _, err := Verify(altered, owner.Public().(ed25519.PublicKey), c.Node); err == nil {
			t.Fatal("unsigned widening of the repair window")
		}
		d.ExternalRepairGenerations = 0
		again, err := Sign(c, owner)
		must(t, err)
		if !bytes.Equal(again, legacy) {
			t.Fatal("zero repair window changed legacy signed bytes")
		}
	}
}

func TestExternalRepairWindowRequiresIndependentDelegation(t *testing.T) {
	c, owner := configFixture(t)
	worker, _ := key(t)
	c.Node = upload.Identity(worker)
	c.Nodes = []policy.Node{{ID: c.Node, Class: "trusted"}}
	d := &c.Domains[0]
	pub, planner := key(t)
	d.Planner = pub
	d.ExternalAuditIntervalSeconds, d.ExternalAuditGenerations = 60, 4
	profile := storage.Profile{Kind: "webdav", Endpoint: "https://storage.invalid/collection",
		Namespace: storage.Hash([]byte(d.Trust.Domain + "/" + d.Trust.Repository)), MaxObjectBytes: 64 << 10,
		Concurrency: 1, RequestsPerSecond: 1, Attempts: 1, TimeoutMillis: 1000, CredentialScope: "namespace", NoDelete: true}
	c.Targets = []Target{{ID: profile.ID(), Profile: profile}}
	d.Placement = policy.Placement{Domain: d.Trust.Domain, AllowedClasses: []string{"trusted", "external"},
		Holders: []string{c.Node}, Targets: []string{profile.ID()}, CloudEdges: []policy.CloudEdge{{Node: c.Node, Target: profile.ID()}}}
	grant := upload.Delegation{Format: upload.DelegationFormat, Trust: d.Trust, Epoch: 1, Profile: profile,
		AllowedClasses: []string{"trusted"}, Workers: []upload.Worker{{ID: c.Node, Class: "trusted", PublicKey: worker}},
		StartMillis: c.NotBefore * 1000, ExpiresUnix: c.ExpiresUnix, SlotMillis: 1000}
	generationID := storage.Hash([]byte("retained generation"))
	missing := upload.MissingRepair{Part: storage.Hash([]byte("missing part")), ObservedUnix: c.NotBefore}
	for _, enabled := range []bool{false, true} {
		d.ExternalRepairMissing = enabled
		d.ExternalRepairGenerations = 0
		if enabled {
			d.ExternalRepairGenerations = 3
		}
		for _, allowed := range []bool{false, true} {
			grant.AllowMissingRepair = allowed
			raw, err := upload.SignDelegation(grant, planner)
			must(t, err)
			c.Uploads = []json.RawMessage{raw}
			signed, err := Sign(c, owner)
			must(t, err)
			verified, err := Verify(signed, owner.Public().(ed25519.PublicKey), c.Node)
			must(t, err)
			autonomy, err := verified.CompileAutonomy()
			must(t, err)
			job := UploadJob(raw, grant, generationID, c.Node)
			if !verified.AutonomousUpload(job) || !autonomy.Permits(job) {
				t.Fatal("repair policy blocked ordinary upload")
			}
			repair := UploadRepairJob(raw, grant, generationID, c.Node, missing)
			want := enabled && allowed
			if verified.AutonomousUpload(repair) != want || autonomy.Permits(repair) != want {
				t.Fatalf("wrong repair authority for owner=%t planner=%t", enabled, allowed)
			}
		}
	}
}
