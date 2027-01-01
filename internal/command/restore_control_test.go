package command

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func TestRestoreControlEnvelopeBindsOneTarget(t *testing.T) {
	f := newFixture(t)
	owner := f.owner.Public().(ed25519.PublicKey)
	for _, kind := range []string{"pause", "resume"} {
		env := f.envelope
		env.Request.Kind = kind
		domain := env.Request.Digest()
		env.Request.RestoreOperation = id("restore")
		env.Request.RestoreEnvelopeDigest = id("restore envelope")
		if domain == env.Request.Digest() {
			t.Fatal("addressed command aliases the entire domain")
		}
		raw, err := SignEnvelope(env, owner, f.service)
		must(t, err)
		got, _, err := VerifyEnvelope(raw, owner)
		must(t, err)
		if got.Request.RestoreOperation != env.Request.RestoreOperation ||
			got.Request.RestoreEnvelopeDigest != env.Request.RestoreEnvelopeDigest {
			t.Fatal("restore selection lost in transit")
		}
		for _, field := range []string{env.Request.RestoreOperation, env.Request.RestoreEnvelopeDigest} {
			altered := bytes.Replace(raw, []byte(field), []byte(id("sibling")), 1)
			if _, _, err = VerifyEnvelope(altered, owner); err == nil {
				t.Fatal("target not covered by the service signature")
			}
		}
		for name, edit := range map[string]func(*Request){
			"missing operation": func(r *Request) { r.RestoreOperation = "" },
			"missing digest":    func(r *Request) { r.RestoreEnvelopeDigest = "" },
			"bad operation":     func(r *Request) { r.RestoreOperation = "abc" },
			"bad digest":        func(r *Request) { r.RestoreEnvelopeDigest = "xyz" },
			"self":              func(r *Request) { r.RestoreOperation = r.Operation },
			"job":               func(r *Request) { r.Job = id("transfer") },
			"generation":        func(r *Request) { r.Generation = id("generation") },
			"preset":            func(r *Request) { r.Preset = id("preset") },
			"versions":          func(r *Request) { r.Versions = []string{id("version")} },
			"permit":            func(r *Request) { r.MaintenancePermit = []byte("permit") },
			"retention":         func(r *Request) { r.RetentionGrant = []byte("grant") },
			"retry":             func(r *Request) { r.Kind, r.Job = "retry", id("retry") },
			"restore":           func(r *Request) { r.Kind, r.Generation, r.Preset = "restore", id("g"), id("p") },
			"scrub":             func(r *Request) { r.Kind, r.Generation = "scrub", id("g") },
			"maintenance": func(r *Request) {
				r.Kind, r.Reason, r.MaintenancePermit = "maintenance", "OWNER_MAINTENANCE", []byte("permit")
			},
		} {
			bad := env
			edit(&bad.Request)
			if _, err := SignEnvelope(bad, owner, f.service); err == nil {
				t.Fatalf("%s signed with %s", kind, name)
			}
		}
	}
}
