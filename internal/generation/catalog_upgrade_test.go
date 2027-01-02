package generation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func upgradeTestKeys(t *testing.T) (Trust, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	writer, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	maintenance, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Trust{Domain: Hash([]byte("domain")), Repository: Hash([]byte("repo")), Epoch: 7, Writer: writer, Maintenance: maintenance}, key, other
}

func upgradeHeader(format string, tr Trust) string {
	return fmt.Sprintf(`{"format":%q,"domain":%q,"repository":%q,"writerEpoch":%d`, format, tr.Domain, tr.Repository, tr.Epoch)
}

func signUpgradeTestBody(key ed25519.PrivateKey, format, fields string) []byte {
	sig := ed25519.Sign(key, []byte(format+"\x00catalog\x00"+fields+"}"))
	return []byte(fields + `,"signature":"` + base64.StdEncoding.EncodeToString(sig) + `"}`)
}

func checkUpgradeError(t *testing.T, name string, raw []byte, tr Trust, want error) {
	t.Helper()
	c, refs, err := verifyCatalogWithRefs(raw, tr)
	if err != want || refs != nil || !reflect.DeepEqual(c, Catalog{}) {
		t.Fatalf("%s: expected empty catalog and refs with %v, got %v (refs %d)", name, want, err, len(refs))
	}
}

func TestCatalogUpgradeAuthenticatesFutureEnvelope(t *testing.T) {
	tr, key, _ := upgradeTestKeys(t)
	for _, version := range []string{"2", "10", "18446744073709551616"} {
		format := "outpost-generation-" + version
		// Nested names belong to the opaque body. Preserve even numbers that
		// cannot round-trip through the current catalog's numeric fields.
		fields := upgradeHeader(format, tr) + `,"tree":{"signature":false,"domain":[1e500,"new"]},"sequence":{"next":true}`
		raw := signUpgradeTestBody(key, format, fields)
		checkUpgradeError(t, version, raw, tr, ErrUpgradeRequired)
		if c, err := VerifyCatalog(raw, tr); err != ErrUpgradeRequired || !reflect.DeepEqual(c, Catalog{}) {
			t.Fatalf("public verification of %s: %v", version, err)
		}
	}
	// A new body under the existing format still goes through strict v1.
	if _, err := VerifyCatalog(signUpgradeTestBody(key, Format, upgradeHeader(Format, tr)+`,"new":true`), tr); err != ErrInvalid {
		t.Fatalf("unknown v1 fields: %v", err)
	}
}

func TestCatalogUpgradeRejectsInvalidEnvelopes(t *testing.T) {
	tr, key, other := upgradeTestKeys(t)
	const format = "outpost-generation-2"
	header := upgradeHeader(format, tr)
	fields := header + `,"new":true`
	raw := signUpgradeTestBody(key, format, fields)
	for name, invalid := range map[string][]byte{
		"missing signature":      []byte(fields + "}"),
		"short signature":        []byte(fields + `,"signature":"AA=="}`),
		"invalid base64":         []byte(fields + `,"signature":"` + strings.Repeat("!", 88) + `"}`),
		"wrong signer":           signUpgradeTestBody(other, format, fields),
		"wrong signed format":    signUpgradeTestBody(key, Format, fields),
		"modified payload":       bytes.Replace(raw, []byte("true"), []byte("null"), 1),
		"modified version":       bytes.Replace(raw, []byte(format), []byte("outpost-generation-3"), 1),
		"noncanonical signature": bytes.Replace(raw, []byte(`,"signature":`), []byte(`, "signature":`), 1),
		"trailing data":          append(bytes.Clone(raw), '\n'),
		"signature not last":     append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"extra":false}`)...),
	} {
		checkUpgradeError(t, name, invalid, tr, ErrInvalid)
	}
	for _, invalid := range []string{"outpost-generation-", "outpost-generation-0", "outpost-generation-02", "outpost-generation-+2", "outpost-generation-2.0", "outpost-generation-2x", "other-2"} {
		checkUpgradeError(t, invalid, signUpgradeTestBody(key, invalid, upgradeHeader(invalid, tr)+`,"new":true`), tr, ErrInvalid)
	}
	for name, invalid := range map[string]string{
		"domain":                strings.Replace(fields, tr.Domain, tr.Repository, 1),
		"repository":            strings.Replace(fields, tr.Repository, tr.Domain, 1),
		"epoch prefix":          strings.Replace(fields, `"writerEpoch":7`, `"writerEpoch":70`, 1),
		"noncanonical prefix":   strings.Replace(fields, `,"domain"`, `, "domain"`, 1),
		"duplicate format":      fields + `,"format":"outpost-generation-2"`,
		"duplicate domain":      fields + `,"domain":"other"`,
		"escaped repository":    fields + `,"reposit\u006fry":0`,
		"duplicate epoch":       fields + `,"writerEpoch":7`,
		"case-folded signature": fields + `,"Signature":"value"`,
		"duplicate signature":   fields + `,"signature":null`,
		"malformed body":        header + `,"new":[`,
		"two objects":           fields + `},{"other":true`,
		"invalid UTF-8":         fields + ",\"bad\":\"\xff\"",
	} {
		checkUpgradeError(t, name, signUpgradeTestBody(key, format, invalid), tr, ErrInvalid)
	}
}

func TestCatalogUpgradeSizeLimit(t *testing.T) {
	tr, key, _ := upgradeTestKeys(t)
	const format = "outpost-generation-2"
	header := upgradeHeader(format, tr) + `,"opaque":"`
	empty := signUpgradeTestBody(key, format, header+`"`)
	for _, size := range []int{MaxCatalog, MaxCatalog + 1} {
		raw := signUpgradeTestBody(key, format, header+strings.Repeat("x", size-len(empty))+`"`)
		if len(raw) != size {
			t.Fatal("bad size fixture", len(raw))
		}
		want := ErrUpgradeRequired
		if size > MaxCatalog {
			want = ErrInvalid
		}
		checkUpgradeError(t, "size limit", raw, tr, want)
	}
}
