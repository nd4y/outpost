package capture

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestPreparedMetadataRejectsAmbiguousEnrollment(t *testing.T) {
	_, _, trust, _, _, _ := preparedFixture(t)
	v1, err := json.Marshal(trust)
	must(t, err)
	var legacy PreparedTrust
	must(t, json.Unmarshal(v1, &legacy))
	roundtrip, err := json.Marshal(legacy)
	must(t, err)
	if !bytes.Equal(v1, roundtrip) || legacy.ExportFormat() != PreparedExportFormat || bytes.Contains(roundtrip, []byte("requiredFileXattrs")) {
		t.Fatal("legacy trust changed")
	}
	for _, extra := range []string{
		`"requiredFileXattrs":null`,
		`"RequiredFileXattrs":["user.backup"]`,
		`"requiredFileXattrs":["user.a"],"requiredFileXattrs":["user.b"]`,
		`"requiredFileXattrs":["user.a"],"requiredFileX\u0061ttrs":["user.b"]`,
		`"requiredFileXattrs":["user.a"],"maxFiles":5`,
		`"other":[]`,
	} {
		var rejected PreparedTrust
		if json.Unmarshal([]byte(string(v1[:len(v1)-1])+","+extra+"}"), &rejected) == nil {
			t.Fatal("ambiguous required attributes accepted")
		}
	}
	trust.RequiredFileXattrs = []string{"system.posix_acl_access", "user.test"}
	v2, err := json.MarshalIndent(trust, "", "  ")
	must(t, err)
	var decoded PreparedTrust
	must(t, json.Unmarshal(v2, &decoded))
	must(t, decoded.Validate())
	if decoded.ExportFormat() != PreparedMetadataExportFormat || decoded.metadataPolicyDigest() != trust.metadataPolicyDigest() {
		t.Fatal("lost required attributes")
	}
}
