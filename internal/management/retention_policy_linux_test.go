package management

import (
	"bytes"
	"encoding/json"
	"strconv"
	"testing"
)

func TestManagementDomainPolicyReportsSignedRetirementMinimum(t *testing.T) {
	h := newHTTPFixture(t)
	f := h.f
	f.enroll(t)
	cfg := configFixture(t, f)
	path := h.base() + "/domains/" + cfg.Domains[0].Trust.Domain + "/policy"
	var expected uint64
	for _, minimum := range []int{1, 8, 0} {
		cfg.Revision = expected + 1
		cfg.Domains[0].RetirementMinimumCopies = minimum
		input := configurationMutation(t, f, cfg, "retention-minimum-"+strconv.Itoa(minimum), expected)
		before, err := f.r.PreviewConfiguration(t.Context(), f.p, f.e.Tenant, f.e.Node, input)
		must(t, err)
		input.PreviewDigest = before.CandidateDigest
		_, err = f.r.ApplyConfiguration(t.Context(), f.p, f.e.Tenant, f.e.Node, input)
		must(t, err)
		status, raw := h.request(t, h.owner, "GET", path, nil)
		var policy DomainPolicy
		must(t, json.Unmarshal(raw, &policy))
		if status != 200 || policy.ConfigurationRevision != cfg.Revision || policy.RetirementMinimumCopies != minimum ||
			bytes.Contains(raw, []byte(`"retirementMinimumCopies"`)) != (minimum > 0) {
			t.Fatal("wrong signed retirement minimum", minimum, status)
		}
		expected = cfg.Revision
	}
}
