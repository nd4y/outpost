package management

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"

	"github.com/nd4y/outpost/internal/sourceorder"
	"github.com/nd4y/outpost/internal/storage"
)

// In addition to duplicate detection, enforce exact JSON key spelling and
// presence. Missing or null enabled/expectedRevision must not mean false/0.
func readSourceInput(w http.ResponseWriter, r *http.Request, target any, limit int, keys ...string) error {
	var raw json.RawMessage
	if err := readHTTP(w, r, &raw, limit); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(keys) {
		return ErrInvalid
	}
	for _, key := range keys {
		value, ok := fields[key]
		if !ok || bytes.Equal(value, []byte("null")) {
			return ErrInvalid
		}
	}
	if json.Unmarshal(raw, target) != nil {
		return ErrInvalid
	}
	return nil
}

func (h *httpService) serveSourceSchedule(w http.ResponseWriter, r *http.Request, p Principal, tenant, node, domain string, suffix []string) {
	if !storage.ID(domain) || r.URL.RawQuery != "" || len(suffix) > 1 {
		failHTTP(w, ErrInvalid)
		return
	}
	fromSource := len(suffix) == 1
	if !p.Allows(tenant, domain) || !fromSource && !p.Role("owner") ||
		fromSource && (!p.Role("node") || !h.relays[p.Actor][node]) {
		failHTTP(w, ErrDenied)
		return
	}
	access := sourceScheduleAccess{tenant: tenant, node: node, domain: domain, principal: p, fromSource: fromSource,
		permitsSource: func(source string) bool {
			// Explicit principals override the enrollment-derived node principal.
			principal, configured := h.principals[source]
			return h.relays[source][node] && (!configured || principal.Role("node") && principal.Allows(tenant, domain))
		}}
	var control *SourceScheduleControl
	var receipt []byte
	switch {
	case !fromSource && r.Method == http.MethodGet, fromSource && suffix[0] == "assignment" && r.Method == http.MethodGet:
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			failHTTP(w, ErrInvalid)
			return
		}
	case !fromSource && r.Method == http.MethodPost:
		control = &SourceScheduleControl{}
		if err := readSourceInput(w, r, control, 4096, "format", "operationId", "expectedRevision", "source", "profile", "configurationDigest", "enabled", "intervalMinutes"); err != nil {
			failHTTP(w, err)
			return
		}
	case fromSource && suffix[0] == "receipt" && r.Method == http.MethodPut:
		var input struct {
			Format   string `json:"format"`
			Document string `json:"document"`
		}
		if err := readSourceInput(w, r, &input, 16<<10, "format", "document"); err != nil {
			failHTTP(w, err)
			return
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(input.Document)
		if input.Format != "outpost-source-assignment-ack-1" || err != nil || len(raw) == 0 ||
			len(raw) > sourceorder.MaxDocument || base64.StdEncoding.EncodeToString(raw) != input.Document {
			failHTTP(w, ErrInvalid)
			return
		}
		receipt = raw
	default:
		failHTTP(w, ErrInvalid)
		return
	}
	status, document, err := h.registry.sourceSchedule(r.Context(), access, control, receipt)
	if err != nil {
		failHTTP(w, err)
		return
	}
	switch {
	case !fromSource:
		writeHTTP(w, http.StatusOK, status)
	case receipt != nil:
		writeHTTP(w, http.StatusOK, struct {
			Format        string `json:"format"`
			OrderDigest   string `json:"orderDigest"`
			Revision      uint64 `json:"revision"`
			LocalRevision uint64 `json:"localRevision"`
		}{"outpost-source-assignment-acknowledged-1", status.OrderDigest, status.Revision, status.LocalRevision})
	default:
		writeHTTP(w, http.StatusOK, struct {
			Format   string `json:"format"`
			Document string `json:"document"`
		}{"outpost-source-assignment-delivery-1", base64.StdEncoding.EncodeToString(document)})
	}
}
