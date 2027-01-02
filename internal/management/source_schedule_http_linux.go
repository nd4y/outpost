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
	if json.Unmarshal(raw, &fields) != nil {
		return ErrInvalid
	}
	if _, ok := target.(*SourceScheduleControl); ok {
		var format string
		if json.Unmarshal(fields["format"], &format) != nil {
			return ErrInvalid
		}
		if format == sourceScheduleImmediate {
			keys = append(keys, "startNow")
		}
	}
	if len(fields) != len(keys) {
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

func readSourceDocument(w http.ResponseWriter, r *http.Request, format string) ([]byte, error) {
	var input struct {
		Format   string `json:"format"`
		Document string `json:"document"`
	}
	if err := readSourceInput(w, r, &input, 16<<10, "format", "document"); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(input.Document)
	if input.Format != format || err != nil || len(raw) == 0 ||
		len(raw) > sourceorder.MaxDocument || base64.StdEncoding.EncodeToString(raw) != input.Document {
		return nil, ErrInvalid
	}
	return raw, nil
}

func (h *httpService) serveSourceSchedule(w http.ResponseWriter, r *http.Request, p Principal, tenant, node, domain string, suffix []string) {
	if !storage.ID(domain) || r.URL.RawQuery != "" || len(suffix) > 1 {
		failHTTP(w, ErrInvalid)
		return
	}
	observation := len(suffix) == 1 && suffix[0] == "observation"
	fromSource := len(suffix) == 1 && !(observation && r.Method == http.MethodGet)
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
	if observation {
		h.serveSourceObservation(w, r, access)
		return
	}
	var control *SourceScheduleControl
	var response []byte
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
	case fromSource && (suffix[0] == "receipt" || suffix[0] == "refusal") && r.Method == http.MethodPut:
		format := "outpost-source-assignment-ack-1"
		if suffix[0] == "refusal" {
			access.refusal = true
			format = "outpost-source-assignment-refusal-upload-1"
		}
		var err error
		response, err = readSourceDocument(w, r, format)
		if err != nil {
			failHTTP(w, err)
			return
		}
	default:
		failHTTP(w, ErrInvalid)
		return
	}
	status, document, err := h.registry.sourceSchedule(r.Context(), access, control, response)
	if err != nil {
		failHTTP(w, err)
		return
	}
	switch {
	case !fromSource:
		writeHTTP(w, http.StatusOK, status)
	case access.refusal:
		writeHTTP(w, http.StatusOK, struct {
			Format         string `json:"format"`
			OrderDigest    string `json:"orderDigest"`
			Revision       uint64 `json:"revision"`
			MinimumMinutes int64  `json:"minimumMinutes"`
		}{"outpost-source-assignment-refused-1", status.OrderDigest, status.Revision, status.MinimumMinutes})
	case response != nil:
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

func (h *httpService) serveSourceObservation(w http.ResponseWriter, r *http.Request, access sourceScheduleAccess) {
	var document []byte
	switch r.Method {
	case http.MethodGet:
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			failHTTP(w, ErrInvalid)
			return
		}
	case http.MethodPut:
		var err error
		document, err = readSourceDocument(w, r, "outpost-source-observation-upload-1")
		if err != nil {
			failHTTP(w, err)
			return
		}
		var observation sourceorder.Observation
		if storage.Decode(document, &observation, sourceorder.MaxDocument) != nil || observation.Format != sourceorder.ObservationFormat {
			failHTTP(w, ErrInvalid)
			return
		}
	default:
		failHTTP(w, ErrInvalid)
		return
	}
	view, err := h.registry.sourceObservation(r.Context(), access, document, h.maxAge)
	if err != nil {
		failHTTP(w, err)
		return
	}
	writeHTTP(w, http.StatusOK, view)
}
