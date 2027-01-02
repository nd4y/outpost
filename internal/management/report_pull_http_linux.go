package management

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/nd4y/outpost/internal/storage"
)

const (
	ReportPullStatusFormat  = "outpost-report-pull-status-1"
	ReportPullControlFormat = "outpost-report-pull-control-1"
)

type ReportPullStatus struct {
	Format          string `json:"format"`
	Tenant          string `json:"tenant"`
	Node            string `json:"node"`
	Domain          string `json:"domain"`
	Revision        uint64 `json:"revision"`
	Enabled         bool   `json:"enabled"`
	IntervalSeconds int    `json:"intervalSeconds"`
	Phase           string `json:"phase"`
	LastAttemptUnix int64  `json:"lastAttemptUnix"`
	LastSuccessUnix int64  `json:"lastSuccessUnix"`
	ErrorCode       string `json:"errorCode"`
}

type ReportPullControl struct {
	Format           string `json:"format"`
	Action           string `json:"action"`
	ExpectedRevision uint64 `json:"expectedRevision"`
}

// A nil control requests local status and must never initiate network I/O.
type ReportPullHandler func(context.Context, Principal, string, string, string, *ReportPullControl) (ReportPullStatus, error)

func (h *httpService) serveReportPull(w http.ResponseWriter, r *http.Request, p Principal, tenant, node, domain string) {
	if !storage.ID(domain) || r.URL.RawQuery != "" || r.Method != http.MethodGet && r.Method != http.MethodPost {
		failHTTP(w, ErrInvalid)
		return
	}
	if !p.Role("owner") || !p.Allows(tenant, domain) {
		failHTTP(w, ErrDenied)
		return
	}
	if h.reportPull == nil {
		failHTTP(w, ErrUnavailable)
		return
	}
	var control *ReportPullControl
	if r.Method == http.MethodPost {
		// Match field names exactly, including case. Never accept a client URL,
		// path, credential, policy or override of the local polling interval.
		var fields map[string]json.RawMessage
		if e := readHTTP(w, r, &fields, 1024); e != nil {
			failHTTP(w, e)
			return
		}
		control = new(ReportPullControl)
		if len(fields) != 3 || json.Unmarshal(fields["format"], &control.Format) != nil ||
			json.Unmarshal(fields["expectedRevision"], &control.ExpectedRevision) != nil ||
			json.Unmarshal(fields["action"], &control.Action) != nil ||
			control.Format != ReportPullControlFormat || control.ExpectedRevision == 0 || control.ExpectedRevision > MaxSafeInteger ||
			!oneOf(control.Action, "enable", "disable", "collect") {
			failHTTP(w, ErrInvalid)
			return
		}
	}
	out, e := h.reportPull(r.Context(), p, tenant, node, domain, control)
	if e != nil {
		failHTTP(w, e)
		return
	}
	writeHTTP(w, http.StatusOK, out)
}
