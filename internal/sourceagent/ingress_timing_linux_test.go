package sourceagent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type ingressHandlerTime struct {
	calls, elapsedNS atomic.Int64
}

type ingressAT03HTTPTiming struct {
	objectPut, objectGet, objectHead ingressHandlerTime
	catalogPut, catalogGet, other    ingressHandlerTime
	resumeHints                      atomic.Int64
}

// Use the original writer, request, context and deadlines. These are sums
// of server handler durations including failed attempts, not client latency.
func (m *ingressAT03HTTPTiming) serve(next http.Handler, w http.ResponseWriter, r *http.Request) {
	group := &m.other
	switch {
	case strings.Contains(r.URL.Path, "/objects/"):
		switch r.Method {
		case http.MethodPut:
			group = &m.objectPut
		case http.MethodGet:
			group = &m.objectGet
		case http.MethodHead:
			group = &m.objectHead
		}
	case strings.HasSuffix(r.URL.Path, "/catalog"):
		switch r.Method {
		case http.MethodPut:
			group = &m.catalogPut
		case http.MethodGet:
			group = &m.catalogGet
		}
	}
	started := time.Now()
	next.ServeHTTP(w, r)
	group.elapsedNS.Add(time.Since(started).Nanoseconds())
	group.calls.Add(1)
	// Only the pending catalog branch advertises a resume hint. This
	// measures advertised headers, not the status received by the client.
	if group == &m.catalogPut && w.Header().Get("Outpost-Catalog-Resume") != "" {
		m.resumeHints.Add(1)
	}
}

func (m *ingressAT03HTTPTiming) line(phase string) string {
	var line strings.Builder
	fmt.Fprintf(&line, "INGRESS_AT03_HTTP_TIMING phase=%s", phase)
	appendGroup := func(name string, group *ingressHandlerTime) {
		fmt.Fprintf(&line, " %s-count=%d %s-elapsed-ns=%d", name, group.calls.Load(), name, group.elapsedNS.Load())
	}
	appendGroup("object-put", &m.objectPut)
	appendGroup("object-get", &m.objectGet)
	appendGroup("object-head", &m.objectHead)
	appendGroup("catalog-put", &m.catalogPut)
	appendGroup("catalog-get", &m.catalogGet)
	appendGroup("other", &m.other)
	fmt.Fprintf(&line, " catalog-resume-hints=%d", m.resumeHints.Load())
	return line.String()
}

func TestIngressAT03HTTPHandlerTiming(t *testing.T) {
	var m ingressAT03HTTPTiming
	for _, step := range []struct {
		method, resource string
		status           int
		group            *ingressHandlerTime
	}{
		{http.MethodPut, "objects/private", http.StatusOK, &m.objectPut},
		{http.MethodGet, "objects/private", http.StatusOK, &m.objectGet},
		{http.MethodHead, "objects/private", http.StatusNotFound, &m.objectHead},
		{http.MethodPut, "catalog", http.StatusAccepted, &m.catalogPut},
		{http.MethodPut, "catalog", http.StatusOK, &m.catalogPut},
		{http.MethodGet, "catalog", http.StatusOK, &m.catalogGet},
		{http.MethodPut, "ack", http.StatusOK, &m.other},
	} {
		req := httptest.NewRequest(step.method, "/captures/private/"+step.resource, nil)
		rec := httptest.NewRecorder()
		before := step.group.calls.Load()
		prior := step.group.elapsedNS.Load()
		var entered, returned time.Time
		m.serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered = time.Now()
			if w != rec || r != req {
				t.Fatal("timing replaced the original writer or request")
			}
			if step.status == http.StatusAccepted {
				w.Header().Set("Outpost-Catalog-Resume", "private")
			}
			w.WriteHeader(step.status)
			returned = time.Now()
		}), rec, req)
		if entered.IsZero() || rec.Code != step.status || step.group.calls.Load() != before+1 ||
			step.group.elapsedNS.Load()-prior < returned.Sub(entered).Nanoseconds() {
			t.Fatal("missing or misclassified handler observation", step.method, step.status)
		}
	}
	line := m.line("base")
	if !strings.HasPrefix(line, "INGRESS_AT03_HTTP_TIMING phase=base ") || strings.Contains(line, "private") ||
		!strings.Contains(line, " catalog-put-count=2 ") || !strings.HasSuffix(line, " catalog-resume-hints=1") {
		t.Fatal("unexpected handler timing report", line)
	}
}
