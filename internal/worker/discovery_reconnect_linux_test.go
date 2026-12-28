package worker

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/peer"
)

// Preserve ResponseController deadlines. The interval ends on arrival of the
// inventory request, but only a successful response qualifies that timestamp.
type bridgeInventoryResponse struct {
	http.ResponseWriter
	status int
}

func (w *bridgeInventoryResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *bridgeInventoryResponse) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

type bridgeResumeProbe struct {
	follower, domain, rule string
	denied                 atomic.Int32
	retried                chan struct{}
	open                   chan struct{}
	catalogs               map[string]string
	inventory, catalog     chan time.Time
}

func newBridgeResumeProbe(pull control.Replication, rule string) *bridgeResumeProbe {
	return &bridgeResumeProbe{
		follower: pull.To, domain: pull.Domain, rule: rule,
		retried: make(chan struct{}), open: make(chan struct{}),
		inventory: make(chan time.Time, 1), catalog: make(chan time.Time, 1),
	}
}

func (p *bridgeResumeProbe) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if peer.Identity(r.TLS.PeerCertificates[0]) != p.follower {
			next.ServeHTTP(w, r)
			return
		}
		inventory := r.Method == http.MethodGet && r.URL.Path == "/v1/"+p.domain+"/inventory" &&
			r.Header.Get("Outpost-Replication") == p.rule
		select {
		case <-p.open:
		default:
			// Discovery records RETRY_WAIT before polling this route again.
			if inventory && p.denied.Add(1) == 2 {
				close(p.retried)
			}
			http.Error(w, "bridge unavailable", http.StatusServiceUnavailable)
			return
		}
		arrived := time.Now()
		if inventory {
			response := &bridgeInventoryResponse{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(response, r)
			if response.status == http.StatusOK && response.Header().Get("Content-Type") == "application/json" {
				select {
				case p.inventory <- arrived:
				default:
				}
			}
			return
		}
		if op := p.catalogs[r.URL.Path]; op != "" && r.Method == http.MethodGet &&
			r.Header.Get("Outpost-Mode") == "pull" && r.Header.Get("Outpost-Operation") == op {
			select {
			case p.catalog <- arrived:
			default:
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (p *bridgeResumeProbe) resume(t *testing.T, follower *Worker, jobs ...control.Job) (time.Duration, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	select {
	case <-p.retried:
	case <-ctx.Done():
		t.Fatal("follower did not retry discovery while the bridge was unavailable")
	}
	state, err := follower.DiscoveryStatus(ctx)
	must(t, err)
	status, err := follower.Status(ctx)
	must(t, err)
	if state.Revision != 1 || state.Routes[p.rule].Phase != "RETRY_WAIT" || len(status.Jobs) != 0 {
		t.Fatal("outage did not leave discovery retryable with an empty transfer queue")
	}
	p.catalogs = make(map[string]string, len(jobs))
	for _, job := range jobs {
		p.catalogs["/v1/"+p.domain+"/generations/"+job.Generation+"/catalog"] = job.Operation
	}

	// Closing open publishes the exact expected requests to concurrent handlers.
	// Both observations share one deadline, independent of transfer completion.
	opened := time.Now()
	close(p.open)
	deadline := time.NewTimer(time.Until(opened.Add(time.Minute)))
	defer deadline.Stop()
	elapsed := func(event <-chan time.Time) time.Duration {
		t.Helper()
		select {
		case at := <-event:
			return at.Sub(opened)
		case <-deadline.C:
			t.Fatal("automatic discovery and PULL did not start within 60 seconds")
		case <-t.Context().Done():
			t.Fatal("bridge recovery canceled")
		}
		return 0
	}
	inventory, catalog := elapsed(p.inventory), elapsed(p.catalog)
	if inventory <= 0 || catalog < inventory || catalog > time.Minute {
		t.Fatal("invalid automatic discovery or PULL start interval", inventory, catalog)
	}
	return inventory, catalog
}
