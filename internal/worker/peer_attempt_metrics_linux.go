package worker

import (
	"context"
	"crypto/ed25519"
	"math"
	"math/bits"
	"sort"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/management"
	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/telemetry"
)

// The combined worst case with two external targets fits the existing
// 64 KiB frame, including a separate known flag for each measurement.
const peerMetricPage = 2

type peerMetricScope struct {
	direction string
	jobs      map[string]JobState
}

func peerMetricRoutes(cfg control.Config, domain string, status Status, snapshot management.Snapshot) map[string]peerMetricScope {
	d, ok := cfg.DomainByID(domain)
	if !ok || status.Node != cfg.Node || cfg.Revision == 0 || cfg.Revision != status.Revision || cfg.Revision != snapshot.ConfigurationRevision {
		return nil
	}
	auto, err := cfg.CompileAutonomy()
	if err != nil {
		return nil
	}
	explicit := map[string]string{}
	for _, j := range cfg.Jobs {
		if j.Domain == domain && j.Executor == cfg.Node && (j.Kind == "push" || j.Kind == "pull") && j.Repair == "" {
			explicit[j.Operation] = binding(j)
		}
	}
	routes := map[string]peerMetricScope{}
	for _, item := range snapshot.Jobs {
		if item.Kind != "PEER" || item.Domain != domain || item.Phase == "WITHDRAWN" || item.UpdatedUnix > snapshot.ObservedUnix {
			continue
		}
		saved, ok := status.Jobs[item.Operation]
		if !ok || status.Rejected[item.Operation] != "" || saved.Phase != item.Phase || saved.UpdatedUnix != item.UpdatedUnix {
			continue
		}
		j := saved.Job
		if j.Operation != item.Operation || j.Generation != item.Generation || j.Domain != domain || j.Executor != cfg.Node || j.Repair != "" || j.Kind != "push" && j.Kind != "pull" ||
			!storage.ID(j.Peer) || saved.Binding != binding(j) {
			continue
		}
		if expected, ok := explicit[j.Operation]; ok {
			if expected != saved.Binding {
				continue
			}
		} else if !auto.Permits(j) {
			continue
		}
		from, to := j.Executor, j.Peer
		if j.Kind == "pull" {
			from, to = to, from
		}
		if !d.Placement.HasEdge(from, to, j.Kind) {
			continue
		}
		key := attemptRoute(d.Trust, j)
		r := routes[key]
		if r.jobs == nil {
			r = peerMetricScope{direction: j.Kind, jobs: map[string]JobState{}}
		}
		r.jobs[j.Operation] = saved
		routes[key] = r
	}
	return routes
}

func (scope peerMetricScope) matches(a peerAttempt, revision uint64, observed int64) bool {
	j, ok := scope.jobs[a.Operation]
	if !ok || a.Revision != revision || a.Direction != scope.direction || a.Attempt != j.Attempts || a.FinishedMillis/1000 > observed {
		return false
	}
	// A persisted measurement is not itself a successful job receipt.
	switch j.Phase {
	case "COMPLETE":
		return a.Complete
	case "BLOCKED", "RETRY_WAIT":
		return !a.Complete
	}
	return false
}

func (w *Worker) addPeerAttemptMetrics(ctx context.Context, domain string, interval int, snapshot management.Snapshot, record *telemetry.Record) bool {
	if !w.observePeerAttempts || interval < 1 || !storage.ID(domain) || snapshot.ObservedUnix <= 0 || record.ObservedUnix != snapshot.ObservedUnix || w.check(ctx) != nil {
		return false
	}
	raw, e := w.cache.Raw(ctx)
	if e != nil {
		return false
	}
	cfg, e := w.cache.Verify(raw)
	if e != nil || cfg.Node != w.node || cfg.Active(time.Now()) != nil || !cfg.DomainActive(domain, time.Now()) {
		return false
	}
	status, e := w.Status(ctx)
	if e != nil {
		return false
	}
	routes := peerMetricRoutes(cfg, domain, status, snapshot)
	if len(routes) == 0 {
		return false
	}
	keys := make([]string, 0, len(routes))
	for id := range routes {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	pages := (len(keys) + peerMetricPage - 1) / peerMetricPage
	start := int(snapshot.ObservedUnix/int64(interval)%int64(pages)) * peerMetricPage
	selected := keys[start:min(start+peerMetricPage, len(keys))]
	total, count := int64(len(keys)), int64(len(selected))
	extra := []telemetry.Metric{{Name: "peer_attempt_routes_in_scope", Value: &total}, {Name: "peer_attempt_routes_selected", Value: &count}}
	var store *statefile.Store
	key := w.externalHTTPKey()
	if key != nil {
		store, _ = statefile.OpenAt(w.root, peerBodiesDirectory, maxPeerBodyObservation, false)
		if store != nil {
			defer store.Close()
		}
	}
	for _, route := range selected {
		scope := routes[route]
		var a *peerAttempt
		if store != nil {
			observed, err := readPeerAttempt(store, route, key.Public().(ed25519.PublicKey))
			if err == nil && scope.matches(observed, cfg.Revision, snapshot.ObservedUnix) {
				a = &observed
			}
		}
		extra = append(extra, peerAttemptGauges(route, scope.direction, a)...)
	}
	// Authorize the same signed cache again after reading mutable files.
	if !w.peerObjectBodyScopeCurrent(ctx, peerObjectRouteScope{raw: raw, cfg: cfg}) || !cfg.DomainActive(domain, time.Now()) {
		return false
	}
	record.Metrics = append(record.Metrics, extra...)
	return true
}

func peerAttemptRate(bytes, ns int64) *int64 {
	if bytes < 0 || ns <= 0 {
		return nil
	}
	hi, lo := bits.Mul64(uint64(bytes), uint64(time.Second))
	if hi >= uint64(ns) {
		return nil
	}
	rate, _ := bits.Div64(hi, lo, uint64(ns))
	if rate > math.MaxInt64 {
		return nil
	}
	v := int64(rate)
	return &v
}

func peerAttemptGauges(route, direction string, a *peerAttempt) []telemetry.Metric {
	var body, replayed, requests, retries, accepted, present, objects, elapsed, rate, complete, measured, observed *int64
	flag := func(ok bool) *int64 {
		var b int64
		if ok {
			b = 1
		}
		return &b
	}
	if a != nil {
		at := a.FinishedMillis / 1000
		observed, elapsed, complete, measured = &at, &a.ElapsedNanos, flag(a.Complete), flag(!a.Incomplete)
		if !a.Incomplete {
			body, replayed, requests, retries = &a.BodyBytes, &a.RetryBodyBytes, &a.Requests, &a.Retries
			accepted, present, objects = &a.AcceptedBytes, a.AlreadyPresentBytes, &a.Objects
			if a.Complete {
				rate = peerAttemptRate(*accepted, *elapsed)
			}
		}
	}
	prefix := "peer_" + direction + "_attempt_"
	m := func(field string, v *int64) telemetry.Metric {
		return telemetry.Metric{Name: prefix + field, Value: v, Target: route}
	}
	return []telemetry.Metric{
		m("body_bytes", body), m("retry_body_bytes", replayed), m("requests", requests), m("retries", retries),
		m("accepted_bytes", accepted), m("already_present_bytes", present), m("objects", objects), m("elapsed_nanoseconds", elapsed),
		m("completed_bytes_per_second", rate), m("complete", complete), m("measurement_complete", measured), m("observed_timestamp_seconds", observed),
	}
}
