package worker

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
)

// An operator hold cannot revoke the signed route or authorize its reverse.
// A follower or a repair sender must be able to try again after resume.
func TestWorkerDiscoveryPauseRetainsOnlyAuthorizedRoutes(t *testing.T) {
	f := newFixture(t)
	server := f.endpoint(t, nil)
	push, pull := f.rules()
	push.Repair = true
	f.cfg.Replication = []control.Replication{push, pull}
	_, makeCommand := workerCommandFixture(t, f, 1, nil)
	bridge := f.nodes[1]
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	apply := func(kind string, sequence uint64) {
		t.Helper()
		cmd := makeCommand(kind, "", sequence)
		ack, err := bridge.ExecuteCommand(ctx, cmd)
		must(t, err)
		if verifyWorkerAck(t, bridge, cmd, ack).State != "COMPLETE" {
			t.Fatal("failed to apply domain control", kind)
		}
	}
	apply("pause", 1)
	stop := start(t, bridge)
	defer stop()
	ready := func(paused bool) {
		t.Helper()
		wait(t, func() bool {
			bridge.mu.Lock()
			defer bridge.mu.Unlock()
			return bridge.active != nil && bridge.active.ctx.Err() == nil && bridge.active.paused(push.Domain, "") == paused
		})
	}
	ready(true)
	check := func(index int, rule control.Replication, resource string, code int) {
		t.Helper()
		transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: f.ca.pool, Certificates: []tls.Certificate{f.nodes[index].cert}}}
		client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
		defer client.CloseIdleConnections()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/"+rule.Domain+"/"+resource, nil)
		must(t, err)
		r.Header.Set("Outpost-Replication", rule.ID(f.domain.Trust))
		r.Header.Set("Outpost-Required-Revision", "1")
		res, err := client.Do(r)
		must(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, maxInventory+1))
		must(t, err)
		retry := res.Header.Get("Retry-After")
		if res.StatusCode != code || (code == 503 && retry != "1") || (code != 503 && retry != "") {
			t.Fatalf("%s, caller %d: wanted %d, received %d, retry %q", resource, index, code, res.StatusCode, retry)
		}
		switch code {
		case 503:
			if string(data) != "inactive\n" {
				t.Fatal("paused route sent metadata")
			}
		case 403:
			if string(data) != "denied\n" {
				t.Fatal("unauthorized peer saw operator state")
			}
		case 200:
			if len(data) == 0 || len(data) > maxInventory || res.Header.Get("Content-Type") != "application/json" {
				t.Fatal("missing discovery response after resume")
			}
		}
	}
	check(2, pull, "inventory", 503)
	check(0, push, "repair-needs", 503)
	check(0, pull, "inventory", 403)
	check(2, push, "repair-needs", 403)
	apply("resume", 2)
	ready(false)
	check(2, pull, "inventory", 200)
	check(0, push, "repair-needs", 200)
	check(0, pull, "inventory", 403)
	check(2, push, "repair-needs", 403)
}
