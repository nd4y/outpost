package worker

import (
	"context"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
)

func TestPeerAndAttemptDeadlinesUseTheSelectedDomain(t *testing.T) {
	f := newFixture(t)
	push, pull := f.jobs()
	c := f.cfg
	c.Jobs = []control.Job{push, pull}
	f.domain.OfflineUntilUnix = time.Now().Add(10 * time.Minute).Unix()
	c.Domains = []control.Domain{f.domain}
	until := time.Unix(f.domain.OfflineUntilUnix, 0)
	for _, job := range c.Jobs {
		outbound := peerPolicy(c, f.domain, job.Executor, false, job)
		inbound := peerPolicy(c, f.domain, job.Peer, true, control.Job{})
		if outbound.Peers[job.Peer].ExpiresUnix != until.Unix() || inbound.Peers[job.Executor].ExpiresUnix != until.Unix() {
			t.Fatal("peer transfer outlives the signed domain window", job.Kind)
		}
	}
	rule, _ := f.rules()
	c.Jobs = nil
	c.Replication = []control.Replication{rule}
	grant := peerPolicy(c, f.domain, rule.Peer(), true, control.Job{}).Peers[rule.Executor()]
	if grant.ExpiresUnix != until.Unix() || !grant.History {
		t.Fatal("incorrect autonomous peer deadline")
	}

	parent, cancel := context.WithDeadline(t.Context(), until.Add(time.Minute))
	defer cancel()
	ctx, stop := domainContext(parent, c, push.Domain)
	defer stop()
	if end, ok := ctx.Deadline(); !ok || !end.Equal(until) || ctx.Err() != nil {
		t.Fatal("domain deadline not applied")
	}
	earlier, cancelEarlier := context.WithDeadline(t.Context(), until.Add(-time.Minute))
	defer cancelEarlier()
	ctxShort, stopShort := domainContext(earlier, c, push.Domain)
	defer stopShort()
	if end, ok := ctxShort.Deadline(); !ok || !end.Equal(until.Add(-time.Minute)) {
		t.Fatal("shorter attempt extended")
	}
	for _, id := range []string{"", "unknown", push.Domain} {
		c.Domains[0].OfflineUntilUnix = c.NotBefore + 1
		closed, done := domainContext(parent, c, id)
		if closed.Err() == nil || parent.Err() != nil {
			t.Fatal("inactive domain context or parent still usable incorrectly")
		}
		done()
	}
	c.Domains[0].OfflineUntilUnix = 0
	c.NotBefore = time.Now().Add(time.Minute).Unix()
	future, stopFuture := domainContext(parent, c, push.Domain)
	defer stopFuture()
	if future.Err() == nil {
		t.Fatal("future policy admitted")
	}
}

func TestReceiverDomainRenewalLetsTheOriginalPushRetry(t *testing.T) {
	f := newFixture(t)
	f.cfg.Limits.AttemptMillis = 60000
	f.endpoint(t, nil)
	push, _ := f.jobs()
	a, b := f.nodes[0], f.nodes[1]
	f.config(t, 0, []control.Job{push})
	f.domain.OfflineUntilUnix = f.cfg.NotBefore + 1
	f.config(t, 1, []control.Job{push})
	stopB := start(t, b)
	wait(t, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.active != nil
	})
	stopA := start(t, a)
	waitFor(t, 45*time.Second, func() bool {
		status, err := a.Status(t.Context())
		if err != nil {
			return false
		}
		job := status.Jobs[push.Operation]
		if job.Phase == "BLOCKED" || job.Phase == "COMPLETE" || len(job.Receipt) > 0 {
			t.Fatal("inactive receiver either acknowledged or permanently blocked the push", job.Phase, job.ErrorCode)
		}
		return job.Phase == "RETRY_WAIT" && job.Attempts > 0
	})
	f.cfg.Revision++
	f.domain.OfflineUntilUnix = 0
	f.config(t, 1, []control.Job{push})
	waitFor(t, 90*time.Second, func() bool { return complete(a, push.Operation) })
	stopA()
	stopB()
	s, err := a.Status(t.Context())
	must(t, err)
	j := s.Jobs[push.Operation]
	if s.Revision != 1 || j.Attempts < 2 || len(j.Receipt) == 0 || j.Binding != binding(push) {
		t.Fatal("original sender did not finish on receiver renewal")
	}
}
