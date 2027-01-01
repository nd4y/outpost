package worker

import (
	"fmt"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/control"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/storage"
)

func currentFirstQueue(mode string) (*view, Status, control.Replication, []control.Job) {
	r := control.Replication{Mode: mode, Domain: "domain", From: "a", To: "b", Epoch: 1, PeerRevision: 1}
	v := &view{}
	v.cfg.Limits.Parallel = 1
	v.cfg.Replication = []control.Replication{r}
	var jobs []control.Job
	s := Status{Jobs: map[string]JobState{}, Rejected: map[string]string{}}
	for n := 1; n <= 4; n++ {
		j := r.Job(generation.Trust{}, storage.Hash([]byte(fmt.Sprint(n))))
		jobs = append(jobs, j)
		s.Jobs[j.Operation] = JobState{Job: j, Phase: "QUEUED", UpdatedUnix: int64(n)}
	}
	return v, s, r, jobs
}

func TestCurrentFirstPeerScopeAndHistoryTurn(t *testing.T) {
	for _, mode := range []string{"push", "pull"} {
		t.Run(mode, func(t *testing.T) {
			v, s, r, q := currentFirstQueue(mode)
			turns := make(peerTurns)
			now := time.Unix(1000, 0)
			v.rememberCurrent(r, q[:3])
			foreign := q[0]
			foreign.Operation = "foreign"
			foreign.Peer = "independent"
			repair := q[1]
			repair.Repair = "token"
			repair.Operation = "repair"
			upload := control.Job{Operation: "upload", Kind: "upload"}
			for _, j := range []control.Job{foreign, repair, upload} {
				s.Jobs[j.Operation] = JobState{Job: j, Phase: "QUEUED"}
			}
			queue := []control.Job{foreign, q[1], repair, upload, q[0], q[2]}
			choices := turns.prefer(v, s, queue, nil, now)
			for i, want := range []control.Job{foreign, q[2], repair, upload, q[0], q[1]} {
				if queue[i].Operation != want.Operation {
					t.Fatalf("first pass displaced slot %d", i)
				}
			}
			if len(turns) != 0 {
				t.Fatal("sorting charged a turn")
			}
			turns.started(choices, queue[1])
			// A second new head cannot displace the oldest waiting history forever.
			v.rememberCurrent(r, q)
			queue = []control.Job{q[3], q[1], q[0]}
			choices = turns.prefer(v, s, queue, nil, now)
			if queue[0].Operation != q[0].Operation {
				t.Fatal("waiting history was starved")
			}
			turns.started(choices, queue[0])
			queue = []control.Job{q[1], q[3]}
			turns.prefer(v, s, queue, nil, now)
			if queue[0].Operation != q[3].Operation || len(turns) != 1 {
				t.Fatal("did not return to current")
			}
		})
	}
}

func TestCurrentFirstSkipsUnavailableAndKeepsExistingOrder(t *testing.T) {
	for _, test := range []string{"no-inventory", "empty", "running", "job-pause", "local-pause", "domain-pause", "rejected", "retry", "done", "withdrawn", "occupied", "different-view"} {
		t.Run(test, func(t *testing.T) {
			v, s, r, q := currentFirstQueue("pull")
			v.cfg.Limits.Parallel = 2
			now := time.Unix(135, 0)
			running := map[string]bool{}
			if test != "no-inventory" {
				v.rememberCurrent(r, q)
			}
			h := q[3].Operation
			last := s.Jobs[h]
			switch test {
			case "empty":
				v.rememberCurrent(r, nil)
			case "running":
				running[h] = true
			case "occupied":
				running["upload"], running["capture"] = true, true
			case "job-pause":
				s.Controls = &Controls{Jobs: map[string]string{h: r.Domain}}
			case "local-pause":
				v.controls = &Controls{Jobs: map[string]string{h: r.Domain}}
			case "domain-pause":
				s.Controls = &Controls{Domains: map[string]bool{r.Domain: true}}
			case "rejected":
				s.Rejected[h] = "POLICY_BLOCKED"
			case "retry":
				last.Phase = "RETRY_WAIT"
				last.NextMillis = now.UnixMilli() + 1
			case "done":
				last.Phase = "COMPLETE"
			case "withdrawn":
				last.Phase = "WITHDRAWN"
			case "different-view":
				v = &view{cfg: v.cfg}
			}
			s.Jobs[h] = last
			queue := append([]control.Job(nil), q...)
			turns := make(peerTurns)
			turns.prefer(v, s, queue, running, now)
			for i, j := range queue {
				if q[i].Operation != j.Operation {
					t.Fatalf("unavailable head displaced slot %d", i)
				}
			}
			if test == "retry" {
				turns.prefer(v, s, queue, running, now.Add(time.Millisecond))
				if queue[0].Operation != h {
					t.Fatal("eligible retry did not regain priority")
				}
			}
		})
	}
}
