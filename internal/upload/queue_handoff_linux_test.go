package upload

import (
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/storage"
	"github.com/nd4y/outpost/internal/teststore"
)

// Run the existing queue entry point with its own on-disk state and replica.
// Reap every process before the fixture closes, including on an early failure.
func startHandoffQueue(t *testing.T, path string) *child {
	t.Helper()
	binary, err := os.Executable()
	must(t, err)
	c := &child{config: childConfig{Timeout: 20 * time.Second}, done: make(chan error, 1)}
	c.cmd = exec.Command(binary, "-test.run=^TestUploadQueueProcess$", "-test.timeout=25s")
	c.cmd.Env = append(os.Environ(), "OUTPOST_QUEUE_CHILD="+path)
	c.cmd.Stdout, c.cmd.Stderr = &c.log, &c.log
	must(t, c.cmd.Start())
	go func() {
		c.done <- c.cmd.Wait()
		close(c.done)
	}()
	t.Cleanup(func() {
		_ = c.cmd.Process.Kill()
		<-c.done
	})
	return c
}

func TestQueueSIGKILLHandoffAndReplay(t *testing.T) {
	for _, kind := range []string{"s3", "webdav"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := fixtureBytes(t, 192<<10)
			a, b := f.workers[0].ID, f.workers[1].ID
			marker := "complete-" + f.id
			var timing failoverTiming
			blocked := make(chan string, 1)
			before := func(_ http.ResponseWriter, r *http.Request, actor, key string, _ []byte) bool {
				if actor == a && r.Method == http.MethodPut && strings.HasPrefix(key, "part-") && timing.lost.CompareAndSwap(nil, &key) {
					blocked <- key
					<-r.Context().Done()
					return true
				}
				if actor == b {
					timing.attempt(r.Method, key)
				}
				return false
			}
			// C holds the complete replica but has neither an assignment nor a login.
			target := teststore.New(t, teststore.Options{
				Kind: kind, Namespace: storage.Hash([]byte(f.authority.Generation.Domain + "/" + f.authority.Generation.Repository)),
				Logins: map[string]teststore.Login{a: {Secret: rand.Text()}, b: {Secret: rand.Text()}},
				Before: before, AfterWrite: timing.watchPublication(f.id),
			})
			raw := f.assignmentPlan(t, target, 2, 1000, BalancedAssignment)
			op := planOperation(t, raw, f.authority)
			var queues [2]*Queue
			var configs [2]string
			for i := range queues {
				root := teststore.Root(t)
				dir := filepath.Join(root, "queue")
				must(t, os.Mkdir(dir, 0700))
				id := f.workers[i].ID
				q, err := OpenQueue(dir, id, f.authority, queueLimits(), true)
				must(t, err)
				t.Cleanup(func() { q.Close() })
				must(t, q.Enqueue(ctx, f.replicas[i], raw))
				queues[i] = q
				cfg := childConfig{
					Directory: dir, Replica: f.dirs[i], Worker: id, Key: f.keys[i], Authority: f.authority,
					Access: id, Secret: target.Options.Logins[id].Secret, ExpiresUnix: f.expiresUnix(),
					CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.HTTP.Certificate().Raw}),
				}
				data, err := json.Marshal(cfg)
				must(t, err)
				configs[i] = filepath.Join(root, "queue-child.json")
				must(t, os.WriteFile(configs[i], data, 0600))
			}

			// Both queues already own the same signed plan. Start B only once A
			// has a part in flight, then cut A without sending any new assignment.
			first := startHandoffQueue(t, configs[0])
			var part string
			select {
			case part = <-blocked:
			case <-time.After(7 * time.Second):
				t.Fatal("queue A did not start a part PUT")
			}
			if target.Snapshot().Writes[marker] != 0 {
				t.Fatal("incomplete generation was visible before the cut")
			}
			survivor := startHandoffQueue(t, configs[1])
			failedAt := time.Now()
			must(t, first.cmd.Process.Kill())
			first.wait(t, false)
			status, ok := first.cmd.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatal("queue A did not exit on SIGKILL")
			}
			interrupted, err := queues[0].Status(ctx)
			must(t, err)
			if interrupted.Jobs[op].Phase != "RUNNING" || interrupted.Jobs[op].Receipt != nil {
				t.Fatal("interrupted queue lost its running attempt or claimed success")
			}
			survivor.wait(t, true)
			completed, err := queues[1].Status(ctx)
			must(t, err)
			if completed.Jobs[op].Phase != "COMPLETE" || completed.Jobs[op].Receipt == nil {
				t.Fatal("queue B exited without a durable receipt")
			}
			snapshot := target.Snapshot()
			start, published := timing.firstPut.Load(), timing.publication.Load()
			if start == nil || start.Before(failedAt) || start.Sub(failedAt) > 120*time.Second {
				t.Fatal("queue B did not start the interrupted part within the reassignment deadline")
			}
			if published == nil || snapshot.Writes[marker] != 1 {
				t.Fatal("queue B did not publish exactly once")
			}
			var durable time.Time
			for _, event := range snapshot.Events {
				if event.End.After(*published) {
					t.Fatal("generation was published before all durable parts")
				}
				if event.Key == part && event.Actor == b && !event.Start.Before(*start) {
					durable = event.End
				}
			}
			if durable.IsZero() || durable.Before(*start) {
				t.Fatal("queue B did not durably write the interrupted part")
			}
			t.Logf("AT-15 queue handoff first-put-ns=%d durable-part-ns=%d", start.Sub(failedAt).Nanoseconds(), durable.Sub(failedAt).Nanoseconds())

			// Replay to the interrupted and completed queues, then restart A.
			hashes := failoverObjectHashes(t, target, snapshot.Writes)
			for i, q := range queues {
				must(t, q.Enqueue(ctx, f.replicas[i], raw))
			}
			startHandoffQueue(t, configs[0]).wait(t, true)
			for i, q := range queues {
				state, err := q.Status(ctx)
				must(t, err)
				job := state.Jobs[op]
				if job.Phase != "COMPLETE" || job.CleanupPending || job.Receipt == nil || job.Receipt.Executor != f.workers[i].ID ||
					(i == 0 && job.Attempts <= interrupted.Jobs[op].Attempts) || (i == 1 && state.Revision != completed.Revision) {
					t.Fatal("queue did not reconcile its own operation after replay")
				}
			}
			if !maps.Equal(hashes, failoverObjectHashes(t, target, target.Snapshot().Writes)) {
				t.Fatal("queue replay changed the published objects or their bytes")
			}
			recoverBytes(t, f, target, f.id, f.version, f.data)
		})
	}
}
