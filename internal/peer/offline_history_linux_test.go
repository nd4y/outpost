package peer

import (
	"encoding/binary"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/generation"
)

func TestOfflineHistoryAcrossMaintenanceAndPolicyChange(t *testing.T) {
	updates := uint64(3)
	if os.Getenv("OUTPOST_OFFLINE_180") == "1" {
		if os.Getenv("OUTPOST_TEST_ROOT") == "" {
			t.Fatal("the 180-generation run requires the admitted HDD test root")
		}
		updates = 180
	}
	const day = 24 * time.Hour
	const authorityLifetime = 187 * day
	f := newFixtureWithAuthority(t, newAuthorityWithLifetime(t, authorityLifetime, authorityLifetime))
	grantUntil := time.Now().Add(authorityLifetime).Unix()
	policy := func(self *node, peers ...*node) Policy {
		p := f.policy(self, peers...)
		for id, grant := range p.Peers {
			grant.ExpiresUnix = grantUntil
			p.Peers[id] = grant
		}
		return p
	}
	base := time.Now().Add(-time.Duration(updates) * day)
	seal := func(seq uint64, parent string, revision uint64) (string, string, []byte) {
		body := append([]byte(nil), f.old[:64<<10]...)
		binary.BigEndian.PutUint64(body, seq)
		must(t, os.WriteFile(f.input, body, 0640))
		id, version := f.sealAt(t, seq, parent, base.Add(time.Duration(seq-1)*day).Unix(), revision)
		return id, version, body
	}
	first, firstVersion, firstBody := seal(1, "", 1)
	bridge := f.endpoint(t, f.a, policy(f.a, f.b, f.c), nil)
	push := f.client(t, f.b, f.a, bridge.URL, policy(f.b, f.a))
	_, e := push.Push(testContext, generation.Hash([]byte("offline initial push")), first, f.b.replica)
	must(t, e)
	pull := f.client(t, f.c, f.a, bridge.URL, policy(f.c, f.a))
	_, e = pull.Pull(testContext, generation.Hash([]byte("offline initial pull")), first, f.c.replica)
	must(t, e)
	pull.Close()
	must(t, f.c.replica.Close())
	must(t, f.c.journal.Close())
	push.Close()
	bridge.Close()

	// Change the admitted peer set while C is offline. Only B can reach the
	// bridge during the intervening generations and independent maintenance.
	bridge = f.endpoint(t, f.a, policy(f.a, f.b), nil)
	push = f.client(t, f.b, f.a, bridge.URL, policy(f.b, f.a))
	current, version, body := first, firstVersion, firstBody
	var maintenanceRuns, removedObjects int
	var maintenanceTotal, maintenanceMax time.Duration
	progressStarted := time.Now()
	for seq := uint64(2); seq <= updates+1; seq++ {
		previous := current
		current, version, body = seal(seq, previous, 2)
		op := generation.Hash([]byte("offline push/" + strconv.FormatUint(seq, 10)))
		_, e = push.Push(testContext, op, current, f.b.replica)
		must(t, e)
		for _, n := range []*node{f.a, f.b} {
			s, e := n.replica.Status(testContext)
			must(t, e)
			permit, e := generation.SignPermit(generation.Permit{Format: generation.Format, Domain: f.trust.Domain, Repository: f.trust.Repository, Epoch: f.trust.Epoch, Revision: s.Revision, Operation: generation.Hash([]byte("offline retire/" + n.id + "/" + previous)), Retire: []string{previous}}, f.maintenance)
			must(t, e)
			// Only the two serial Maintain calls per update contribute to this
			// total. Status and signing stay in the wider update interval.
			started := time.Now()
			removed, e := n.replica.Maintain(testContext, permit)
			elapsed := time.Since(started)
			must(t, e)
			// Each changed version retires a distinct kit root. Maintain counts
			// removed object files, excluding catalogs and already absent files.
			if elapsed <= 0 || removed < 1 || removed > 4*generation.MaxObjects {
				t.Fatalf("invalid maintenance measurement at sequence %d: removed=%d elapsed=%s", seq, removed, elapsed)
			}
			maintenanceRuns++
			removedObjects += removed
			maintenanceTotal += elapsed
			maintenanceMax = max(maintenanceMax, elapsed)
		}
		if updates == 180 && (seq-1)%30 == 0 {
			t.Logf("offline catch-up fixture: sealed and maintained %d/%d updates while the third node remains closed; elapsed=%s", seq-1, updates, time.Since(progressStarted).Round(time.Millisecond))
		}
	}
	offlineUpdates := time.Since(progressStarted)
	if maintenanceRuns != 2*int(updates) || maintenanceMax <= 0 || maintenanceMax > maintenanceTotal ||
		maintenanceTotal > time.Duration(maintenanceRuns)*maintenanceMax || maintenanceTotal >= offlineUpdates {
		t.Fatalf("inconsistent serial maintenance: runs=%d total=%s max=%s updates=%s", maintenanceRuns, maintenanceTotal, maintenanceMax, offlineUpdates)
	}
	for _, n := range []*node{f.a, f.b} {
		s, e := n.replica.Status(testContext)
		must(t, e)
		if s.HighestSequence != updates+1 || len(s.Complete) != 1 || s.LatestComplete != current {
			t.Fatal("retention did not leave only the final complete generation", s)
		}
	}
	push.Close()
	bridge.Close()
	must(t, f.source.Close())
	must(t, f.b.replica.Close())
	must(t, f.b.journal.Close())

	f.c.replica, e = generation.Open(filepath.Join(f.c.dir, "replica"), f.trust, false)
	must(t, e)
	f.c.journal, e = OpenJournal(filepath.Join(f.c.dir, "journal"), f.c.id, f.trust, false)
	must(t, e)
	var blockObjects, blockedGET atomic.Bool
	blockObjects.Store(true)
	bridge = f.endpoint(t, f.a, policy(f.a, f.c), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if blockObjects.Load() && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/objects/") {
				blockedGET.Store(true)
				http.Error(w, "fixture link interrupted", http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	pull = f.client(t, f.c, f.a, bridge.URL, policy(f.c, f.a))
	op := generation.Hash([]byte("offline final pull"))
	if _, e = pull.Pull(testContext, op, current, f.c.replica); e == nil {
		t.Fatal("interrupted catch-up reported a complete copy")
	}
	if !blockedGET.Load() {
		t.Fatal("catch-up failed before the object GET was blocked")
	}
	s, e := f.c.replica.Status(testContext)
	must(t, e)
	if s.LatestComplete != first || len(s.Complete) != 1 || len(s.Receiving) != 1 || s.Receiving[0] != current {
		t.Fatal("interrupted catch-up replaced the old complete generation", s)
	}
	completeBefore := len(s.Complete)
	binding := pull.binding(op, current, "pull")
	pending, e := f.c.journal.Read(testContext, binding)
	must(t, e)
	if pending.Attempt != 1 || pending.Phase != "RETRYABLE" || pending.LastReceipt != nil {
		t.Fatal("interrupted catch-up did not leave a retryable PULL without a receipt")
	}
	// Export into a separate directory so the post-switch restore must start fresh.
	isolated := *f
	isolated.base = testRoot(t)
	timedRestore := func(target *fixture, checkpoint, version string, want []byte) time.Duration {
		t.Helper()
		start := time.Now()
		restore(t, target, f.c, checkpoint, version, want)
		return time.Since(start)
	}
	pendingRestore := timedRestore(&isolated, first, firstVersion, firstBody)
	after, e := f.c.replica.Status(testContext)
	must(t, e)
	job, e := f.c.journal.Read(testContext, binding)
	must(t, e)
	if !reflect.DeepEqual(after, s) || job != pending {
		t.Fatal("restoring the previous version changed the pending receive or its journal")
	}
	t.Log("offline pending restore on C verified bytes, mode and aliases before switching with object GET blocked and PULL still retryable")
	blockObjects.Store(false)
	// This is an explicit retry of the same PULL, not automatic route discovery.
	retryStarted := time.Now()
	resumed, e := pull.Pull(testContext, op, current, f.c.replica)
	manualPull := time.Since(retryStarted)
	must(t, e)
	bridge.Close()
	job, e = f.c.journal.Read(testContext, binding)
	must(t, e)
	if job.Attempt != 2 || job.Phase != "COMPLETE" || job.LastReceipt == nil || *job.LastReceipt != resumed.Receipt {
		t.Fatal("the original PULL did not finish on retry")
	}
	if job.Counters != resumed.Counters || job.Counters.ObjectBytesReceived <= 0 {
		t.Fatal("the retry did not persist its received object bytes")
	}
	s, e = f.c.replica.Status(testContext)
	must(t, e)
	if s.HighestSequence != updates+1 || len(s.Complete) != 2 || s.LatestComplete != current || len(s.Receiving) != 0 {
		t.Fatal("catch-up replayed obsolete history or missed the final generation", s)
	}
	initialRestore := timedRestore(f, first, firstVersion, firstBody)
	latestRestore := timedRestore(f, current, version, body)
	t.Logf("simulated daily updates=%d, remote complete before/after=1/2, authority days=187", updates)
	t.Logf("OUTPOST_HISTORY_MAINTENANCE updates=%d maintenanceRuns=%d removedObjects=%d totalNS=%d maxNS=%d",
		updates, maintenanceRuns, removedObjects, maintenanceTotal.Nanoseconds(), maintenanceMax.Nanoseconds())
	t.Logf("OUTPOST_OFFLINE_HISTORY updates=%d authorityDays=%d fileBytes=%d finalSequence=%d maintenanceRuns=%d offlineUpdatesNS=%d "+
		"completeBefore=%d completeAfter=%d pullAttempts=%d receivedObjectBytes=%d "+
		"pendingRestoreNS=%d manualPullNS=%d initialRestoreNS=%d latestRestoreNS=%d",
		updates, authorityLifetime/day, len(firstBody), s.HighestSequence, maintenanceRuns, offlineUpdates.Nanoseconds(),
		completeBefore, len(s.Complete), job.Attempt, job.Counters.ObjectBytesReceived,
		pendingRestore.Nanoseconds(), manualPull.Nanoseconds(), initialRestore.Nanoseconds(), latestRestore.Nanoseconds())
}
