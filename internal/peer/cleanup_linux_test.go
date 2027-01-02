package peer

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/nd4y/outpost/internal/generation"
)

func TestRetryCleanupPull(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	op := generation.Hash([]byte("cleanup pull"))
	other := generation.Hash([]byte("other operation"))
	var requests, deletes atomic.Int32
	server := f.endpoint(t, f.b, withRepair(f.policy(f.b, f.a)), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			if r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/lease") {
				switch deletes.Add(1) {
				case 1:
					respond(w, map[string]string{"generation": other, "state": "RELEASED"})
					return
				case 2:
					respond(w, map[string]string{"generation": id, "state": "PINNED"})
					return
				case 4:
					// The server commits the release but the client receives
					// only the first byte of a response.
					rec := httptest.NewRecorder()
					next.ServeHTTP(rec, r)
					if rec.Code != http.StatusOK {
						t.Error("fixture did not release its lease")
					}
					w.Header().Set("Content-Length", "2")
					_, _ = w.Write([]byte("{"))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	})
	p := withRepair(f.policy(f.a, f.b))
	client := f.client(t, f.a, f.b, server.URL, p)
	client.limits.Attempts = 1
	previous, err := client.Pull(ctx, op, id, f.a.replica)
	must(t, err)
	b := client.binding(op, id, "pull")
	saved, err := client.journal.Read(ctx, b)
	must(t, err)
	if !previous.CleanupPending || saved.Phase != "COMPLETE" || previous.Counters.ObjectBytesReceived == 0 || deletes.Load() != 1 {
		t.Fatal("wrong generation acknowledged a lease release or invalidated the transfer")
	}
	before := requests.Load()
	client.Close()
	must(t, f.a.journal.Close())
	f.a.journal, err = OpenJournal(filepath.Join(f.a.dir, "journal"), f.a.id, f.trust, false)
	must(t, err)
	client = f.client(t, f.a, f.b, server.URL, p)
	client.limits.Attempts = 1
	retry := func(result Result) error { return client.RetryCleanup(ctx, op, id, "pull", "", f.a.replica, result) }
	changed := previous
	changed.Receipt.ObservedUnix++
	counts := previous
	counts.Counters.ObjectBytesReceived++
	done := previous
	done.CleanupPending = false
	expired := *client
	expired.policy = clonePolicy(client.policy)
	grant := expired.policy.Peers[f.b.id]
	grant.ExpiresUnix = 1
	expired.policy.Peers[f.b.id] = grant
	foreign := *client
	foreign.trust.Epoch++
	if retry(changed) == nil || retry(counts) == nil || retry(done) == nil ||
		client.RetryCleanup(ctx, other, id, "pull", "", f.a.replica, previous) == nil ||
		client.RetryCleanup(ctx, op, id, "serve", "", f.a.replica, previous) == nil ||
		!errors.Is(expired.RetryCleanup(ctx, op, id, "pull", "", f.a.replica, previous), ErrDenied) ||
		!errors.Is(foreign.RetryCleanup(ctx, op, id, "pull", "", f.a.replica, previous), ErrDenied) ||
		!errors.Is(client.RetryCleanup(ctx, op, id, "pull", other, f.a.replica, previous), ErrConflict) ||
		requests.Load() != before {
		t.Fatal("unbound proof reached the remote holder")
	}
	if !errors.Is(retry(previous), ErrProtocol) {
		t.Fatal("wrong state acknowledged the release")
	}
	remote := b
	remote.Kind, remote.Peer, remote.Executor = "serve", f.a.id, f.b.id
	pin := leasePin(remote)
	// A stale lease cleanup cannot remove a new restore hold with the same name.
	must(t, f.b.replica.ReleaseGenerationPin(ctx, id, pin))
	must(t, f.b.replica.Pin(ctx, pin, id, "restore"))
	if !errors.Is(retry(previous), ErrConflict) {
		t.Fatal("remote restore hold was not protected")
	}
	s, err := f.b.replica.Status(ctx)
	must(t, err)
	if s.Pins[pin].Kind != "restore" {
		t.Fatal("remote restore hold changed")
	}
	must(t, f.b.replica.ReleasePin(ctx, pin))
	must(t, f.b.replica.Pin(ctx, pin, id, "generation"))
	if !errors.Is(retry(previous), ErrUnavailable) {
		t.Fatal("truncated release was acknowledged")
	}
	released, err := f.b.journal.Read(ctx, remote)
	must(t, err)
	if released.Phase != "RELEASED" {
		t.Fatal("missing durable release before replay")
	}
	must(t, retry(previous))
	after, err := f.a.journal.Read(ctx, b)
	must(t, err)
	s, err = f.b.replica.Status(ctx)
	must(t, err)
	if !reflect.DeepEqual(saved, after) || len(s.Pins) != 0 || deletes.Load() != 5 || requests.Load() != before+4 {
		t.Fatal("cleanup replayed the transfer or altered the completed evidence")
	}
	// A later transfer attempt retains LastReceipt while in progress.
	must(t, client.journal.Update(ctx, b, "TRANSFERRING", nil, previous.Counters))
	if !errors.Is(retry(previous), ErrConflict) || requests.Load() != before+4 {
		t.Fatal("historical success was used during a new attempt")
	}
}

func TestRetryCleanupPush(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	id, _ := f.seal(t, 1, "")
	op := generation.Hash([]byte("cleanup push"))
	var requests atomic.Int32
	server := f.endpoint(t, f.a, f.policy(f.a, f.b), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			next.ServeHTTP(w, r)
		})
	})
	client := f.client(t, f.b, f.a, server.URL, f.policy(f.b, f.a))
	f.b.replica.Admit = func(name string, _ int) (func(bool) error, error) {
		if name == "state.json" && requests.Load() > 0 {
			return nil, syscall.ENOSPC
		}
		return func(bool) error { return nil }, nil
	}
	previous, err := client.Push(ctx, op, id, f.b.replica)
	must(t, err)
	f.b.replica.Admit = nil
	b := client.binding(op, id, "push")
	saved, err := client.journal.Read(ctx, b)
	must(t, err)
	before := requests.Load()
	pin := sendPin(b)
	s, err := f.b.replica.Status(ctx)
	must(t, err)
	if !previous.CleanupPending || previous.TargetReceipt == nil || s.Pins[pin].Generation != id || saved.Phase != "COMPLETE" {
		t.Fatal("failed local release lost the hold or completion")
	}
	retry := func() error { return client.RetryCleanup(ctx, op, id, "push", "", f.b.replica, previous) }
	must(t, retry())
	must(t, retry())
	clean, err := f.b.replica.Status(ctx)
	must(t, err)
	if len(clean.Pins) != 0 || clean.Revision != s.Revision+1 {
		t.Fatal("local release was not idempotent")
	}
	must(t, os.WriteFile(f.input, []byte("second generation"), 0640))
	head, _ := f.seal(t, 2, id)
	must(t, f.b.replica.Pin(ctx, pin, head, "generation"))
	if !errors.Is(retry(), generation.ErrConflict) {
		t.Fatal("cleanup accepted a different generation")
	}
	current, err := f.b.replica.Status(ctx)
	must(t, err)
	after, err := client.journal.Read(ctx, b)
	must(t, err)
	if current.Pins[pin].Generation != head || !reflect.DeepEqual(saved, after) || requests.Load() != before {
		t.Fatal("push cleanup modified another hold, rewrote the journal or sent a request")
	}
}
