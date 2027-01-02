package sourceagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/storage"
)

func TestSourceExpiredStatusIsReadOnlyAcrossCapturePhases(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	var requests atomic.Int64
	f.registryMu.Lock()
	f.intercept = func(http.ResponseWriter, *http.Request) bool { requests.Add(1); return false }
	f.registryMu.Unlock()
	expired := time.Unix(f.grant.ExpiresUnix, 0)
	check := func(phase, action string, seq uint64, generation string) {
		t.Helper()
		before, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
		calls := requests.Load()
		got, err := inspectExpiredAt(ctx, f.b, expired)
		must(t, err)
		want := map[string]any{"format": "outpost-source-expired-status-1", "profile": f.grant.Profile,
			"authorityDigest": storage.Hash(f.authority), "expiresUnix": f.grant.ExpiresUnix,
			"phase": phase, "action": action, "sequence": seq}
		if seq > 0 {
			want["generation"] = generation
		}
		raw, err := json.Marshal(got)
		must(t, err)
		var fields map[string]json.RawMessage
		must(t, json.Unmarshal(raw, &fields))
		if len(fields) != len(want) {
			t.Fatal("unexpected expired source disclosure")
		}
		for key, value := range want {
			encoded, err := json.Marshal(value)
			must(t, err)
			if !bytes.Equal(fields[key], encoded) {
				t.Fatalf("incorrect %s for %s", key, phase)
			}
		}
		after, _ := unavailableCacheSnapshot(t, f.b.Local.Directory)
		if requests.Load() != calls || !maps.Equal(before, after) {
			t.Fatal("expired inspection contacted the receiver or changed runtime files")
		}
	}
	check("IDLE", "RENEW_AUTHORITY", 0, "")
	must(t, f.a.Next(ctx))
	check("PREPARING", "RETIRE_UNSTARTED", 0, "")
	stop := errors.New("stop at execution fence")
	f.a.Fault = func(point string) error {
		if point == "source-agent-active-durable" {
			return stop
		}
		return nil
	}
	if err := f.a.Run(ctx); !errors.Is(err, stop) {
		t.Fatal("missing active capture boundary")
	}
	f.a.Fault = nil
	check("ACTIVE", "RECONCILE_RECEIVER", 0, "")
	must(t, f.a.Run(ctx))
	head, err := f.a.load()
	must(t, err)
	check("COMPLETE", "RENEW_AUTHORITY", 1, head.Generation)

	// A separately valid intent for the same sequence cannot stand in for
	// the operation authenticated by the signed checkpoint.
	changed := head
	changed.Intent = f.intent(t, 1, "")
	must(t, f.a.save(changed))
	if got, err := inspectExpiredAt(ctx, f.b, expired); err == nil || got != (ExpiredStatus{}) {
		t.Fatal("a different signed intent matched the existing receipt")
	}
	must(t, f.a.save(head))
	must(t, f.a.Next(ctx))
	check("PREPARING", "RETIRE_UNSTARTED", 1, head.Generation)
}

func TestSourceExpiredStatusRejectsChangedOrUnverifiedState(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	expired := time.Unix(f.grant.ExpiresUnix, 0)
	reject := func(b Bootstrap, at time.Time, cause error) {
		t.Helper()
		got, err := inspectExpiredAt(ctx, b, at)
		if err == nil || got != (ExpiredStatus{}) || cause != nil && !errors.Is(err, cause) {
			t.Fatal("unexpected expired inspection result")
		}
	}
	reject(f.b, time.Unix(f.grant.NotBefore-1, 0), ingress.ErrDenied)
	reject(f.b, expired.Add(-time.Nanosecond), ingress.ErrDenied)
	must(t, f.a.lease.WithLock(ctx, func() error {
		reject(f.b, expired, nil)
		return nil
	}))
	b := f.b
	b.Endpoint += "/different"
	reject(b, expired, ErrInvalid)
	b = f.b
	b.Profile.MaxSourceBytes++
	reject(b, expired, ErrInvalid)
	b = f.b
	b.Profile.CopyTargets = []string{storage.Hash([]byte("another receiver"))}
	reject(b, expired, ErrInvalid)
	b = f.b
	b.Standby = true
	reject(b, expired, ErrUnsupported)
	b = f.b
	b.JournalCopy = &JournalCopy{}
	reject(b, expired, ErrUnsupported)
	b = f.b
	b.Local.Volume.SentinelDigest = storage.Hash([]byte("other volume"))
	reject(b, expired, nil)
	grant := f.grant
	grant.Signature = nil
	grant.Revision++
	replaced, err := ingress.SignAuthority(grant, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(f.b.AuthorityFile, replaced, 0600))
	reject(f.b, expired, ErrInvalid)
	must(t, json.Unmarshal(f.authority, &grant))
	grant.Signature[0] ^= 1
	invalid, err := json.Marshal(grant)
	must(t, err)
	must(t, os.WriteFile(f.b.AuthorityFile, invalid, 0600))
	reject(f.b, expired, ingress.ErrDenied)
	must(t, os.WriteFile(f.b.AuthorityFile, f.authority, 0600))
	state, err := f.a.load()
	must(t, err)
	state.Signature[0] ^= 1
	corrupt, err := json.Marshal(state)
	must(t, err)
	must(t, f.a.store.Write(sourceStateFile, corrupt))
	reject(f.b, expired, ErrInvalid)
	must(t, f.a.save(state))
	_, err = f.a.Renew(ctx, renewedAuthority(t, f, 2), nil)
	must(t, err)
	reject(f.b, expired, ErrAuthorityChanged)
	reject(f.b, expired.Add(time.Hour), ErrAuthorityChanged)

	// No fallback to a newly created execution lease, even on failure.
	lock := filepath.Join(f.b.Local.Directory, "lease", ".lock")
	must(t, os.Remove(lock))
	reject(f.b, expired, os.ErrNotExist)
	if _, err := os.Stat(lock); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("inspection recreated a missing lease")
	}

	// Use a separate idle runtime to exercise the public clock without
	// sleeps. Its original authority has already expired.
	b = f.b
	b.Local.Directory = filepath.Join(b.Local.Volume.Root, "expired")
	b.AuthorityFile = filepath.Join(f.base, "expired.json")
	grant = f.grant
	grant.ExpiresUnix = time.Now().Unix() - 1
	grant.NotBefore = grant.ExpiresUnix - 600
	raw, err := ingress.SignAuthority(grant, f.ownerSigner)
	must(t, err)
	must(t, os.WriteFile(b.AuthorityFile, raw, 0600))
	idle, err := Open(ctx, b, true)
	must(t, err)
	must(t, idle.Close())
	got, err := InspectExpired(ctx, b)
	must(t, err)
	if got.Phase != "IDLE" || got.Action != "RENEW_AUTHORITY" || got.AuthorityDigest != storage.Hash(raw) {
		t.Fatal("expired installation not bound to the original document")
	}
	// A directory at the old name is insufficient without its enrolled inode.
	must(t, os.Rename(f.tree, f.tree+"-saved"))
	must(t, os.Mkdir(f.tree, 0700))
	reject(b, expired, ErrInvalid)
}
