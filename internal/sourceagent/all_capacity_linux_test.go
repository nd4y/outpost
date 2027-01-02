package sourceagent

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/capture"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/ingress"
	"github.com/nd4y/outpost/internal/peer"
	"github.com/nd4y/outpost/internal/statefile"
)

func TestSourceScheduleAllIngressCapacityBlocked(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	leaf, err := x509.ParseCertificate(f.replicaCertificate.Certificate[0])
	must(t, err)
	alternate := f.grant
	alternate.Ingress = peer.Identity(leaf)
	authority, err := ingress.SignAuthority(alternate, f.ownerSigner)
	must(t, err)

	// Refuse at the registry's metadata budget check after authentication,
	// signed intent validation and predecessor checks.
	var full atomic.Bool
	var primaryDenied, alternateDenied, unexpected atomic.Int32
	check := func(primary bool, denied *atomic.Int32) func(context.Context, int) error {
		return func(_ context.Context, size int) error {
			if size <= 0 {
				return ingress.ErrProtocol
			}
			if !primary || full.Load() {
				denied.Add(1)
				return statefile.ErrCapacity
			}
			return nil
		}
	}
	observe := func(r *http.Request) {
		if r.Method != http.MethodPut || !strings.HasSuffix(r.URL.Path, "/readiness") {
			unexpected.Add(1)
		}
	}
	func() {
		f.registryMu.Lock()
		defer f.registryMu.Unlock()
		must(t, f.registry.Close())
		primary, err := ingress.OpenRegistry(ctx, ingress.RegistryOptions{
			Directory: filepath.Join(f.base, "registry"), Authority: f.authority, Owner: f.b.Local.Owner,
			Replica: f.replica, Certificate: f.destination, Roots: f.roots, Limits: sourceFixtureLimits,
			CheckRegistryWrite: check(true, &primaryDenied),
		})
		must(t, err)
		f.registry = primary
		f.intercept = func(_ http.ResponseWriter, r *http.Request) bool {
			if full.Load() {
				observe(r)
			}
			return false
		}
	}()
	dir := filepath.Join(f.base, "standby-replica")
	must(t, os.Mkdir(dir, 0700))
	standby, err := generation.Open(dir, alternate.Trust, true)
	must(t, err)
	t.Cleanup(func() { must(t, standby.Close()) })
	registry, err := ingress.OpenRegistry(ctx, ingress.RegistryOptions{
		Directory: filepath.Join(f.base, "standby-registry"), Authority: authority, Owner: f.b.Local.Owner,
		Replica: standby, Certificate: f.replicaCertificate, Roots: f.roots, Limits: sourceFixtureLimits,
		Initialize: true, CheckRegistryWrite: check(false, &alternateDenied),
	})
	must(t, err)
	t.Cleanup(func() { must(t, registry.Close()) })
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observe(r)
		registry.ServeHTTP(w, r)
	}))
	server.TLS, err = peer.AuthenticatedServerTLS(f.replicaCertificate, f.roots, alternate.Ingress)
	must(t, err)
	server.StartTLS()
	t.Cleanup(server.Close)

	must(t, f.a.Close())
	f.a = nil
	f.b.Local.Directory = filepath.Join(filepath.Dir(f.b.Local.Directory), "capacity-agent")
	f.b.Standby = true
	f.b.Companion = &CompanionIngress{Endpoint: server.URL, AuthorityFile: filepath.Join(f.base, "standby-authority.json")}
	f.b.Profile.CopyTargets = []string{f.grant.Ingress, alternate.Ingress}
	must(t, os.WriteFile(f.b.Companion.AuthorityFile, authority, 0600))
	f.a, err = Open(ctx, f.b, true)
	must(t, err)
	must(t, f.a.Next(ctx))
	must(t, f.a.Run(ctx))
	first, err := f.a.Status(ctx)
	must(t, err)
	if first.Phase != "COMPLETE" || first.Sequence != 1 || first.Receiver != f.grant.Ingress || alternateDenied.Load() != 0 {
		t.Fatal("expected a single initial capture through the primary")
	}
	checkpoint, err := f.a.Checkpoint(ctx)
	must(t, err)
	// Give both registries the same complete predecessor. A missing parent
	// would cause a conflict before the alternate's capacity check.
	raw, err := f.replica.Catalog(ctx, first.Generation)
	must(t, err)
	id, err := standby.Receive(ctx, raw, func(ref generation.Object) ([]byte, error) {
		return f.replica.ReadObject(ctx, first.Generation, ref)
	})
	must(t, err)
	if id != first.Generation {
		t.Fatal("standby received a different predecessor")
	}
	history := func(replica *generation.Replica) generation.Status {
		t.Helper()
		s, err := replica.Status(ctx)
		must(t, err)
		return s
	}
	primaryBefore, alternateBefore := history(f.replica), history(standby)
	source := filepath.Join(f.tree, "private.bin")
	old, err := os.ReadFile(source)
	must(t, err)
	changed := bytes.Clone(old)
	changed[len(changed)/2] ^= 1
	must(t, os.WriteFile(source, changed, 0640))
	cache := filepath.Join(f.b.Local.Directory, "cache")
	files, size := unavailableCacheSnapshot(t, cache)
	if len(files) == 0 || size > 2<<20 {
		t.Fatal("unexpected initial cache size", size)
	}
	cfg := testSchedule()
	cfg.AttemptSeconds = 150
	must(t, f.a.ConfigureSchedule(ctx, cfg))
	scheduled := func() ScheduleStatus {
		t.Helper()
		s, err := f.a.ScheduleStatus(ctx)
		must(t, err)
		return s
	}
	before := scheduled()
	full.Store(true)
	must(t, f.a.scheduleStep(ctx))
	f.reopen(t)
	control, err := OpenScheduleControl(ctx, f.b)
	must(t, err)
	blocked, err := control.Status(ctx)
	must(t, control.Close())
	must(t, err)
	if blocked.Phase != "RETRY_WAIT" || blocked.ErrorCode != "CAPACITY" || blocked.Attempts != 1 ||
		blocked.RetryUnix <= 0 || blocked.Operation != "" || blocked.LastSequence != 1 ||
		blocked.LastGeneration != first.Generation || before.LastCompletedUnix <= 0 ||
		blocked.LastCompletedUnix != before.LastCompletedUnix || blocked != scheduled() {
		t.Fatal("the operator could not distinguish a capacity retry from a new completion")
	}
	current, err := f.a.Status(ctx)
	must(t, err)
	saved, err := f.a.Checkpoint(ctx)
	must(t, err)
	if current.Phase != "COMPLETE" || current.Sequence != first.Sequence || current.Operation != first.Operation ||
		current.Generation != first.Generation || !bytes.Equal(saved, checkpoint) ||
		!reflect.DeepEqual(primaryBefore, history(f.replica)) || !reflect.DeepEqual(alternateBefore, history(standby)) {
		t.Fatal("blocked admission changed the last checkpoint or the retained history")
	}
	afterFiles, afterSize := unavailableCacheSnapshot(t, cache)
	if afterSize != size || !reflect.DeepEqual(files, afterFiles) {
		t.Fatal("blocked admission grew or rewrote the cache")
	}
	owner := f.owner
	owner.SigningKey = nil
	restore := func(name, id string, want []byte) {
		t.Helper()
		output := filepath.Join(f.base, name)
		_, err := generation.RecoverMaterialized(ctx, f.replicaPath, id, f.grant.Trust, owner, generation.RecoverySelection{}, output)
		must(t, err)
		got, err := os.ReadFile(filepath.Join(output, "private.bin"))
		must(t, err)
		if !bytes.Equal(got, want) {
			t.Fatal("restored bytes differ", name)
		}
	}
	restore("old-while-full", first.Generation, old)
	if primaryDenied.Load() != 1 || alternateDenied.Load() != 1 || unexpected.Load() != 0 {
		t.Fatal("expected only two authenticated readiness denials")
	}

	// Let the original signed retry become due without resetting the schedule.
	full.Store(false)
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(time.Until(time.Unix(blocked.RetryUnix, 0))):
	}
	must(t, f.a.scheduleStep(ctx))
	f.reopen(t)
	must(t, f.a.scheduleStep(ctx))
	second, err := f.a.Status(ctx)
	must(t, err)
	done := scheduled()
	if second.Phase != "COMPLETE" || second.Sequence != 2 || second.Generation == first.Generation ||
		second.Operation == first.Operation || second.Receiver != f.grant.Ingress ||
		done.Phase != "READY" || done.ErrorCode != "" || done.RetryUnix != 0 || done.Attempts != 2 ||
		done.LastSequence != 2 || done.LastGeneration != second.Generation || done.LastCompletedUnix < before.LastCompletedUnix {
		t.Fatal("restored capacity did not finish exactly one scheduled generation", done.Phase, done.ErrorCode, done.Attempts)
	}
	saved, err = f.a.Checkpoint(ctx)
	must(t, err)
	verified, err := capture.VerifyCheckpoint(saved, f.grant.Trust)
	must(t, err)
	after := history(f.replica)
	if verified.Sequence != 2 || verified.Generation != second.Generation || verified.Operation != second.Operation ||
		verified.Receipt.Ingress != f.grant.Ingress || len(verified.Copies) != 1 || verified.Copies[0].Target != f.grant.Ingress ||
		verified.Copies[0].Generation != second.Generation || verified.Copies[0].Verification != "ciphertext-readback" || verified.Copies[0].ObservedUnix <= 0 ||
		after.LatestComplete != second.Generation || len(after.Complete) != 2 || len(after.Receiving) != 0 ||
		!reflect.DeepEqual(alternateBefore, history(standby)) || alternateDenied.Load() != 1 || unexpected.Load() != 0 {
		t.Fatal("retry changed the standby or published the wrong history")
	}
	restore("old-after-capacity-return", first.Generation, old)
	restore("new-after-capacity-return", second.Generation, changed)
	t.Logf("SCHEDULE_CAPACITY_BLOCKED receivers=2 primaryDenied=%d alternateDenied=%d cacheBytes=%d attempts=%d sequence=%d",
		primaryDenied.Load(), alternateDenied.Load(), size, done.Attempts, done.LastSequence)
}
