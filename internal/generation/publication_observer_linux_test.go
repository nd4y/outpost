package generation

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReplicaPublicationObserver(t *testing.T) {
	for _, mode := range []string{"ingress", "pull", "write-failure", "lost-reply"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(temp(t), "replica")
			tt, key, _ := trust(t)
			r := openTest(t, dir, tt)
			raw, objects := synthetic(t, tt, key, 1, mode)
			id, err := r.Begin(ctx, raw)
			ok(t, err)
			lock, err := os.Open(filepath.Join(dir, ".lock"))
			ok(t, err)
			defer lock.Close()

			observed, durable := 0, false
			interrupted := errors.New("publication interrupted")
			r.Fault = func(point string) error {
				if point == "state-durable" {
					if mode == "lost-reply" {
						return interrupted
					}
					durable = true
				}
				return nil
			}
			r.OnPublished = func(generationID string, sequence uint64) {
				if !durable || generationID != id || sequence != 1 {
					t.Fatal("publication reported before successful persistence or for the wrong generation")
				}
				// A second file description must still be excluded at observation.
				if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
					t.Fatal("expected to observe publication under the exclusive lock", err)
				}
				observed++
			}
			if mode != "ingress" {
				for name, payload := range objects {
					ok(t, r.Put(ctx, id, name, payload))
				}
			}
			switch mode {
			case "ingress":
				next := func() BatchResult {
					result, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
					ok(t, err)
					return result
				}
				if next().Complete || observed != 0 {
					t.Fatal("partial ingress announced a complete generation")
				}
				if !next().Complete || observed != 1 || !next().Complete {
					t.Fatal("expected one publication on ingress completion")
				}
			case "pull":
				window := Hash([]byte("pull"))
				step, err := r.VerifyWindow(ctx, id, window, 1, MaxObject)
				ok(t, err)
				if step.Complete || observed != 0 {
					t.Fatal("partial verification announced a complete generation")
				}
				done, err := r.VerifyLocalWindow(ctx, id, window, 1, MaxObject, ctx.Err)
				ok(t, err)
				if !done.Complete || observed != 1 {
					t.Fatal("local verification did not observe publication")
				}
			case "write-failure", "lost-reply":
				if mode == "write-failure" {
					r.Admit = func(name string, _ int) (func(bool) error, error) {
						if name != "state.json" {
							t.Fatal("unexpected admission", name)
						}
						return nil, interrupted
					}
				}
				if err := r.Complete(ctx, id); !errors.Is(err, interrupted) || observed != 0 {
					t.Fatal("failed save reported publication", err, observed)
				}
				r.Admit = nil
			}
			// A failed write can be retried. Losing a reply after persistence
			// must not generate a retroactive observation on either replay.
			want := 1
			if mode == "lost-reply" {
				want = 0
			}
			for range 2 {
				ok(t, r.Complete(ctx, id))
				ok(t, r.VerifyComplete(ctx, id))
				if observed != want {
					t.Fatal("incorrect publication count", observed, want)
				}
			}
		})
	}
}
