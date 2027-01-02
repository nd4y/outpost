package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"testing"
	"time"
)

type publicationCrashInput struct {
	Trust      Trust
	Generation string
}

func publicationProcessIntent(attempt string) PublicationIntent {
	peer := Hash([]byte("publication peer " + attempt))
	return PublicationIntent{
		Actor: peer, Peer: peer, Target: Hash([]byte("publication target")),
		Operation: Hash([]byte("publication operation " + attempt)), Reason: "PEER_PUSH",
	}
}

func TestPublicationAuditProcessCrashChild(t *testing.T) {
	if os.Getenv("OUTPOST_PUBLICATION_CRASH_CHILD") != "1" {
		return
	}
	base, point := os.Getenv("OUTPOST_PUBLICATION_CRASH_ROOT"), os.Getenv("OUTPOST_PUBLICATION_CRASH_POINT")
	if !filepath.IsAbs(base) || (point != "publication-admitted" && point != "publication-index-durable") {
		t.Fatal("invalid publication crash fixture")
	}
	data, err := os.ReadFile(filepath.Join(base, "publication-child.json"))
	ok(t, err)
	var input publicationCrashInput
	ok(t, json.Unmarshal(data, &input))
	r, err := Open(filepath.Join(base, "replica"), input.Trust, false)
	ok(t, err)
	defer r.Close()
	r.Fault = func(reached string) error {
		if point != reached {
			return nil
		}
		if _, err := os.Stdout.WriteString("publication boundary " + reached + "\n"); err != nil {
			return err
		}
		return syscall.Kill(os.Getpid(), syscall.SIGKILL)
	}
	ctx := WithPublication(t.Context(), publicationProcessIntent("original"))
	t.Fatalf("publication returned before SIGKILL: %v", r.Complete(ctx, input.Generation))
}

func killPublicationProcess(t *testing.T, base, point string, input publicationCrashInput) {
	t.Helper()
	data, err := json.Marshal(input)
	ok(t, err)
	ok(t, os.WriteFile(filepath.Join(base, "publication-child.json"), data, 0600))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPublicationAuditProcessCrashChild$", "-test.timeout=15s")
	cmd.Env = []string{"OUTPOST_PUBLICATION_CRASH_CHILD=1", "OUTPOST_PUBLICATION_CRASH_ROOT=" + base, "OUTPOST_PUBLICATION_CRASH_POINT=" + point}
	log, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) {
		t.Fatalf("publication child did not reach %s: %v\n%s", point, err, log)
	}
	status, valid := exit.Sys().(syscall.WaitStatus)
	if !valid || !status.Signaled() || status.Signal() != syscall.SIGKILL || !bytes.Contains(log, []byte("publication boundary "+point+"\n")) {
		t.Fatalf("expected SIGKILL at %s: %v\n%s", point, err, log)
	}
}

func TestPublicationAuditProcessRecovery(t *testing.T) {
	for _, point := range []string{"publication-admitted", "publication-index-durable"} {
		t.Run(point, func(t *testing.T) {
			base := temp(t)
			dir := filepath.Join(base, "replica")
			tt, writer, _ := trust(t)
			r := openTest(t, dir, tt)
			oldRaw, oldObjects := synthetic(t, tt, writer, 1, "previous publication")
			oldID, err := r.Receive(t.Context(), oldRaw, fetch(oldObjects))
			ok(t, err)
			raw, objects := synthetic(t, tt, writer, 2, "interrupted publication")
			id, err := r.Begin(t.Context(), raw)
			ok(t, err)
			for objectID, payload := range objects {
				ok(t, r.Put(t.Context(), id, objectID, payload))
			}
			before, err := r.Status(t.Context())
			ok(t, err)
			if before.LatestComplete != oldID || !slices.Contains(before.Receiving, id) {
				t.Fatal("fixture did not stage a new generation over the complete base")
			}
			ok(t, r.Close())
			killPublicationProcess(t, base, point, publicationCrashInput{Trust: tt, Generation: id})
			r, err = Open(dir, tt, false)
			ok(t, err)
			defer r.Close()
			revision := before.Revision + 1
			if _, err := r.Publication(t.Context(), revision); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("interrupted publication reported a final receipt: %v", err)
			}
			durable, err := r.Status(t.Context())
			ok(t, err)
			retry := publicationProcessIntent("retry")
			want, result := retry, "PUBLISHED"
			if point == "publication-admitted" {
				if durable.Revision != before.Revision || durable.LatestComplete != oldID || !slices.Contains(durable.Receiving, id) {
					t.Fatal("admitted publication changed the index before its commit")
				}
			} else {
				if durable.Revision != revision || durable.LatestComplete != id || !slices.Contains(durable.Complete, id) {
					t.Fatal("durable publication index was lost after restart")
				}
				want, result = publicationProcessIntent("original"), "RECONCILED"
			}
			ok(t, r.Complete(WithPublication(t.Context(), retry), id))
			receipt, err := r.Publication(t.Context(), revision)
			ok(t, err)
			if receipt.Actor != want.Actor || receipt.Peer != want.Peer || receipt.Target != want.Target ||
				receipt.Operation != want.Operation || receipt.Reason != want.Reason || receipt.Result != result ||
				receipt.Generation != id || receipt.Revision != revision || receipt.Sequence != 2 ||
				receipt.AdmittedUnix <= 0 || receipt.ConfirmedUnix < receipt.AdmittedUnix {
				t.Fatalf("publication receipt had incorrect attribution or outcome: %+v", receipt)
			}
			ok(t, r.Complete(WithPublication(t.Context(), publicationProcessIntent("replay")), id))
			replayed, err := r.Publication(t.Context(), revision)
			ok(t, err)
			if !reflect.DeepEqual(replayed, receipt) {
				t.Fatal("repeat changed the existing publication receipt")
			}
			final, err := r.Status(t.Context())
			ok(t, err)
			if final.Revision != revision || final.LatestComplete != id || !slices.Contains(final.Complete, id) {
				t.Fatal("replay changed the committed publication index")
			}
			if _, err := r.Publication(t.Context(), revision+1); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("repeat introduced a second final publication receipt: %v", err)
			}
		})
	}
}
