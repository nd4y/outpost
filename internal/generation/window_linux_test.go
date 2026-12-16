package generation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type cancelVerificationReader struct {
	source *bytes.Reader
	cancel context.CancelFunc
}

func (r cancelVerificationReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	r.cancel()
	return n, err
}

func TestStreamingObjectVerification(t *testing.T) {
	data := bytes.Repeat([]byte{0x3c}, 2*(64<<10)+7)
	ref := Object{ID: Hash(data), Bytes: len(data)}
	buffer := make([]byte, objectHashBufferSize)
	ok(t, verifyObjectContent(ctx, bytes.NewReader(data), ref, buffer))

	t.Run("wrong hash", func(t *testing.T) {
		changed := bytes.Clone(data)
		changed[len(changed)-1] ^= 1
		if err := verifyObjectContent(ctx, bytes.NewReader(changed), ref, buffer); !errors.Is(err, ErrIncomplete) {
			t.Fatal("accepted changed bytes", err)
		}
	})
	t.Run("short read with matching digest", func(t *testing.T) {
		longer := ref
		longer.Bytes++
		if err := verifyObjectContent(ctx, bytes.NewReader(data), longer, buffer); !errors.Is(err, ErrIncomplete) {
			t.Fatal("accepted short object", err)
		}
	})
	t.Run("grew during read", func(t *testing.T) {
		source := bytes.NewReader(append(bytes.Clone(data), 1, 2))
		err := verifyObjectContent(ctx, source, ref, buffer)
		if !errors.Is(err, ErrIncomplete) || source.Len() != 1 {
			t.Fatal("expected a single extra byte to detect growth", err, source.Len())
		}
	})
	t.Run("cancellation between reads", func(t *testing.T) {
		check, cancel := context.WithCancel(ctx)
		defer cancel()
		source := bytes.NewReader(data)
		err := verifyObjectContent(check, cancelVerificationReader{source, cancel}, ref, buffer)
		if !errors.Is(err, context.Canceled) || integrityFailure(err) || len(data)-source.Len() != 64<<10 {
			t.Fatal("cancellation did not stop at first buffer or reported damage", err, source.Len())
		}
	})
}

func localWindowFixture(t *testing.T) (*Replica, string, []byte, int64) {
	t.Helper()
	tt, writer, _ := trust(t)
	r := openTest(t, filepath.Join(temp(t), "replica"), tt)
	raw, objects := batchWorkCatalog(t, tt, writer, 1, "local pull", 8)
	id, e := r.Begin(ctx, raw)
	ok(t, e)
	var total int64
	for idObject, data := range objects {
		ok(t, r.Put(ctx, id, idObject, data))
		total += int64(len(data))
	}
	return r, id, raw, total
}

func TestLocalVerificationAuthenticatesCatalogAtBoundaries(t *testing.T) {
	r, id, _, total := localWindowFixture(t)
	window := Hash([]byte("local verification"))
	reads, batches, stamps := 0, 0, 0
	r.Fault = func(point string) error {
		switch point {
		case "catalog-content-read":
			reads++
		case "verification-batch-durable":
			batches++
		case "verification-object-stamp":
			stamps++
		}
		return nil
	}
	allowed := 0
	admit := func() error {
		allowed++
		return nil
	}
	result, e := r.VerifyLocalWindow(ctx, id, window, 1, MaxObject, admit)
	ok(t, e)
	if !result.Complete || result.TotalObjects != 9 || result.VerifiedObjects != 9 ||
		result.ReadBytes != total || result.WrittenBytes != 0 || batches != 9 || allowed != 9 {
		t.Fatal("local completion changed the durable batch or read contract", result, batches, allowed)
	}
	if reads != 2 || stamps != 17 {
		t.Fatal("catalog was not read at precisely the two boundaries or final stamp sweep changed", reads, stamps)
	}
	replay, e := r.VerifyLocalWindow(ctx, id, window, 1, MaxObject, admit)
	ok(t, e)
	if !replay.Complete || replay.ReadBytes != 0 || replay.VerifiedAt != result.VerifiedAt ||
		reads != 3 || stamps != 26 || batches != 9 || allowed != 10 {
		t.Fatal("completed replay skipped fresh authentication or altered original proof", replay, reads, stamps, batches, allowed)
	}
}

func TestLocalVerificationRechecksConcurrentCompletion(t *testing.T) {
	r, id, _, _ := localWindowFixture(t)
	window := Hash([]byte("local verification completed by another caller"))
	reads, batches, readsAfterCompletion := 0, 0, 0
	var completed BatchResult
	r.Fault = func(point string) error {
		if point == "catalog-content-read" {
			reads++
		}
		return nil
	}
	result, e := r.VerifyLocalWindow(ctx, id, window, 1, MaxObject, func() error {
		batches++
		if batches == 2 {
			var err error
			completed, err = r.VerifyWindow(ctx, id, window, 9, MaxObject)
			ok(t, err)
			readsAfterCompletion = reads
		}
		return nil
	})
	ok(t, e)
	if batches != 2 || !completed.Complete || !result.Complete || result.VerifiedAt != completed.VerifiedAt || reads != readsAfterCompletion+1 {
		t.Fatal("local loop returned a concurrent completion without its own fresh catalog read", result, reads, readsAfterCompletion)
	}
}
func TestLocalVerificationReauthenticatesAfterInterruption(t *testing.T) {
	r, id, _, total := localWindowFixture(t)
	window := Hash([]byte("interrupted local verification"))
	allowed := 0
	first, e := r.VerifyLocalWindow(ctx, id, window, 1, MaxObject, func() error {
		allowed++
		if allowed > 1 {
			return context.Canceled
		}
		return nil
	})
	if !errors.Is(e, context.Canceled) || first.Complete || first.VerifiedObjects != 1 || first.ReadBytes == 0 {
		t.Fatal("interrupted local verification lost its durable prefix", first, e)
	}
	before := time.Now().Unix()
	dir, tt := r.root.Name(), r.Trust()
	ok(t, r.Close())
	reopened, e := Open(dir, tt, false)
	ok(t, e)
	defer reopened.Close()
	reads := 0
	reopened.Fault = func(point string) error {
		if point == "catalog-content-read" {
			reads++
		}
		return nil
	}
	result, e := reopened.VerifyLocalWindow(ctx, id, window, 1, MaxObject, func() error { return nil })
	ok(t, e)
	if !result.Complete || result.VerifiedAt > before || first.ReadBytes+result.ReadBytes != total || reads != 2 {
		t.Fatal("reopened local verification reused stale catalog proof or lost original progress", result, reads)
	}
}

func TestLocalVerificationRefusesChangedCatalog(t *testing.T) {
	t.Run("corrupt at final authentication", func(t *testing.T) {
		r, id, raw, _ := localWindowFixture(t)
		window := Hash([]byte("local final corruption"))
		path := filepath.Join(r.root.Name(), "catalogs", id)
		reads := 0
		r.Fault = func(point string) error {
			if point == "catalog-content-read" {
				reads++
				if reads == 2 {
					bad := append([]byte(nil), raw...)
					bad[len(bad)/2] ^= 1
					ok(t, os.WriteFile(path, bad, 0600))
				}
			}
			return nil
		}
		result, e := r.VerifyLocalWindow(ctx, id, window, 1, MaxObject, func() error { return nil })
		if !errors.Is(e, ErrCatalogUnavailable) || result.Complete || reads < 2 {
			t.Fatal("final read certified altered catalog bytes", result, reads, e)
		}
		r.Fault = nil
		status, e := r.Status(ctx)
		ok(t, e)
		if status.LatestComplete != "" {
			t.Fatal("corrupted catalog was published", status)
		}
	})

	t.Run("missing between batches", func(t *testing.T) {
		r, id, _, _ := localWindowFixture(t)
		window := Hash([]byte("local missing catalog"))
		calls := 0
		result, e := r.VerifyLocalWindow(ctx, id, window, 1, MaxObject, func() error {
			calls++
			if calls == 2 {
				ok(t, os.Remove(filepath.Join(r.root.Name(), "catalogs", id)))
			}
			return nil
		})
		if !errors.Is(e, ErrCatalogUnavailable) || result.Complete || calls != 2 {
			t.Fatal("cached catalog hid a missing path", result, calls, e)
		}
		status, e := r.Status(ctx)
		ok(t, e)
		if status.LatestComplete != "" {
			t.Fatal("missing catalog was published", status)
		}
	})
}

func TestVerificationWindowRestartsFreshPerOperationAndKeepsOriginalAge(t *testing.T) {
	base := temp(t)
	tt, key, _ := trust(t)
	dir := filepath.Join(base, "replica")
	r := openTest(t, dir, tt)
	raw, objects := synthetic(t, tt, key, 1, "window")
	id, e := r.Begin(ctx, raw)
	ok(t, e)
	for name, b := range objects {
		ok(t, r.Put(ctx, id, name, b))
	}
	window := Hash([]byte("first operation"))
	first, e := r.VerifyWindow(ctx, id, window, 1, MaxObject)
	ok(t, e)
	if first.Complete || first.VerifiedObjects != 1 || first.ReadBytes == 0 {
		t.Fatal("wrong bounded result", first)
	}
	status, e := r.Status(ctx)
	ok(t, e)
	if status.LatestComplete != "" {
		t.Fatal("partial window published")
	}
	firstAt := time.Now().Unix()
	time.Sleep(1100 * time.Millisecond)
	ok(t, r.Close())
	r, e = Open(dir, tt, false)
	ok(t, e)
	defer r.Close()
	second, e := r.VerifyWindow(ctx, id, window, 1, MaxObject)
	ok(t, e)
	var bytes int64
	for _, b := range objects {
		bytes += int64(len(b))
	}
	if !second.Complete || first.ReadBytes+second.ReadBytes != bytes || second.VerifiedAt > firstAt {
		t.Fatal("resume reread or replaced observation", first, second)
	}
	replay, e := r.VerifyWindow(ctx, id, window, 1, MaxObject)
	ok(t, e)
	if !replay.Complete || replay.ReadBytes != 0 || replay.VerifiedAt != second.VerifiedAt {
		t.Fatal("replay invented fresh proof", replay)
	}
	fresh, e := r.VerifyWindow(ctx, id, Hash([]byte("new operation")), 2, MaxObject)
	ok(t, e)
	if !fresh.Complete || fresh.ReadBytes != bytes || fresh.VerifiedAt <= second.VerifiedAt {
		t.Fatal("new operation borrowed old evidence", fresh)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = r.VerifyWindow(stopped, id, window, 1, MaxObject); !errors.Is(e, context.Canceled) {
		t.Fatal("cancel ignored", e)
	}
}

func TestVerificationWindowCannotAdmitHistoryOrResurrectRetiredGeneration(t *testing.T) {
	tt, key, maintenance := trust(t)
	r := openTest(t, filepath.Join(temp(t), "replica"), tt)
	latest, objects := synthetic(t, tt, key, 7, "latest")
	head, e := r.Receive(ctx, latest, fetch(objects))
	ok(t, e)
	old, prior := synthetic(t, tt, key, 2, "prior")
	id := Hash(old)
	window := Hash([]byte("history operation"))
	if _, e = r.VerifyWindow(ctx, id, window, 2, MaxObject); e == nil {
		t.Fatal("unadmitted history verified")
	}
	_, e = r.BeginHistorical(ctx, old)
	ok(t, e)
	for name, b := range prior {
		ok(t, r.Put(ctx, id, name, b))
	}
	result, e := r.VerifyWindow(ctx, id, window, 2, MaxObject)
	ok(t, e)
	if !result.Complete {
		t.Fatal(result)
	}
	status, e := r.Status(ctx)
	ok(t, e)
	if status.LatestComplete != head || status.HighestSequence != 7 {
		t.Fatal("history changed head")
	}
	_, e = r.Maintain(ctx, permit(t, r, maintenance, id))
	ok(t, e)
	if _, e = r.VerifyWindow(ctx, id, window, 2, MaxObject); e == nil {
		t.Fatal("retired generation resurrected")
	}
	ok(t, r.VerifyComplete(ctx, head))
}

func TestVerificationWindowMetadataPresenceNeverCertifiesCorruption(t *testing.T) {
	tt, key, _ := trust(t)
	dir := filepath.Join(temp(t), "replica")
	r := openTest(t, dir, tt)
	raw, objects := synthetic(t, tt, key, 1, "corrupt")
	id, e := r.Receive(ctx, raw, fetch(objects))
	ok(t, e)
	window := Hash([]byte("check"))
	_, e = r.VerifyWindow(ctx, id, window, 2, MaxObject)
	ok(t, e)
	refs, e := Dependencies(raw, tt)
	ok(t, e)
	victim := refs[0]
	bad := append([]byte(nil), objects[victim.ID]...)
	bad[0] ^= 1
	ok(t, os.WriteFile(filepath.Join(dir, "objects", victim.ID), bad, 0600))
	missing, e := r.MissingMetadata(ctx, id)
	ok(t, e)
	if len(missing) != 0 {
		t.Fatal("same-size object was absent")
	}
	if _, e = r.VerifyWindow(ctx, id, window, 2, MaxObject); !errors.Is(e, ErrIncomplete) {
		t.Fatal("stamp change hid corruption", e)
	}
	if _, e = r.Missing(ctx, id); e == nil {
		t.Fatal("legacy full check weakened")
	}
	ok(t, os.WriteFile(filepath.Join(dir, "objects", victim.ID), bad[:1], 0600))
	if _, e = r.MissingMetadata(ctx, id); e == nil {
		t.Fatal("wrong size accepted")
	}
	checkpoint := filepath.Join(dir, "verification", verificationName(id, window))
	ok(t, os.WriteFile(checkpoint, []byte("{}"), 0600))
	if _, e = r.VerifyWindow(ctx, id, window, 2, MaxObject); !errors.Is(e, ErrInvalid) {
		t.Fatal("malformed window ignored", e)
	}
	kept, e := os.ReadFile(checkpoint)
	ok(t, e)
	if string(kept) != "{}" {
		t.Fatal("malformed checkpoint replaced")
	}
}
