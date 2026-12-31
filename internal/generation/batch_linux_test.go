package generation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

type checkpointWork struct {
	reads, decodes int
}

func (w *checkpointWork) observe(point string) error {
	switch point {
	case "verification-checkpoint-read":
		w.reads++
	case "verification-checkpoint-decode":
		w.decodes++
	}
	return nil
}

func TestBatchedReceptionReusesOnlyWrittenCheckpointBytes(t *testing.T) {
	tt, key, _ := trust(t)
	r := openTest(t, filepath.Join(temp(t), "replica"), tt)
	raw, objects := batchWorkCatalog(t, tt, key, 1, "consecutive", 5)
	var work checkpointWork
	r.Fault = work.observe
	for i := 1; i <= len(objects); i++ {
		step, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
		ok(t, err)
		if work.reads != i-1 || work.decodes != 0 || step.VerifiedObjects != i || step.Complete != (i == len(objects)) || step.ReadBytes == 0 || step.ReadBytes != step.WrittenBytes {
			t.Fatal("expected one verified object and no repeated decoding", i, work, step)
		}
	}
	replay, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
	ok(t, err)
	if !replay.Complete || replay.ReadBytes != 0 || work.reads != len(objects) || work.decodes != 1 {
		t.Fatal("completed checkpoint must be read and decoded", work, replay)
	}
	ok(t, r.VerifyComplete(ctx, Hash(raw)))
}

func TestBatchedReceptionDiscardsUnusableCheckpoint(t *testing.T) {
	for _, mode := range []string{"corrupt", "missing", "second-open", "write-error", "lost-reply"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(temp(t), "replica")
			tt, key, _ := trust(t)
			r := openTest(t, dir, tt)
			raw, objects := synthetic(t, tt, key, 1, mode)
			name := "verification/" + Hash(raw)
			interrupted := errors.New("checkpoint failure")
			var want error
			switch mode {
			case "write-error":
				// Fail the admission settlement after the bytes have reached disk.
				want = interrupted
				r.Admit = func(path string, _ int) (func(bool) error, error) {
					return func(written bool) error {
						if written && path == name {
							return interrupted
						}
						return nil
					}, nil
				}
			case "lost-reply":
				want = interrupted
				r.Fault = func(point string) error {
					if point == "verification-batch-durable" {
						return interrupted
					}
					return nil
				}
			}
			first, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
			if !errors.Is(err, want) || first.Complete {
				t.Fatal("unexpected initial checkpoint", first, err)
			}
			r.Admit, r.Fault = nil, nil
			switch mode {
			case "corrupt":
				b, err := os.ReadFile(filepath.Join(dir, name))
				ok(t, err)
				b[0] = '['
				ok(t, os.WriteFile(filepath.Join(dir, name), b, 0600))
			case "missing":
				ok(t, os.Remove(filepath.Join(dir, name)))
			case "second-open":
				r, err = Open(dir, tt, false)
				ok(t, err)
				defer r.Close()
			}
			var work checkpointWork
			r.Fault = work.observe
			next, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
			if mode == "missing" {
				ok(t, err)
				if next.Complete || next.VerifiedObjects != 1 || next.ReadBytes != first.ReadBytes || next.WrittenBytes != 0 || work != (checkpointWork{}) {
					t.Fatal("missing checkpoint did not restart", next, work)
				}
				return
			}
			if work.reads != 1 || work.decodes != 1 {
				t.Fatal("checkpoint was not read and decoded", work)
			}
			if mode == "corrupt" {
				if !errors.Is(err, ErrInvalid) || next.Complete {
					t.Fatal("changed checkpoint was accepted", next, err)
				}
				status, err := r.Status(ctx)
				ok(t, err)
				if status.LatestComplete != "" {
					t.Fatal("published despite invalid checkpoint")
				}
			} else if err != nil || !next.Complete || next.VerifiedObjects != 2 {
				t.Fatal("durable checkpoint lost", next, err)
			}
		})
	}
}

func TestVerificationCacheOwnershipAndBounds(t *testing.T) {
	tt, _, _ := trust(t)
	r := openTest(t, filepath.Join(temp(t), "replica"), tt)
	other := openTest(t, filepath.Join(temp(t), "other"), tt)
	v := verificationState{Format: VerificationFormat, Generation: Hash([]byte("generation")), Trust: Hash([]byte("trust")),
		Objects: map[string]objectVerification{"first": {CheckedUnix: 1}}}
	raw, err := json.Marshal(v)
	ok(t, err)
	r.rememberVerification(raw, v)
	other.rememberVerification(raw, v)
	delete(v.Objects, "first")
	if _, hit := r.takeVerification(raw, v); hit {
		t.Fatal("retained more than one checkpoint")
	}
	saved, hit := other.takeVerification(raw, v)
	if !hit || saved.Objects["first"].CheckedUnix != 1 {
		t.Fatal("cache shared the writer's mutable map")
	}
	if _, hit := other.takeVerification(raw, v); hit {
		t.Fatal("shared a mutable map between consumers")
	}
	for _, change := range []func(*verificationState){
		func(s *verificationState) { s.Trust = Hash([]byte("changed")) },
		func(s *verificationState) { s.Window = Hash([]byte("window")) },
		func(s *verificationState) { s.Generation = Hash([]byte("other")) },
		func(s *verificationState) { s.Format = WindowVerificationFormat },
	} {
		expected := saved
		change(&expected)
		r.rememberVerification(raw, saved)
		if _, hit := r.takeVerification(raw, expected); hit {
			t.Fatal("reused checkpoint with changed binding")
		}
	}
	large := make([]byte, len(raw), (4<<20)+1)
	copy(large, raw)
	r.rememberVerification(large, saved)
	if _, hit := r.takeVerification(raw, saved); hit {
		t.Fatal("retained oversized backing storage")
	}
	for i := 0; i < 16384; i++ {
		saved.Objects[strconv.Itoa(i)] = objectVerification{CheckedUnix: 1}
	}
	raw, err = json.Marshal(saved)
	ok(t, err)
	if cap(raw) > 4<<20 {
		t.Fatal("object-count fixture also exceeds byte limit")
	}
	r.rememberVerification(raw, saved)
	if _, hit := r.takeVerification(raw, saved); hit {
		t.Fatal("retained too many records")
	}
}

func TestBatchedReceptionRestartsWithoutRepeatingVerifiedPayload(t *testing.T) {
	base := temp(t)
	trust, key, _ := trust(t)
	r := openTest(t, filepath.Join(base, "replica"), trust)
	raw, objects := synthetic(t, trust, key, 1, "batch")
	first, e := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
	ok(t, e)
	if first.Complete || first.VerifiedObjects != 1 || first.TotalObjects != 2 || first.WrittenBytes == 0 {
		t.Fatal("unbounded/early first batch", first)
	}
	status, e := r.Status(ctx)
	ok(t, e)
	if status.LatestComplete != "" {
		t.Fatal("partial batch published")
	}
	ok(t, r.Close())
	r, e = Open(filepath.Join(base, "replica"), trust, false)
	ok(t, e)
	defer r.Close()
	var work checkpointWork
	r.Fault = work.observe
	second, e := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
	ok(t, e)
	if !second.Complete || second.VerifiedObjects != 2 {
		t.Fatal("not complete", second)
	}
	var total int64
	for _, b := range objects {
		total += int64(len(b))
	}
	if first.ReadBytes+second.ReadBytes != total || first.WrittenBytes+second.WrittenBytes != total {
		t.Fatal("repeated verified payload", first, second, total)
	}
	if work.reads != 1 || work.decodes != 1 {
		t.Fatal("reopened checkpoint must be read and decoded once", work)
	}
	ok(t, r.VerifyComplete(ctx, Hash(raw)))
}

func TestBatchedReceptionReloadsCheckpointAfterAnotherWriter(t *testing.T) {
	dir := filepath.Join(temp(t), "replica")
	trust, key, _ := trust(t)
	r := openTest(t, dir, trust)
	other, err := Open(dir, trust, false)
	ok(t, err)
	defer other.Close()
	raw, objects := synthetic(t, trust, key, 1, "two writers")
	first, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
	ok(t, err)
	if first.Complete {
		t.Fatal("fixture unexpectedly complete")
	}
	var published BatchResult
	var work, otherWork checkpointWork
	r.Fault = work.observe
	other.Fault = otherWork.observe
	finish, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, func(ref Object) ([]byte, error) {
		// The first handle is between locks while reading the missing body.
		// Another handle durably verifies and publishes the same generation.
		var err error
		published, err = other.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
		return objects[ref.ID], err
	})
	ok(t, err)
	if work.reads != 2 || work.decodes != 1 || otherWork.reads != 1 || otherWork.decodes != 1 || !published.Complete || !finish.Complete || finish.Generation != published.Generation {
		t.Fatal("replaced checkpoint was not reloaded", work, otherWork, published, finish)
	}
	ok(t, r.VerifyComplete(ctx, published.Generation))
}
func TestBatchedReceptionInvalidatesChangedObjectAndPreservesPreviousComplete(t *testing.T) {
	base := temp(t)
	trust, key, _ := trust(t)
	r := openTest(t, filepath.Join(base, "replica"), trust)
	old, oldObjects := synthetic(t, trust, key, 1, "old")
	oldID, e := r.Receive(ctx, old, fetch(oldObjects))
	ok(t, e)
	raw, objects := synthetic(t, trust, key, 2, "new")
	first, e := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
	ok(t, e)
	if first.Complete {
		t.Fatal("first batch complete")
	}
	refs, e := Dependencies(raw, trust)
	ok(t, e)
	victim := refs[0]
	name := filepath.Join(base, "replica/objects", victim.ID)
	info, e := os.Stat(name)
	ok(t, e)
	time.Sleep(20 * time.Millisecond)
	bad := append([]byte(nil), objects[victim.ID]...)
	bad[0] ^= 1
	ok(t, os.WriteFile(name, bad, 0600))
	ok(t, os.Chtimes(name, info.ModTime(), info.ModTime()))
	if _, e = r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects)); !errors.Is(e, ErrIncomplete) {
		t.Fatal("changed stamp hid corruption", e)
	}
	status, e := r.Status(ctx)
	ok(t, e)
	if status.LatestComplete != oldID {
		t.Fatal("lost previous good generation")
	}
	ok(t, r.VerifyComplete(ctx, oldID))
}
func TestBatchedReceptionDurableProgressFaultAndCancellation(t *testing.T) {
	base := temp(t)
	trust, key, _ := trust(t)
	r := openTest(t, filepath.Join(base, "replica"), trust)
	raw, objects := synthetic(t, trust, key, 1, "fault")
	r.Fault = func(point string) error {
		if point == "verification-batch-durable" {
			return errors.New("lost batch reply")
		}
		return nil
	}
	if _, e := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects)); e == nil {
		t.Fatal("fault absent")
	}
	ok(t, r.Close())
	r, e := Open(filepath.Join(base, "replica"), trust, false)
	ok(t, e)
	defer r.Close()
	result, e := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
	ok(t, e)
	if !result.Complete {
		t.Fatal("durable batch was lost")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = r.ReceiveBatch(cancelled, raw, 1, MaxObject, fetch(objects)); !errors.Is(e, context.Canceled) {
		t.Fatal("cancellation ignored", e)
	}
}

func TestBatchedReceptionSyncsParentUntilFirstCheckpointIsDurable(t *testing.T) {
	dir := filepath.Join(temp(t), "replica")
	trust, key, _ := trust(t)
	r := openTest(t, dir, trust)
	raw, objects := synthetic(t, trust, key, 1, "parent")
	interrupted := errors.New("stop before first verification checkpoint")
	parentSyncs := 0
	fault := func(point string) error {
		if point == "verification-directory-durable" {
			parentSyncs++
			if parentSyncs == 1 {
				return interrupted
			}
		}
		return nil
	}
	r.Fault = fault
	if _, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects)); !errors.Is(err, interrupted) {
		t.Fatalf("first checkpoint boundary not reached: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "verification", Hash(raw))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("checkpoint exists before its first write: %v", err)
	}
	ok(t, r.Close())

	r, err := Open(dir, trust, false)
	ok(t, err)
	r.Fault = fault
	first, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
	ok(t, err)
	if first.Complete || first.VerifiedObjects != 1 || parentSyncs != 2 {
		t.Fatalf("missing checkpoint did not repeat parent sync: %+v, syncs=%d", first, parentSyncs)
	}
	ok(t, r.Close())

	r, err = Open(dir, trust, false)
	ok(t, err)
	defer r.Close()
	r.Fault = fault
	final, err := r.ReceiveBatch(ctx, raw, 1, MaxObject, fetch(objects))
	ok(t, err)
	if !final.Complete || final.VerifiedObjects != 2 || parentSyncs != 2 {
		t.Fatalf("durable checkpoint repeated parent sync or failed to publish: %+v, syncs=%d", final, parentSyncs)
	}
	ok(t, r.VerifyComplete(ctx, Hash(raw)))
}

func TestPublicationEstimateCreditsOnlyCurrentCompleteVerification(t *testing.T) {
	dir := filepath.Join(temp(t), "replica")
	trust, key, _ := trust(t)
	r := openTest(t, dir, trust)
	raw, objects := synthetic(t, trust, key, 1, "capacity-proof")
	refs, err := Dependencies(raw, trust)
	ok(t, err)

	interrupted := errors.New("stop before index publication")
	r.Fault = func(point string) error {
		if point == "before-complete" {
			return interrupted
		}
		return nil
	}
	if _, err = r.ReceiveBatch(ctx, raw, 2, MaxObject, fetch(objects)); !errors.Is(err, interrupted) {
		t.Fatalf("did not stop after the durable verification checkpoint: %v", err)
	}
	estimate, err := r.EstimatePublication(ctx, raw, refs)
	ok(t, err)
	if len(estimate.MetadataSizes) != 1 || estimate.MetadataSizes[0] <= 0 || len(estimate.ObjectSizes) != 0 {
		t.Fatalf("expected only the remaining index allocation: %+v", estimate)
	}
	stale := time.Unix(42, 0)
	ok(t, os.Chtimes(filepath.Join(dir, "objects", refs[0].ID), stale, stale))
	estimate, err = r.EstimatePublication(ctx, raw, refs)
	ok(t, err)
	if len(estimate.MetadataSizes) != 3 || len(estimate.ObjectSizes) != 0 {
		t.Fatalf("changed stamp did not restore the verification allocation: %+v", estimate)
	}
}

func TestBatchedReplayKeepsRecordedVerificationTimeAndChecksChangedStamps(t *testing.T) {
	base := temp(t)
	trust, key, _ := trust(t)
	r := openTest(t, filepath.Join(base, "replica"), trust)
	raw, objects := synthetic(t, trust, key, 1, "time")
	first, e := r.ReceiveBatch(ctx, raw, 2, MaxObject, fetch(objects))
	ok(t, e)
	if !first.Complete || first.VerifiedAt <= 0 {
		t.Fatal("missing verification time")
	}
	time.Sleep(1100 * time.Millisecond)
	second, e := r.ReceiveBatch(ctx, raw, 2, MaxObject, fetch(objects))
	ok(t, e)
	if !second.Complete || second.VerifiedAt != first.VerifiedAt || second.ReadBytes != 0 {
		t.Fatal("replay invented fresh verification", first, second)
	}
	refs, e := Dependencies(raw, trust)
	ok(t, e)
	victim := refs[0]
	bad := append([]byte(nil), objects[victim.ID]...)
	bad[0] ^= 1
	ok(t, os.WriteFile(filepath.Join(base, "replica/objects", victim.ID), bad, 0600))
	if _, e = r.ReceiveBatch(ctx, raw, 2, MaxObject, fetch(objects)); !errors.Is(e, ErrIncomplete) {
		t.Fatal("complete replay ignored changed object", e)
	}
}
