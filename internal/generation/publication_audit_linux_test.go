package generation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/nd4y/outpost/internal/statefile"
)

func stagedPublication(t *testing.T, keyed bool) (*Replica, string, string, PublicationIntent, ed25519.PrivateKey, uint64) {
	t.Helper()
	tt, writer, _ := trust(t)
	dir := filepath.Join(temp(t), "replica")
	var key ed25519.PrivateKey
	var r *Replica
	if keyed {
		var err error
		_, key, err = ed25519.GenerateKey(rand.Reader)
		ok(t, err)
		ok(t, os.Mkdir(dir, 0700))
		r, err = OpenWorkerAt(nil, dir, tt, true, key)
		ok(t, err)
		t.Cleanup(func() { r.Close() })
		ok(t, r.EnableIndexCopy(t.Context()))
	} else {
		r = openTest(t, dir, tt)
	}
	raw, objects := synthetic(t, tt, writer, 1, "synthetic publication")
	id, err := r.Begin(t.Context(), raw)
	ok(t, err)
	for k, payload := range objects {
		ok(t, r.Put(t.Context(), id, k, payload))
	}
	s, err := r.Status(t.Context())
	ok(t, err)
	intent := publicationProcessIntent("authenticated")
	if keyed {
		intent.Target = r.indexNode
	}
	return r, dir, id, intent, key, s.Revision + 1
}

func TestPublicationAuditSignedReadOnlyHistory(t *testing.T) {
	r, dir, id, intent, key, revision := stagedPublication(t, true)
	ctx := t.Context()
	ok(t, r.Complete(WithPublication(ctx, intent), id))
	p := filepath.Join(dir, publicationName(revision))
	original, e := os.ReadFile(p)
	ok(t, e)
	before, e := os.ReadFile(filepath.Join(dir, "state.json"))
	ok(t, e)
	receipt, e := ReadRecordedPublicationAt(ctx, nil, dir, r.trust, key, revision)
	ok(t, e)
	if receipt.Result != "PUBLISHED" || receipt.PublicationIntent != intent || receipt.Revision != revision || receipt.Generation != id || receipt.After != Hash(before) || receipt.Before == receipt.After || len(receipt.Signature) != ed25519.SignatureSize {
		t.Fatal("wrong signed publication")
	}
	for _, v := range [][]byte{key, r.trust.Writer, r.trust.Maintenance, []byte(dir), []byte("synthetic publication")} {
		if bytes.Contains(original, v) {
			t.Fatal("sensitive material in publication receipt")
		}
	}
	_, other, e := ed25519.GenerateKey(rand.Reader)
	ok(t, e)
	if _, e = ReadRecordedPublicationAt(ctx, nil, dir, r.trust, other, revision); e == nil {
		t.Fatal("foreign holder read signed receipt")
	}
	after, e := os.ReadFile(filepath.Join(dir, "state.json"))
	ok(t, e)
	if !bytes.Equal(before, after) {
		t.Fatal("read altered index")
	}
	ok(t, r.Pin(ctx, Hash([]byte("next revision")), id, "restore"))
	again, e := r.Publication(ctx, revision)
	ok(t, e)
	if !reflect.DeepEqual(again, receipt) {
		t.Fatal("later revision changed evidence")
	}
	altered := receipt
	altered.Operation = Hash([]byte("other operation"))
	altered.Checksum = Hash(altered.message())
	substituted, e := json.Marshal(altered)
	ok(t, e)
	ok(t, os.WriteFile(p, substituted, 0600))
	if _, e = ReadRecordedPublicationAt(ctx, nil, dir, r.trust, key, revision); e == nil {
		t.Fatal("substituted operation accepted")
	}
	unchanged, e := os.ReadFile(p)
	ok(t, e)
	if !bytes.Equal(unchanged, substituted) {
		t.Fatal("read rewrote historical evidence")
	}
	ok(t, r.VerifyComplete(ctx, id))
}

func TestPublicationAuditRefusesAmbiguousActionsAndMetadata(t *testing.T) {
	r, dir, id, intent, _, revision := stagedPublication(t, true)
	ctx := t.Context()
	for _, change := range []func(*PublicationIntent){
		func(v *PublicationIntent) { v.Reason = "unscoped" },
		func(v *PublicationIntent) { v.Actor = v.Target },
		func(v *PublicationIntent) { v.Operation = "" },
		func(v *PublicationIntent) { v.Target = Hash([]byte("foreign holder")) },
		func(v *PublicationIntent) { v.Peer = v.Target; v.Actor = v.Target },
	} {
		bad := intent
		change(&bad)
		if e := r.Complete(WithPublication(ctx, bad), id); !errors.Is(e, ErrInvalid) {
			t.Fatal("ambiguous request", e)
		}
	}
	p := filepath.Join(dir, publicationName(revision))
	ok(t, os.WriteFile(p, []byte("unrecognized"), 0600))
	if e := r.Complete(WithPublication(ctx, intent), id); !errors.Is(e, ErrConflict) {
		t.Fatal("existing receipt replaced", e)
	}
	status, e := r.Status(ctx)
	ok(t, e)
	if status.Revision != revision-1 || len(status.Complete) != 0 {
		t.Fatal("ambiguous index published")
	}
	if _, err := os.Stat(filepath.Join(dir, publicationSlot)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected admission")
	}
}

func TestPublicationAuditAdmissionAndFinalCapacity(t *testing.T) {
	for _, stage := range []string{"admission", "receipt", "idle"} {
		t.Run(stage, func(t *testing.T) {
			r, _, id, intent, _, revision := stagedPublication(t, true)
			ctx := WithPublication(t.Context(), intent)
			denied := false
			r.Admit = func(name string, size int) (func(bool) error, error) {
				if (name == publicationSlot && (stage == "admission" && size > len(publicationIdle) || stage == "idle" && size == len(publicationIdle))) || name == publicationName(revision) && stage == "receipt" {
					denied = true
					return nil, statefile.ErrCapacity
				}
				return func(bool) error { return nil }, nil
			}
			if err := r.Complete(ctx, id); !denied || !errors.Is(err, statefile.ErrCapacity) {
				t.Fatal("missing admission failure", err)
			}
			s, e := r.Status(t.Context())
			ok(t, e)
			if s.LatestComplete != "" {
				t.Fatal("metadata capacity refusal advanced the index")
			}
			if _, e = r.Publication(t.Context(), revision); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("unconfirmed receipt", e)
			}
			r.Admit = nil
			ok(t, r.Complete(ctx, id))
			replay, e := r.Publication(t.Context(), revision)
			ok(t, e)
			if replay.Result != "PUBLISHED" {
				t.Fatal("a pre-commit capacity refusal must not report reconciliation", replay.Result)
			}
		})
	}
}

func TestPublicationAuditSettlesBeforeIndependentMutation(t *testing.T) {
	r, dir, id, intent, _, revision := stagedPublication(t, true)
	ctx := t.Context()
	interrupted := errors.New("after saved index")
	r.Fault = func(point string) error {
		if point == "publication-index-durable" {
			return interrupted
		}
		return nil
	}
	if e := r.Complete(WithPublication(ctx, intent), id); !errors.Is(e, interrupted) {
		t.Fatal("lost interruption", e)
	}
	r.Fault = nil
	path := filepath.Join(dir, publicationSlot)
	raw, e := os.ReadFile(path)
	ok(t, e)
	ok(t, os.WriteFile(path, append(bytes.Clone(raw), '\n'), 0600))
	pin := Hash([]byte("another operation"))
	if e = r.Pin(ctx, pin, id, "restore"); e == nil {
		t.Fatal("index changed while attribution is ambiguous")
	}
	s, e := r.Status(ctx)
	ok(t, e)
	if s.Revision != revision || len(s.Pins) != 0 {
		t.Fatal("pin committed without settling publication")
	}
	if _, e = r.Publication(ctx, revision); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("false audit completion")
	}
	ok(t, os.WriteFile(path, raw, 0600))
	ok(t, r.Pin(ctx, pin, id, "restore"))
	rec, e := r.Publication(ctx, revision)
	ok(t, e)
	if rec.Result != "RECONCILED" || rec.PublicationIntent != intent {
		t.Fatal("pin took credit for peer publication")
	}
}

func TestPublicationAuditDoesNotBackfillExistingGenerations(t *testing.T) {
	r, dir, id, intent, _, revision := stagedPublication(t, false)
	ctx := context.Background()
	ok(t, r.Complete(ctx, id))
	ok(t, r.Complete(WithPublication(ctx, intent), id))
	if _, err := r.Publication(ctx, revision); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("already complete generation attributed to new peer")
	}
	if _, err := os.Stat(filepath.Join(dir, publicationSlot)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created an unnecessary journal")
	}
	ok(t, r.VerifyComplete(ctx, id))
}
