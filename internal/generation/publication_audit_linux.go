package generation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"syscall"
	"time"
)

// This journal is local. It does not change catalog, index or wire encodings.
// A window's earliest read and a successful publication are different events.
const PublicationFormat = "outpost-publication-1"
const publicationSlot = "publication-pending.json"
const publicationIdle = `{"format":"outpost-publication-slot-1","pending":false}`
const maxPublication = 4096

// PublicationJournalWrites bounds concurrent metadata space for an admission,
// a final receipt, and the atomic replacement of the pending slot.
func PublicationJournalWrites() [3]int {
	return [3]int{maxPublication, maxPublication, len(publicationIdle)}
}

type PublicationIntent struct {
	Actor     string `json:"actor"`
	Peer      string `json:"peer"`
	Target    string `json:"target"`
	Operation string `json:"operationId"`
	Reason    string `json:"reason"`
}

type publicationKey struct{}

type publicationAction struct {
	intent PublicationIntent
	check  func(context.Context, int) error
}

// WithPublication is used after authentication and authorization. The actor
// originates the request, while the target owns the index and its journal.
func WithPublication(ctx context.Context, intent PublicationIntent) context.Context {
	return context.WithValue(ctx, publicationKey{}, publicationAction{intent: intent})
}

// WithIngressPublication additionally rechecks the remaining metadata peak
// before recording a new admission. check runs under the replica lock with the
// size of the new index, so it must not call back into the replica.
func WithIngressPublication(ctx context.Context, intent PublicationIntent, check func(context.Context, int) error) context.Context {
	return context.WithValue(ctx, publicationKey{}, publicationAction{intent: intent, check: check})
}

func (p PublicationIntent) valid() bool {
	if !validID(p.Peer) || !validID(p.Target) || p.Peer == p.Target || !validID(p.Operation) {
		return false
	}
	switch p.Reason {
	case "PEER_PUSH", "SOURCE_INGRESS":
		return p.Actor == p.Peer
	case "PEER_PULL", "HOLDER_INGRESS":
		return p.Actor == p.Target
	}
	return false
}

type PublicationRecord struct {
	Format string `json:"format"`
	PublicationIntent
	Domain        string `json:"domain"`
	Repository    string `json:"repository"`
	Epoch         uint64 `json:"epoch"`
	Generation    string `json:"generation"`
	Sequence      uint64 `json:"sequence"`
	Revision      uint64 `json:"revision"`
	Before        string `json:"previousIndex"`
	After         string `json:"publishedIndex"`
	AdmittedUnix  int64  `json:"admittedUnix"`
	ConfirmedUnix int64  `json:"confirmedUnix,omitempty"`
	Result        string `json:"result"`
	Checksum      string `json:"checksum"`
	Signature     []byte `json:"signature,omitempty"`
}

func publicationName(revision uint64) string {
	return "publication-" + strconv.FormatUint(revision, 10) + ".json"
}

func (v PublicationRecord) message() []byte {
	v.Checksum = ""
	v.Signature = nil
	raw, _ := json.Marshal(v)
	return append([]byte(PublicationFormat+"\x00"), raw...)
}

func (r *Replica) validPublication(v PublicationRecord) bool {
	if v.Format != PublicationFormat || !v.PublicationIntent.valid() || v.Domain != r.trust.Domain || v.Repository != r.trust.Repository ||
		v.Epoch != r.trust.Epoch || !validID(v.Generation) || v.Sequence == 0 || v.Revision == 0 || v.AdmittedUnix < 1 ||
		!validID(v.Before) || !validID(v.After) || v.After == v.Before {
		return false
	}
	message := v.message()
	if v.Checksum != Hash(message) {
		return false
	}
	if r.indexNode != "" {
		if r.indexNode != v.Target || len(r.indexKey) != ed25519.PrivateKeySize || !ed25519.Verify(r.indexKey.Public().(ed25519.PublicKey), message, v.Signature) {
			return false
		}
	} else if len(v.Signature) != 0 {
		return false
	}
	switch v.Result {
	case "ADMITTED":
		return v.ConfirmedUnix == 0
	case "PUBLISHED", "RECONCILED":
		return v.ConfirmedUnix >= v.AdmittedUnix
	}
	return false
}

func (r *Replica) parsePublication(raw []byte) (PublicationRecord, error) {
	var v PublicationRecord
	if canonical(raw, &v, maxPublication) != nil || !r.validPublication(v) {
		return PublicationRecord{}, ErrInvalid
	}
	return v, nil
}

func (r *Replica) writePublication(file string, v PublicationRecord) error {
	return r.writePublicationHeld(file, v, nil)
}

func (r *Replica) writePublicationHeld(file string, v PublicationRecord, held publicationHold) error {
	msg := v.message()
	v.Checksum = Hash(msg)
	if r.indexNode != "" && len(r.indexKey) == ed25519.PrivateKeySize {
		v.Signature = ed25519.Sign(r.indexKey, msg)
	}
	if !r.validPublication(v) {
		return ErrInvalid
	}
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > maxPublication {
		return ErrInvalid
	}
	if e = held.write(r, file, raw); e != nil {
		return e
	}
	saved, e := read(r.root, file, maxPublication)
	if e != nil {
		return e
	}
	if string(raw) != string(saved) {
		return ErrInvalid
	}
	return nil
}

// Publication returns final records only. Reading cannot resolve admissions or
// turn a newly observed generation into a historical publication.
func (r *Replica) Publication(ctx context.Context, revision uint64) (PublicationRecord, error) {
	var out PublicationRecord
	err := r.withLock(ctx, os.O_RDONLY, syscall.LOCK_SH, func() error {
		s, err := r.load()
		if err != nil {
			return err
		}
		out, err = r.recordedPublication(s, revision)
		return err
	})
	return out, err
}

func ReadRecordedPublicationAt(ctx context.Context, root *os.Root, path string, trust Trust, key ed25519.PrivateKey, revision uint64) (PublicationRecord, error) {
	var out PublicationRecord
	err := withRecordedIndex(ctx, root, path, trust, key, func(r *Replica, s state) error {
		var err error
		out, err = r.recordedPublication(s, revision)
		return err
	})
	return out, err
}

func (r *Replica) recordedPublication(s state, revision uint64) (PublicationRecord, error) {
	if revision == 0 {
		return PublicationRecord{}, ErrInvalid
	}
	if revision > s.Revision {
		return PublicationRecord{}, os.ErrNotExist
	}
	raw, e := read(r.root, publicationName(revision), maxPublication)
	if e != nil {
		return PublicationRecord{}, e
	}
	v, e := r.parsePublication(raw)
	if e != nil || v.Revision != revision || v.Result == "ADMITTED" {
		return PublicationRecord{}, ErrInvalid
	}
	return v, nil
}

func (r *Replica) savePublication(ctx context.Context, s state, id string) (result error) {
	observed := func() {
		if r.OnPublished != nil {
			r.OnPublished(id, s.Generations[id].Sequence)
		}
	}
	action, ok := ctx.Value(publicationKey{}).(publicationAction)
	intent := action.intent
	if !ok {
		if err := r.save(s); err != nil {
			return err
		}
		observed()
		return nil
	}
	if !intent.valid() || r.indexNode != "" && r.indexNode != intent.Target {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := r.root.Lstat(publicationName(s.Revision)); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return ErrConflict
	}
	before, err := read(r.root, "state.json", MaxState)
	if err != nil {
		return err
	}
	after, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if action.check != nil {
		if err = action.check(ctx, len(after)); err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
	}
	rec := PublicationRecord{Format: PublicationFormat, PublicationIntent: intent, Domain: s.Trust.Domain, Repository: s.Trust.Repository,
		Epoch: s.Trust.Epoch, Generation: id, Sequence: s.Generations[id].Sequence, Revision: s.Revision, Before: Hash(before), After: Hash(after),
		AdmittedUnix: time.Now().Unix(), Result: "ADMITTED"}
	if err = r.writePublication(publicationSlot, rec); err != nil {
		return err
	}
	if err = r.point("publication-admitted"); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	held := make(publicationHold)
	defer held.release(&result)
	if err = held.reserve(r, s.Revision, true); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = r.commitIndex(s); err != nil {
		return err
	}
	// Report the actual local commit even when the subsequent receipt
	// fails. Reconciliation must never invent a later publication time.
	observed()
	if err = r.point("publication-index-durable"); err != nil {
		return err
	}
	return r.finishPublicationHeld("PUBLISHED", held)
}

// Under the same exclusive lock, settle an interrupted operation before the
// next index replacement. A matching predecessor cannot prove publication.
// With a different index, require explicit diagnosis; never adopt a later
// observer's actor, read time, or operation as proof of the earlier change.
func (r *Replica) finishPublication(result string) error {
	return r.finishPublicationHeld(result, nil)
}

type publicationRecovery struct {
	admission    PublicationRecord
	writeReceipt bool
	syncReceipt  bool
}

// Inspect the pending slot and the matching index under the replica lock.
// Estimation uses this same decision without syncing or replacing either file.
func (r *Replica) pendingPublication(current *state) (*publicationRecovery, error) {
	raw, err := read(r.root, publicationSlot, maxPublication)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if string(raw) == publicationIdle {
		return nil, nil
	}
	rec, err := r.parsePublication(raw)
	if err != nil || rec.Result != "ADMITTED" {
		return nil, ErrInvalid
	}
	if current == nil {
		s, e := r.load()
		if e != nil {
			return nil, e
		}
		current = &s
	}
	index, err := json.Marshal(current)
	if err != nil {
		return nil, err
	}
	saved, readErr := read(r.root, publicationName(rec.Revision), maxPublication)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	recovery := &publicationRecovery{admission: rec}
	switch Hash(index) {
	case rec.Before:
		if current.Revision+1 != rec.Revision || readErr == nil {
			return nil, ErrConflict
		}
	case rec.After:
		item := current.Generations[rec.Generation]
		if current.Revision != rec.Revision || !item.Complete || item.Damaged || item.Sequence != rec.Sequence {
			return nil, ErrConflict
		}
		if readErr == nil {
			// A previous attempt may already have written the final receipt.
			old, e := r.parsePublication(saved)
			if e != nil || old.Result == "ADMITTED" {
				return nil, ErrConflict
			}
			old.Result = "ADMITTED"
			old.ConfirmedUnix = 0
			if Hash(old.message()) != rec.Checksum {
				return nil, ErrConflict
			}
			recovery.syncReceipt = true
		} else {
			recovery.writeReceipt = true
		}
	default:
		return nil, ErrConflict
	}
	return recovery, nil
}

func (r *Replica) finishPublicationHeld(result string, held publicationHold) error {
	recovery, err := r.pendingPublication(nil)
	if err != nil || recovery == nil {
		return err
	}
	if recovery.syncReceipt {
		if err = syncDir(r.root, "."); err != nil {
			return err
		}
	}
	if recovery.writeReceipt {
		rec := recovery.admission
		rec.Result = result
		rec.ConfirmedUnix = time.Now().Unix()
		if err = r.writePublicationHeld(publicationName(rec.Revision), rec, held); err != nil {
			return err
		}
		if err = r.point("publication-receipt-durable"); err != nil {
			return err
		}
	}
	// Keeping a small idle slot makes both growth and replacement visible to
	// the same volume/budget admission used by the index and all other writes.
	return held.write(r, publicationSlot, []byte(publicationIdle))
}
