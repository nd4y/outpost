package generation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/statefile"
)

const objectHashBufferSize = 64 << 10
const VerificationFormat = "outpost-generation-verification-1"
const WindowVerificationFormat = "outpost-generation-window-1"

type objectVerification struct {
	Stamp       catalogStamp `json:"stamp"`
	CheckedUnix int64        `json:"checkedUnix"`
}
type verificationState struct {
	Format      string                        `json:"format"`
	Generation  string                        `json:"generation"`
	Trust       string                        `json:"trust"`
	Window      string                        `json:"window,omitempty"`
	Objects     map[string]objectVerification `json:"objects"`
	CompletedAt int64                         `json:"completedAt,omitempty"`
}
type verificationSnapshot struct {
	state    verificationState
	stamp    catalogStamp
	newestAt int64
}

// One slot for the process. It never keeps a Replica or its signing key alive.
// A hit only avoids decoding canonical JSON. The next batch must first read
// the entire file and still validate every dependency and timestamp.
type savedVerification struct {
	owner *byte
	raw   []byte
	state verificationState
}

var verificationCache struct {
	sync.Mutex
	saved *savedVerification
}

func (r *Replica) rememberVerification(raw []byte, v verificationState) {
	if v.CompletedAt != 0 || len(v.Objects) == 0 || len(v.Objects) > 16384 || cap(raw) > 4<<20 {
		return
	}
	// raw is the private json.Marshal result. Copy the map into fresh storage
	// so neither mutations nor excess capacity from a larger map can survive.
	objects := make(map[string]objectVerification, len(v.Objects))
	for key, checked := range v.Objects {
		objects[key] = checked
	}
	v.Objects = objects
	v.Generation = strings.Clone(v.Generation)
	v.Window = strings.Clone(v.Window)

	verificationCache.Lock()
	if r.verificationOwner != nil {
		verificationCache.saved = &savedVerification{owner: r.verificationOwner, raw: raw, state: v}
	}
	verificationCache.Unlock()
}

func (r *Replica) takeVerification(raw []byte, expected verificationState) (verificationState, bool) {
	verificationCache.Lock()
	saved := verificationCache.saved
	if saved == nil || saved.owner != r.verificationOwner {
		verificationCache.Unlock()
		return verificationState{}, false
	}
	// Transfer exclusive ownership before the caller can update the map.
	verificationCache.saved = nil
	verificationCache.Unlock()

	v := saved.state
	if v.Generation != expected.Generation || v.Window != expected.Window || v.Trust != expected.Trust || v.Format != expected.Format || !bytes.Equal(saved.raw, raw) {
		return verificationState{}, false
	}
	return v, true
}

type BatchResult struct {
	Generation      string `json:"generation"`
	Complete        bool   `json:"complete"`
	VerifiedObjects int    `json:"verifiedObjects"`
	TotalObjects    int    `json:"totalObjects"`
	ReadBytes       int64  `json:"readBytes"`
	WrittenBytes    int64  `json:"writtenBytes"`
	VerifiedAt      int64  `json:"verifiedAt,omitempty"`
}

func (r *Replica) objectStamp(ref Object) (catalogStamp, error) {
	if e := r.point("verification-object-stamp"); e != nil {
		return catalogStamp{}, e
	}
	f, e := localfs.OpenFile(r.root, "objects/"+ref.ID, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return catalogStamp{}, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return catalogStamp{}, e
	}
	stamp, e := stampOf(i)
	if e != nil || stamp.Size != int64(ref.Bytes) {
		return catalogStamp{}, ErrIncomplete
	}
	return stamp, nil
}

func verifyObjectContent(ctx context.Context, source io.Reader, ref Object, buffer []byte) error {
	h := sha256.New()
	reader := io.LimitReader(objectContextReader{ctx: ctx, reader: source}, int64(ref.Bytes)+1)
	n, err := io.CopyBuffer(h, reader, buffer)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if n != int64(ref.Bytes) || hex.EncodeToString(h.Sum(nil)) != ref.ID {
		return ErrIncomplete
	}
	return nil
}

func (r *Replica) verifyObjectStamp(ctx context.Context, ref Object) (catalogStamp, error) {
	return r.verifyObjectStampBuffered(ctx, ref, make([]byte, objectHashBufferSize))
}

func (r *Replica) verifyObjectStampBuffered(ctx context.Context, ref Object, buffer []byte) (catalogStamp, error) {
	if e := ctx.Err(); e != nil {
		return catalogStamp{}, e
	}
	f, e := localfs.OpenFile(r.root, "objects/"+ref.ID, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return catalogStamp{}, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return catalogStamp{}, e
	}
	before, e := stampOf(i)
	if e != nil || before.Size != int64(ref.Bytes) {
		return catalogStamp{}, ErrIncomplete
	}
	if e = verifyObjectContent(ctx, f, ref, buffer); e != nil {
		return catalogStamp{}, e
	}
	i, e = f.Stat()
	if e != nil {
		return catalogStamp{}, e
	}
	after, e := stampOf(i)
	if e != nil || after != before {
		return catalogStamp{}, ErrIncomplete
	}
	return before, ctx.Err()
}
func verificationName(id, window string) string {
	if window == "" {
		return id
	}
	return "window-" + Hash([]byte(id+"/"+window))
}
func (r *Replica) verification(id, window string, refs map[string]Object) (verificationState, bool, error) {
	var snapshot verificationSnapshot
	return r.readVerification(id, window, refs, &snapshot)
}

// One receive batch reads verification when choosing objects and again after
// reacquiring the replica lock. Reuse the decoded state only if the exact file
// identity is unchanged. A concurrent writer or removal is read back normally.
func (r *Replica) readVerification(id, window string, refs map[string]Object, snapshot *verificationSnapshot) (verificationState, bool, error) {
	t, _ := json.Marshal(r.trust)
	v := verificationState{Format: VerificationFormat, Generation: id, Trust: Hash(t), Objects: map[string]objectVerification{}}
	if window != "" {
		v.Format = WindowVerificationFormat
		v.Window = window
	}
	f, e := localfs.OpenFile(r.root, "verification/"+verificationName(id, window), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(e, os.ErrNotExist) {
		return v, false, nil
	}
	if e != nil {
		return v, false, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return v, false, e
	}
	stamp, e := stampOf(info)
	if e != nil || stamp.Size < 1 || stamp.Size > MaxState {
		return v, false, ErrInvalid
	}
	if snapshot.stamp == stamp && snapshot.state.Generation == id && snapshot.state.Window == window {
		if snapshot.newestAt > time.Now().Unix() {
			return v, false, ErrInvalid
		}
		return snapshot.state, true, nil
	}
	if e = r.point("verification-checkpoint-read"); e != nil {
		return v, false, e
	}
	b, e := io.ReadAll(io.LimitReader(f, MaxState+1))
	if e != nil {
		return v, false, e
	}
	info, e = f.Stat()
	if e != nil {
		return v, false, e
	}
	after, e := stampOf(info)
	if e != nil || after != stamp || int64(len(b)) != stamp.Size {
		return v, false, ErrInvalid
	}
	old, cached := r.takeVerification(b, v)
	now := time.Now().Unix()
	if !cached {
		if e = r.point("verification-checkpoint-decode"); e != nil {
			return v, false, e
		}
		if canonical(b, &old, MaxState) != nil {
			return v, false, ErrInvalid
		}
	}
	if old.Format != v.Format || old.Generation != id || old.Trust != v.Trust || old.Window != window || old.Objects == nil || len(old.Objects) > len(refs) || old.CompletedAt < 0 || old.CompletedAt > now || old.CompletedAt > 0 && len(old.Objects) != len(refs) {
		return v, false, ErrInvalid
	}
	newestAt := old.CompletedAt
	for key, checked := range old.Objects {
		ref, ok := refs[key]
		if !ok || checked.Stamp.Size != int64(ref.Bytes) || checked.CheckedUnix <= 0 || checked.CheckedUnix > now || old.CompletedAt > 0 && checked.CheckedUnix > old.CompletedAt {
			return v, false, ErrInvalid
		}
		newestAt = max(newestAt, checked.CheckedUnix)
	}
	*snapshot = verificationSnapshot{state: old, stamp: stamp, newestAt: newestAt}
	return old, true, nil
}
func (r *Replica) saveVerification(v verificationState, hasCheckpoint bool) error {
	// A loaded checkpoint proves the parent was synced before its first
	// write. An existing directory alone could be left by a failed attempt.
	if !hasCheckpoint {
		if e := r.root.Mkdir("verification", 0700); e != nil && !errors.Is(e, os.ErrExist) {
			return e
		}
		if e := syncDir(r.root, "."); e != nil {
			return e
		}
		if e := r.point("verification-directory-durable"); e != nil {
			return e
		}
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if len(b) > MaxState {
		return statefile.ErrCapacity
	}
	if e = r.write("verification/"+verificationName(v.Generation, v.Window), b); e != nil {
		return e
	}
	if e = r.point("verification-batch-durable"); e != nil {
		return e
	}
	r.rememberVerification(b, v)
	return nil
}
func (r *Replica) publishComplete(ctx context.Context, s *state, id string, c Catalog) error {
	if err := r.finishPublication("RECONCILED"); err != nil {
		return err
	}
	if s.blocksPublication(id) {
		return ErrConflict
	}
	if _, bad := s.CatalogDamage[id]; bad {
		return ErrCatalogUnavailable
	}
	refs, e := closure(c)
	if e != nil {
		return e
	}
	for key := range refs {
		if _, damaged := s.Damage[key]; damaged {
			return ErrIncomplete
		}
	}
	if s.Generations[id].Complete && !s.Generations[id].Damaged {
		return nil
	}
	if e := r.point("before-complete"); e != nil {
		return e
	}
	item := s.Generations[id]
	item.Complete = true
	item.Damaged = false
	s.Generations[id] = item
	if s.Latest == "" {
		s.Latest = id
	} else {
		latest, _, e := r.get(s, s.Latest, false)
		if e != nil {
			return e
		}
		if c.Sequence > latest.Sequence {
			s.Latest = id
		}
	}
	s.Revision++
	return r.savePublication(ctx, *s, id)
}

// ReceiveBatch copies and verifies at most maxObjects/maxBytes of payload per
// call, keeping durable verification progress across request/process restarts.
// Receiving references protect every object from maintenance. Intermediate
// checkpoints retain past content reads and recheck only newly verified stamps.
// Before publication, and on completed replay, all inode/size/mtime/ctime stamps
// are checked under the replica lock. An invalidated proof is discarded durably
// before ErrIncomplete is returned. As with any multi-object scrub, this records
// a verification window, not immunity to later bit rot.
// VerifyComplete always performs a new full content scrub.
func (r *Replica) ReceiveBatch(ctx context.Context, raw []byte, maxObjects int, maxBytes int64, fetch func(Object) ([]byte, error)) (BatchResult, error) {
	var result BatchResult
	if fetch == nil || maxObjects < 1 || maxObjects > 256 || maxBytes < MaxObject || maxBytes > 256<<20 {
		return result, ErrInvalid
	}
	return r.receiveOffered(ctx, raw, maxObjects, maxBytes, fetch, nil)
}

// ReceiveIngressBatch materializes at most one staged object. A contiguous
// run of pinned parent dependencies may instead be read without any fetch.
// baseOnly is a selection hint under the replica lock. It must not perform I/O
// and never substitutes for verifying the actual ciphertext.
func (r *Replica) ReceiveIngressBatch(ctx context.Context, raw []byte, fetch func(Object) ([]byte, error), baseOnly func(Object) bool) (BatchResult, error) {
	return r.receiveIngressBatch(ctx, raw, 1, fetch, baseOnly)
}

// ReceiveOrdinaryIngressBatch keeps the ordinary HTTP limit of 256 objects
// and 8 MiB. A read-only batch of pinned parent objects may instead verify
// up to eight objects totaling at most 64 MiB. The same baseOnly contract
// as ReceiveIngressBatch applies.
func (r *Replica) ReceiveOrdinaryIngressBatch(ctx context.Context, raw []byte, fetch func(Object) ([]byte, error), baseOnly func(Object) bool) (BatchResult, error) {
	return r.receiveIngressBatch(ctx, raw, 256, fetch, baseOnly)
}

func (r *Replica) receiveIngressBatch(ctx context.Context, raw []byte, maxObjects int, fetch func(Object) ([]byte, error), baseOnly func(Object) bool) (BatchResult, error) {
	if fetch == nil || baseOnly == nil {
		return BatchResult{}, ErrInvalid
	}
	return r.receiveOffered(ctx, raw, maxObjects, MaxObject, fetch, baseOnly)
}

// Authenticate a private copy once per call. The offer can be backed by
// caller memory that changes in fetch or baseOnly. All three disk checks
// (admission, selection, commit) still check the stored bytes independently.
func (r *Replica) receiveOffered(ctx context.Context, raw []byte, maxObjects int, maxBytes int64, fetch func(Object) ([]byte, error), baseOnly func(Object) bool) (BatchResult, error) {
	if len(raw) == 0 || len(raw) > MaxCatalog {
		return BatchResult{}, ErrInvalid
	}
	in := receiveCatalog{raw: bytes.Clone(raw), trust: r.Trust()}
	var err error
	in.catalog, in.refs, err = verifyCatalogWithRefs(in.raw, in.trust)
	if err != nil {
		return BatchResult{}, err
	}
	id, err := r.beginCatalog(ctx, in.raw, in.catalog, &in)
	if err != nil {
		return BatchResult{}, err
	}
	return r.receiveBatch(ctx, id, "", maxObjects, maxBytes, fetch, false, "", batchSource{input: &in, baseOnly: baseOnly})
}

// VerifyWindow reads bounded payload of an already admitted generation. The
// caller binds window to authenticated operation/target/scope. A new window
// always starts fresh; replay preserves the oldest supporting read time.
// It neither admits history nor fetches or repairs missing/corrupt objects.
func (r *Replica) VerifyWindow(ctx context.Context, id, window string, maxObjects int, maxBytes int64) (BatchResult, error) {
	if !validID(id) || !validID(window) || maxObjects < 1 || maxObjects > 256 || maxBytes < MaxObject || maxBytes > 256<<20 {
		return BatchResult{}, ErrInvalid
	}
	return r.receiveBatch(ctx, id, window, maxObjects, maxBytes, nil, false, "", batchSource{})
}

// VerifyLocalWindow runs ordinary local verification in the same bounded durable
// batches as VerifyWindow. It may reuse a stamp-matched catalog between batches
// of this call. Restart and both completion paths always authenticate fresh bytes.
// beforeBatch rechecks the caller's admission before every batch.
func (r *Replica) VerifyLocalWindow(ctx context.Context, id, window string, maxObjects int, maxBytes int64, beforeBatch func() error) (BatchResult, error) {
	if !validID(id) || !validID(window) || maxObjects < 1 || maxObjects > 256 || maxBytes < MaxObject || maxBytes > 256<<20 || beforeBatch == nil {
		return BatchResult{}, ErrInvalid
	}
	var local localVerification
	var result BatchResult
	for batch := 0; ; batch++ {
		if e := beforeBatch(); e != nil {
			return result, e
		}
		step, e := r.receiveBatch(ctx, id, window, maxObjects, maxBytes, nil, false, "", batchSource{local: &local})
		step.ReadBytes += result.ReadBytes
		result = step
		if e != nil || step.Complete || batch >= step.TotalObjects {
			return result, e
		}
	}
}

// RepairWindow uses an already admitted catalog and an explicitly authorized
// fetcher. A unique operation window rechecks the complete closure, fetching
// only damaged/missing objects and preserving corrupt bytes before replacement.
func (r *Replica) RepairWindow(ctx context.Context, id, window string, maxObjects int, maxBytes int64, fetch func(Object) ([]byte, error)) (BatchResult, error) {
	if !validID(id) || !validID(window) || fetch == nil || maxObjects < 1 || maxObjects > 256 || maxBytes < MaxObject || maxBytes > 256<<20 {
		return BatchResult{}, ErrInvalid
	}
	return r.receiveBatch(ctx, id, window, maxObjects, maxBytes, fetch, true, "", batchSource{})
}

// RepairWindowFor binds every locked checkpoint to the same damage incarnation.
// A nil fetcher verifies already delivered objects without fetching replacements.
func (r *Replica) RepairWindowFor(ctx context.Context, id, window, token string, maxObjects int, maxBytes int64, fetch func(Object) ([]byte, error)) (BatchResult, error) {
	if !validID(id) || !validID(window) || !validID(token) || maxObjects < 1 || maxObjects > 256 || maxBytes < MaxObject || maxBytes > 256<<20 {
		return BatchResult{}, ErrInvalid
	}
	return r.receiveBatch(ctx, id, window, maxObjects, maxBytes, fetch, fetch != nil, token, batchSource{})
}
func verificationTime(v verificationState) int64 {
	oldest := v.CompletedAt
	if v.Window != "" {
		for _, checked := range v.Objects {
			oldest = min(oldest, checked.CheckedUnix)
		}
	}
	return oldest
}

// The object order belongs only to this call's immutable authenticated catalog.
type localVerification struct {
	ordered []string
	buffer  []byte
}

type batchSource struct {
	local    *localVerification
	input    *receiveCatalog
	baseOnly func(Object) bool
}

func (r *Replica) receiveBatch(ctx context.Context, id, window string, maxObjects int, maxBytes int64, fetch func(Object) ([]byte, error), repair bool, token string, source batchSource) (BatchResult, error) {
	local, baseOnly := source.local, source.baseOnly
	var result BatchResult
	result.Generation = id
	var todo []Object
	var checkpoint verificationSnapshot
	e := r.locked(ctx, func(s *state) error {
		if s.blocksPublication(id) {
			return ErrConflict
		}
		if token != "" {
			if e := checkRepair(s, id, token); e != nil {
				return e
			}
		}
		freshCatalog := local == nil || local.ordered == nil
		_, refs, e := r.getWithInput(s, id, freshCatalog, source.input)
		if e != nil {
			return e
		}
		result.TotalObjects = len(refs)
		v, _, e := r.readVerification(id, window, refs, &checkpoint)
		if e != nil {
			return e
		}
		completedCheckpoint := v.CompletedAt > 0 && len(v.Objects) == len(refs)
		if completedCheckpoint && !freshCatalog {
			if _, refs, e = r.get(s, id, true); e != nil {
				return e
			}
		}
		var ordered []string
		if local != nil {
			ordered = local.ordered
		}
		if ordered == nil {
			ordered = sortedIDs(refs)
			if local != nil {
				local.ordered = ordered
			}
		}
		var bytes int64
		readingBase := false
		for _, key := range ordered {
			if e := ctx.Err(); e != nil {
				return e
			}
			ref := refs[key]
			_, damaged := s.Damage[key]
			if checked, ok := v.Objects[key]; ok && !damaged {
				if !completedCheckpoint {
					continue
				}
				stamp, e := r.objectStamp(ref)
				if e == nil && stamp == checked.Stamp {
					continue
				}
			}
			if baseOnly != nil {
				base := baseOnly(ref)
				if len(todo) == 0 && base {
					// No fallback to materialization if a local object vanishes.
					fetch = nil
					readingBase = true
				} else if base != readingBase {
					break
				}
			}
			// Preserve the regular limit for small references. Only a
			// homogeneous parent read may use the alternative byte budget.
			next := bytes + int64(ref.Bytes)
			withinBatch := len(todo) < maxObjects && next <= maxBytes
			withinParentBatch := readingBase && len(todo) < 8 && next <= 64<<20
			if !withinBatch && !withinParentBatch {
				break
			}
			todo = append(todo, ref)
			bytes = next
		}
		if len(todo) == 0 && len(v.Objects) == len(refs) && v.CompletedAt > 0 && s.Generations[id].Complete && !s.Generations[id].Damaged {
			if err := r.finishPublication("RECONCILED"); err != nil {
				return err
			}
			result.Complete = true
			result.VerifiedObjects = len(refs)
			result.VerifiedAt = verificationTime(v)
		}
		return nil
	})
	if e != nil || result.Complete {
		return result, e
	}
	// The object reads within a batch and successive local batches are serial.
	// Keep their scratch space private to this call, including repair readback.
	var buffer []byte
	if local != nil {
		buffer = local.buffer
	}
	if len(todo) != 0 && buffer == nil {
		buffer = make([]byte, objectHashBufferSize)
		if local != nil {
			local.buffer = buffer
		}
	}
	verified := map[string]objectVerification{}
	for _, ref := range todo {
		var stamp catalogStamp
		needsRepair := false
		observed := time.Now().Unix()
		e = r.locked(ctx, func(s *state) error {
			if s.blocksPublication(id) {
				return ErrConflict
			}
			if token != "" {
				if e := checkRepair(s, id, token); e != nil {
					return e
				}
			}
			var e error
			_, refs, e := r.get(s, id, false)
			if e != nil {
				return e
			}
			if refs[ref.ID] != ref {
				return ErrInvalid
			}
			stamp, e = r.verifyObjectStampBuffered(ctx, ref, buffer)
			if integrityFailure(e) && (!errors.Is(e, os.ErrNotExist) || s.Generations[id].Complete) {
				if mark := r.recordDamage(s, ref); mark != nil {
					return mark
				}
			}
			_, damaged := s.Damage[ref.ID]
			needsRepair = repair && (damaged || integrityFailure(e))
			return e
		})
		if errors.Is(e, os.ErrNotExist) || needsRepair {
			if fetch == nil {
				return result, ErrIncomplete
			}
			b, err := fetch(ref)
			if err != nil {
				return result, err
			}
			if repair {
				err = r.repairPut(ctx, id, ref.ID, token, b)
			} else {
				err = r.Put(ctx, id, ref.ID, b)
			}
			if err != nil {
				return result, err
			}
			result.WrittenBytes += int64(len(b))
			e = r.locked(ctx, func(s *state) error {
				var err error
				stamp, err = r.verifyObjectStampBuffered(ctx, ref, buffer)
				return err
			})
		}
		if e != nil {
			return result, e
		}
		result.ReadBytes += int64(ref.Bytes)
		verified[ref.ID] = objectVerification{Stamp: stamp, CheckedUnix: observed}
	}
	e = r.locked(ctx, func(s *state) error {
		if s.blocksPublication(id) {
			return ErrConflict
		}
		if token != "" {
			if e := checkRepair(s, id, token); e != nil {
				return e
			}
		}
		c, refs, e := r.getWithInput(s, id, local == nil, source.input)
		if e != nil {
			return e
		}
		v, hasCheckpoint, e := r.readVerification(id, window, refs, &checkpoint)
		if e != nil {
			return e
		}
		savedCount, savedAt := len(v.Objects), v.CompletedAt
		for key, checked := range verified {
			v.Objects[key] = checked
		}
		// A full prefix walk per small batch is quadratic in the catalog size.
		// New reads need a race check before checkpointing; the full sweep is
		// necessary only when every dependency has supporting content evidence.
		checks := verified
		if len(v.Objects) == len(refs) {
			if local != nil {
				if c, refs, e = r.get(s, id, true); e != nil {
					return e
				}
			}
			checks = v.Objects
		}
		invalidated := false
		for key, checked := range checks {
			if e := ctx.Err(); e != nil {
				return e
			}
			ref, ok := refs[key]
			if !ok {
				return ErrInvalid
			}
			stamp, e := r.objectStamp(ref)
			if e != nil || stamp != checked.Stamp {
				delete(v.Objects, key)
				invalidated = true
			}
		}
		if len(v.Objects) == len(refs) {
			if v.CompletedAt == 0 || len(verified) > 0 {
				v.CompletedAt = time.Now().Unix()
			}
		} else {
			v.CompletedAt = 0
		}
		// A crash can leave a complete checkpoint before the index is
		// published. Keep its original proof if the stamp check changed nothing.
		if !hasCheckpoint || len(verified) != 0 || len(v.Objects) != savedCount || v.CompletedAt != savedAt {
			if e = r.saveVerification(v, hasCheckpoint); e != nil {
				return e
			}
		}
		result.VerifiedObjects = len(v.Objects)
		if invalidated {
			return ErrIncomplete
		}
		if len(v.Objects) != len(refs) {
			return nil
		}
		if e = r.publishComplete(ctx, s, id, c); e != nil {
			return e
		}
		result.Complete = true
		result.VerifiedAt = verificationTime(v)
		return nil
	})
	return result, e
}
