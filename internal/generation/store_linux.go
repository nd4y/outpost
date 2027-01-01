package generation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/nd4y/outpost/internal/localfs"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/nd4y/outpost/internal/statefile"
)

type entry struct {
	Sequence    uint64 `json:"sequence"`
	Bytes       int    `json:"bytes"`
	Complete    bool   `json:"complete"`
	Damaged     bool   `json:"damaged,omitempty"`
	RepairToken string `json:"repairToken,omitempty"`
}
type Pin struct {
	Generation string `json:"generation"`
	Kind       string `json:"kind"`
}

type state struct {
	Format               string                                `json:"format"`
	Trust                Trust                                 `json:"trust"`
	Revision             uint64                                `json:"revision"`
	HighestSequence      uint64                                `json:"highestSequence"`
	HighestID            string                                `json:"highestId"`
	LegacyHead           *retiredCatalog                       `json:"legacyHead,omitempty"`
	Conflict             *CatalogConflict                      `json:"conflict,omitempty"`
	Latest               string                                `json:"latestComplete"`
	Generations          map[string]entry                      `json:"generations"`
	Pins                 map[string]Pin                        `json:"pins"`
	RetentionProtections map[string]retentionProtectionRecord  `json:"retentionProtections,omitempty"`
	RetentionClosures    map[string]RetentionProtectionReceipt `json:"retentionClosures,omitempty"`
	Receipts             map[string]string                     `json:"maintenanceReceipts"`
	GC                   map[string]gcRecord                   `json:"gc,omitempty"`
	Damage               map[string]DamageRecord               `json:"damage,omitempty"`
	Repairs              map[string]RepairRecord               `json:"repairs,omitempty"`
	CatalogDamage        map[string]DamageRecord               `json:"catalogDamage,omitempty"`
	CatalogRepairs       map[string]RepairRecord               `json:"catalogRepairs,omitempty"`
	IndexNode            string                                `json:"indexNode,omitempty"`
}
type Status struct {
	Conflict        *CatalogConflict `json:"conflict,omitempty"`
	Revision        uint64           `json:"revision"`
	HighestSequence uint64           `json:"highestSequence"`
	LatestComplete  string           `json:"latestKnownComplete"`
	Complete        []string         `json:"complete"`
	Receiving       []string         `json:"receiving"`
	Corrupt         []string         `json:"corrupt,omitempty"`
	Pins            map[string]Pin   `json:"pins"`
}
type Replica struct {
	root      *os.Root
	trust     Trust
	indexKey  ed25519.PrivateKey
	indexNode string
	// OnPublished observes a successfully saved transition to COMPLETE.
	// It runs under the replica lock and must not block or reenter the replica.
	OnPublished func(generationID string, sequence uint64)
	// Fault is a development-test hook; production callers leave it nil.
	Fault             func(string) error
	Admit             statefile.Admission
	pendingCatalogs   map[string]bool
	pendingMu         sync.Mutex
	verificationOwner *byte // Opaque per-open identity, guarded by verificationCache.
}

// Open requires an existing directory on an independently admitted filesystem.
// First enrollment is explicit and requires an empty directory. It does not
// implement volume/sentinel admission or an epoch transition procedure.
func Open(dir string, t Trust, initialize bool) (*Replica, error) {
	return OpenAt(nil, dir, t, initialize)
}
func OpenAt(parent *os.Root, dir string, t Trust, initialize bool) (*Replica, error) {
	return openAt(parent, dir, t, initialize, nil)
}

// OpenWorkerAt supplies the enrolled node identity for a replica with an
// optional signed index copy. Ordinary immutable recovery needs no node key.
func OpenWorkerAt(parent *os.Root, dir string, t Trust, initialize bool, key ed25519.PrivateKey) (*Replica, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrInvalid
	}
	return openAt(parent, dir, t, initialize, key)
}

func openAt(parent *os.Root, dir string, t Trust, initialize bool, key ed25519.PrivateKey) (*Replica, error) {
	if !t.valid() {
		return nil, ErrInvalid
	}
	t.Writer = append([]byte(nil), t.Writer...)
	t.Maintenance = append([]byte(nil), t.Maintenance...)
	r, err := localfs.Directory(parent, dir, false)
	if err != nil {
		return nil, err
	}
	p := &Replica{root: r, trust: t, verificationOwner: new(byte)}
	if len(key) != 0 {
		p.setIndexKey(key)
	}
	if initialize {
		f, e := r.Open(".")
		if e != nil {
			r.Close()
			return nil, e
		}
		entries, e := f.ReadDir(1)
		f.Close()
		if len(entries) != 0 || e != io.EOF {
			r.Close()
			return nil, ErrInvalid
		}
		for _, name := range []string{"objects", ".txn", "catalogs"} {
			if e = r.Mkdir(name, 0700); e != nil {
				r.Close()
				return nil, e
			}
		}
		s := state{Format: StateFormat, Trust: t, Generations: map[string]entry{}, Pins: map[string]Pin{}, Receipts: map[string]string{}}
		if e = p.save(s); e != nil {
			r.Close()
			return nil, e
		}
	}
	if err = p.locked(context.Background(), func(s *state) error {
		// Diagnose without writing before the caller installs quota/volume
		// admission. The first operation durably fences only unreadable roots.
		for id, item := range s.Generations {
			if _, _, e := p.catalogEntry(id, item, true); e != nil {
				if errors.Is(e, ErrUpgradeRequired) {
					return e
				}
				if p.pendingCatalogs == nil {
					p.pendingCatalogs = map[string]bool{}
				}
				p.pendingCatalogs[id] = true
			}
		}
		return nil
	}); err != nil {
		r.Close()
		return nil, err
	}
	return p, nil
}
func (r *Replica) Close() error {
	verificationCache.Lock()
	if saved := verificationCache.saved; saved != nil && saved.owner == r.verificationOwner {
		verificationCache.saved = nil
	}
	r.verificationOwner = nil
	verificationCache.Unlock()
	return r.root.Close()
}
func (r *Replica) point(name string) error {
	if r.Fault != nil {
		return r.Fault(name)
	}
	return nil
}
func syncDir(root *os.Root, name string) error {
	f, e := root.Open(name)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func read(root *os.Root, name string, limit int) ([]byte, error) {
	f, e := localfs.OpenFile(root, name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > int64(limit) {
		return nil, ErrInvalid
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil {
		return nil, e
	}
	if len(b) > limit || int64(len(b)) != i.Size() {
		return nil, ErrInvalid
	}
	return b, nil
}
func randomID() (string, error) {
	var b [16]byte
	_, e := rand.Read(b[:])
	return hex.EncodeToString(b[:]), e
}
func atomic(root *os.Root, name string, b []byte) error {
	id, e := randomID()
	if e != nil {
		return e
	}
	temp := ".txn/" + id
	f, e := localfs.OpenFile(root, temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer root.Remove(temp)
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = root.Rename(temp, name); e != nil {
		return e
	}
	return syncDir(root, filepath.Dir(name))
}
func (r *Replica) write(name string, b []byte) error {
	return statefile.Guard(r.Admit, name, len(b), func() error { return atomic(r.root, name, b) })
}
func (r *Replica) save(s state) error {
	if e := r.finishPublication("RECONCILED"); e != nil {
		return e
	}
	return r.commitIndex(s)
}

func (r *Replica) commitIndex(s state) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if len(b) > MaxState {
		return statefile.ErrCapacity
	}
	if s.IndexNode != "" {
		if e = r.writeIndexCopy(s.IndexNode, b); e != nil {
			return e
		}
	}
	if e = r.write("state.json", b); e != nil {
		return e
	}
	return r.point("state-durable")
}
func (r *Replica) load() (state, error) {
	var s state
	b, e := read(r.root, "state.json", MaxState)
	if e != nil {
		if _, err := r.root.Lstat(indexCopyName); err == nil {
			return s, errors.Join(ErrIndexRecovery, e)
		}
		return s, e
	}
	s, e = r.decodeIndex(b)
	if e != nil {
		return s, e
	}
	if s.IndexNode == "" {
		for _, name := range []string{indexCopyName, indexAnchorName} {
			if _, e = r.root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
				return s, ErrIndexRecovery
			}
		}
		return s, nil
	}
	copy, _, e := r.readIndexCopy()
	if e != nil || !bytes.Equal(copy.Index, b) {
		return s, errors.Join(ErrIndexRecovery, e)
	}
	anchor, e := read(r.root, indexAnchorName, 64)
	if e != nil || string(anchor) != Hash(b) {
		return s, errors.Join(ErrIndexRecovery, e)
	}
	return s, nil
}

func (r *Replica) decodeIndex(b []byte) (state, error) {
	var s state
	var header struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(b, &header) == nil && header.Format == Format {
		return s, ErrMigrationRequired
	}
	if e := canonical(b, &s, MaxState); e != nil {
		return s, e
	}
	return r.validateState(s)
}
func (r *Replica) validateState(s state) (state, error) {
	t, _ := json.Marshal(r.trust)
	u, _ := json.Marshal(s.Trust)
	if (s.Format != StateFormat && s.Format != MaintenanceStateFormat && !integrityState(s.Format)) || !bytes.Equal(t, u) || s.Generations == nil || s.Pins == nil || s.Receipts == nil || len(s.Generations) > MaxGenerations || len(s.Pins) > MaxPins || len(s.Receipts) > MaxPins || s.Revision == ^uint64(0) || s.IndexNode != "" && !validID(s.IndexNode) {
		return s, ErrInvalid
	}
	if s.Format == StateFormat && s.GC != nil || s.Format == MaintenanceStateFormat && len(s.GC) == 0 || len(s.GC) > len(s.Receipts) {
		return s, ErrInvalid
	}
	for op, record := range s.GC {
		if !validID(record.Plan) || !validID(s.Receipts[op]) || record.Result != nil && !record.Result.valid(op, s.Receipts[op]) {
			return s, ErrInvalid
		}
	}
	for id, digest := range s.Receipts {
		if !validID(id) || !validID(digest) {
			return s, ErrInvalid
		}
	}
	if len(s.Damage) > MaxObjects || !integrityState(s.Format) && len(s.Damage) > 0 {
		return s, ErrInvalid
	}
	for id, damage := range s.Damage {
		if id != damage.Object.ID || !validID(id) || damage.Object.Bytes < 1 || damage.Object.Bytes > MaxObject || damage.DetectedUnix < 1 || damage.Repair != "" && (!validID(damage.Repair) || s.Repairs[damage.Repair].Object != damage.Object || s.Repairs[damage.Repair].CompletedUnix != 0) {
			return s, ErrInvalid
		}
	}
	if len(s.Repairs)+len(s.CatalogRepairs) > MaxPins || !integrityState(s.Format) && len(s.Repairs) > 0 {
		return s, ErrInvalid
	}
	for id, repair := range s.Repairs {
		if !validID(id) || !repair.valid() || repair.CompletedUnix == 0 && s.Damage[repair.Object.ID].Repair != id {
			return s, ErrInvalid
		}
	}
	if e := validateCatalogDamage(s); e != nil {
		return s, e
	}
	if (s.HighestSequence == 0) != (s.HighestID == "") || (s.HighestID != "" && !validID(s.HighestID)) {
		return s, ErrInvalid
	}
	sequences := map[uint64]string{}
	latestSequence := uint64(0)
	latestID := ""
	for id, item := range s.Generations {
		if (item.Damaged || item.RepairToken != "") && !integrityState(s.Format) || item.Damaged && !validID(item.RepairToken) || item.RepairToken != "" && !validID(item.RepairToken) {
			return s, ErrInvalid
		}
		if !validID(id) || item.Sequence == 0 || item.Sequence > s.HighestSequence || item.Bytes < 1 || item.Bytes > MaxCatalog {
			return s, ErrInvalid
		}
		if old, ok := sequences[item.Sequence]; ok && old != id {
			return s, ErrConflict
		}
		sequences[item.Sequence] = id
		if (item.Sequence == s.HighestSequence) != (id == s.HighestID) {
			return s, ErrConflict
		}
		if item.Complete && !item.Damaged && item.Sequence > latestSequence {
			latestSequence = item.Sequence
			latestID = id
		}
	}
	if err := s.validateBranchHistory(sequences); err != nil {
		return s, err
	}
	if s.Latest != latestID {
		return s, ErrInvalid
	}
	for id, pin := range s.Pins {
		if !validID(id) || !pinKind(pin.Kind) {
			return s, ErrInvalid
		}
		if item, ok := s.Generations[pin.Generation]; !ok || !item.Complete {
			return s, ErrInvalid
		}
	}
	if e := r.validateRetentionProtections(s); e != nil {
		return s, e
	}
	return s, nil
}
func pinKind(k string) bool {
	return k == "generation" || k == "kit" || k == "restore" || k == retentionPinKind
}
func (r *Replica) locked(ctx context.Context, fn func(*state) error) error {
	return r.exclusive(ctx, func() error {
		s, e := r.load()
		if e != nil {
			return e
		}
		if e := r.applyCatalogDiagnosis(ctx, &s); e != nil {
			return e
		}
		return fn(&s)
	})
}
func (r *Replica) exclusive(ctx context.Context, fn func() error) error {
	return r.withLock(ctx, os.O_CREATE|os.O_RDWR, syscall.LOCK_EX, fn)
}

func (r *Replica) withLock(ctx context.Context, openFlags, lockMode int, fn func() error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	f, e := localfs.OpenFile(r.root, ".lock", openFlags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() {
		return ErrInvalid
	}
	for {
		e = syscall.Flock(int(f.Fd()), lockMode|syscall.LOCK_NB)
		if e == nil {
			break
		}
		if e != syscall.EWOULDBLOCK && e != syscall.EAGAIN {
			return e
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}
func (r *Replica) object(ref Object) ([]byte, error) {
	b, e := read(r.root, "objects/"+ref.ID, MaxObject)
	if e != nil {
		return nil, e
	}
	if len(b) != ref.Bytes || Hash(b) != ref.ID {
		return nil, ErrIncomplete
	}
	return b, nil
}
func (r *Replica) get(s *state, id string, fresh bool) (Catalog, map[string]Object, error) {
	return r.getWithInput(s, id, fresh, nil)
}

func (r *Replica) getWithInput(s *state, id string, fresh bool, input *receiveCatalog) (Catalog, map[string]Object, error) {
	item, ok := s.Generations[id]
	if !ok {
		return Catalog{}, nil, ErrInvalid
	}
	c, refs, e := r.catalogEntryWithInput(id, item, fresh, input)
	if e != nil {
		return c, nil, r.catalogReadFailure(s, id, e)
	}
	return c, refs, nil
}
func (r *Replica) Begin(ctx context.Context, raw []byte) (string, error) {
	c, e := VerifyCatalog(raw, r.trust)
	if e != nil {
		return "", e
	}
	return r.beginCatalog(ctx, raw, c, nil)
}

func (r *Replica) beginCatalog(ctx context.Context, raw []byte, c Catalog, input *receiveCatalog) (string, error) {
	id := Hash(raw)
	e := r.locked(ctx, func(s *state) error {
		if err := r.checkCatalogBranch(s, id, c.Sequence); err != nil {
			return err
		}
		if _, ok := s.Generations[id]; ok {
			_, _, e := r.getWithInput(s, id, true, input)
			return e
		}
		if c.Sequence <= s.HighestSequence {
			return ErrRollback
		}
		if len(s.Generations) >= MaxGenerations {
			return statefile.ErrCapacity
		}
		if err := s.preserveRetiredHead(); err != nil {
			return err
		}
		if e := r.putCatalog(id, raw); e != nil {
			return e
		}
		s.Generations[id] = entry{Sequence: c.Sequence, Bytes: len(raw)}
		s.HighestID = id
		s.HighestSequence = c.Sequence
		s.Revision++
		return r.save(*s)
	})
	return id, e
}
func (r *Replica) Put(ctx context.Context, generation, id string, b []byte) error {
	_, err := r.PutWithPresence(ctx, generation, id, b)
	return err
}

// PutWithPresence reports whether the accepted object already existed with the
// same length and hash when checked under the replica lock.
func (r *Replica) PutWithPresence(ctx context.Context, generation, id string, b []byte) (bool, error) {
	if len(b) > MaxObject || !validID(id) || Hash(b) != id {
		return false, ErrInvalid
	}
	alreadyPresent := false
	err := r.locked(ctx, func(s *state) error {
		if s.blocksPublication(generation) {
			return ErrConflict
		}
		_, refs, e := r.get(s, generation, false)
		if e != nil {
			return e
		}
		ref, ok := refs[id]
		if !ok || ref.Bytes != len(b) {
			return ErrInvalid
		}
		if _, e = r.object(ref); e == nil {
			alreadyPresent = true
			return nil
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if e = r.write("objects/"+id, b); e != nil {
			return e
		}
		return r.point("object-durable")
	})
	return alreadyPresent, err
}
func (r *Replica) Complete(ctx context.Context, id string) error {
	return r.locked(ctx, func(s *state) error {
		if s.blocksPublication(id) {
			return ErrConflict
		}
		c, refs, e := r.get(s, id, true)
		if e != nil {
			return e
		}
		for _, key := range sortedIDs(refs) {
			if e = ctx.Err(); e != nil {
				return e
			}
			if _, e = r.object(refs[key]); e != nil {
				if integrityFailure(e) && (!errors.Is(e, os.ErrNotExist) || s.Generations[id].Complete) {
					if mark := r.recordDamage(s, refs[key]); mark != nil {
						return mark
					}
				}
				return ErrIncomplete
			}
		}
		return r.publishComplete(ctx, s, id, c)
	})
}

// Receive may be retried after interruption. Begin durably protects the entire
// unfinished closure before any object is accepted. The fetcher has no key.
func (r *Replica) Receive(ctx context.Context, raw []byte, fetch func(Object) ([]byte, error)) (string, error) {
	return r.receive(ctx, raw, fetch, false)
}

// ReceiveRecovery materializes a signed catalog from a read-only recovery
// source. Existing objects are checked for type and size during planning.
// A same-size damaged object can therefore fail after remote reads, but no
// local object is replaced here. Complete always verifies the full closure
// under the replica lock before it can publish, even on a resumed attempt.
func (r *Replica) ReceiveRecovery(ctx context.Context, raw []byte, fetch func(Object) ([]byte, error)) (string, error) {
	return r.receive(ctx, raw, fetch, true)
}

func (r *Replica) receive(ctx context.Context, raw []byte, fetch func(Object) ([]byte, error), planByMetadata bool) (string, error) {
	if fetch == nil {
		return "", ErrInvalid
	}
	id, e := r.Begin(ctx, raw)
	if e != nil {
		return id, e
	}
	var missing []Object
	e = r.locked(ctx, func(s *state) error {
		if s.blocksPublication(id) {
			return ErrConflict
		}
		_, refs, e := r.get(s, id, false)
		if e != nil {
			return e
		}
		for _, key := range sortedIDs(refs) {
			if e = ctx.Err(); e != nil {
				return e
			}
			if planByMetadata {
				_, e = r.objectStamp(refs[key])
			} else {
				_, e = r.object(refs[key])
			}
			if errors.Is(e, os.ErrNotExist) {
				missing = append(missing, refs[key])
			} else if e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		return id, e
	}
	for _, ref := range missing {
		if e = ctx.Err(); e != nil {
			return id, e
		}
		b, e := fetch(ref)
		if e != nil {
			return id, e
		}
		if e = r.Put(ctx, id, ref.ID, b); e != nil {
			return id, e
		}
	}
	return id, r.Complete(ctx, id)
}
func (r *Replica) ReadObject(ctx context.Context, id string, ref Object) ([]byte, error) {
	var b []byte
	e := r.locked(ctx, func(s *state) error {
		_, refs, e := r.get(s, id, false)
		if e != nil {
			return e
		}
		expected, ok := refs[ref.ID]
		if !ok || expected != ref {
			return ErrInvalid
		}
		b, e = r.object(ref)
		// A receiving generation may legitimately lack this object. For a
		// published copy, fence all dependent publications under the same lock.
		if e != nil && s.Generations[id].Complete && integrityFailure(e) {
			if mark := r.recordDamage(s, ref); mark != nil {
				return errors.Join(e, mark)
			}
		}
		return e
	})
	return b, e
}
func (r *Replica) Catalog(ctx context.Context, id string) ([]byte, error) {
	var b []byte
	e := r.locked(ctx, func(s *state) error {
		item, ok := s.Generations[id]
		if !ok || !item.Complete || item.Damaged {
			return ErrIncomplete
		}
		raw, err := r.catalogRaw(id, item)
		if err != nil {
			return r.catalogReadFailure(s, id, err)
		}
		b = raw
		return err
	})
	return b, e
}
func (r *Replica) Status(ctx context.Context) (Status, error) {
	var result Status
	e := r.locked(ctx, func(s *state) error {
		result = Status{Conflict: s.Conflict, Revision: s.Revision, HighestSequence: s.HighestSequence, LatestComplete: s.Latest, Pins: s.Pins}
		for id, item := range s.Generations {
			if item.Damaged {
				result.Corrupt = append(result.Corrupt, id)
			} else if item.Complete {
				result.Complete = append(result.Complete, id)
			} else {
				result.Receiving = append(result.Receiving, id)
			}
		}
		sort.Strings(result.Complete)
		sort.Strings(result.Receiving)
		sort.Strings(result.Corrupt)
		return nil
	})
	return result, e
}
func (r *Replica) Pin(ctx context.Context, id, generation, kind string) error {
	if !validID(id) || !pinKind(kind) || kind == retentionPinKind {
		return ErrInvalid
	}
	return r.locked(ctx, func(s *state) error {
		p := Pin{generation, kind}
		if old, ok := s.Pins[id]; ok {
			if old != p {
				return ErrConflict
			}
			return nil
		}
		item, ok := s.Generations[generation]
		if !ok || !item.Complete || item.Damaged || len(s.Pins) >= MaxPins {
			return ErrInvalid
		}
		s.Pins[id] = p
		s.Revision++
		return r.save(*s)
	})
}

// ReleasePin is a local operator API, not a remotely exposed permission. It
// never deletes data; subsequent retirement still needs maintenance authority.
func (r *Replica) ReleasePin(ctx context.Context, id string) error {
	if !validID(id) {
		return ErrInvalid
	}
	return r.locked(ctx, func(s *state) error {
		pin, ok := s.Pins[id]
		if !ok {
			return nil
		}
		if pin.Kind == retentionPinKind {
			return ErrProtected
		}
		delete(s.Pins, id)
		s.Revision++
		return r.save(*s)
	})
}

// ReleaseGenerationPin releases only the named generation hold. An absent
// hold is a successful replay, including after retirement.
func (r *Replica) ReleaseGenerationPin(ctx context.Context, generation, id string) error {
	if !validID(generation) || !validID(id) {
		return ErrInvalid
	}
	return r.releaseGenerationPins(ctx, generation, id)
}

// ReleaseGenerationPins atomically removes two scoped upload pins. An absent
// pin is an idempotent replay; a pin bound to other data blocks the whole change.
func (r *Replica) ReleaseGenerationPins(ctx context.Context, generation, first, second string) error {
	if !validID(generation) || !validID(first) || !validID(second) || first == second {
		return ErrInvalid
	}
	return r.releaseGenerationPins(ctx, generation, first, second)
}

func (r *Replica) releaseGenerationPins(ctx context.Context, generation string, ids ...string) error {
	return r.locked(ctx, func(s *state) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		want := Pin{Generation: generation, Kind: "generation"}
		changed := false
		for _, id := range ids {
			if pin, ok := s.Pins[id]; ok {
				if pin != want {
					return ErrConflict
				}
				delete(s.Pins, id)
				changed = true
			}
		}
		if !changed {
			return nil
		}
		s.Revision++
		return r.save(*s)
	})
}
