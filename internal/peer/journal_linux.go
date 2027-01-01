package peer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
	"github.com/nd4y/outpost/internal/localfs"
	"github.com/nd4y/outpost/internal/statefile"
)

const maxJobs = 1024
const maxJournal = 4 << 20
const CachedReceiptFormat = "outpost-peer-readback-2"

type Binding struct {
	Operation  string `json:"operationId"`
	Kind       string `json:"kind"`
	Domain     string `json:"domain"`
	Repository string `json:"repository"`
	Epoch      uint64 `json:"epoch"`
	Generation string `json:"generation"`
	Peer       string `json:"peer"`
	Executor   string `json:"executor"`
	Expected   string `json:"expectedResultDigest"`
	Repair     string `json:"repair,omitempty"`
}
type Counters struct {
	ObjectBytesSubmitted int64 `json:"objectBytesSubmitted"`
	ObjectBytesReceived  int64 `json:"objectBytesReceived"`
	ReadbackBytes        int64 `json:"readbackBytes"`
}
type Receipt struct {
	Format        string `json:"format"`
	Target        string `json:"target"`
	Generation    string `json:"generation"`
	CatalogDigest string `json:"catalogDigest"`
	Operation     string `json:"operationId"`
	Verification  string `json:"verification"`
	ObservedUnix  int64  `json:"observedUnix"`
}
type Job struct {
	Binding     Binding  `json:"binding"`
	Attempt     uint64   `json:"attempt"`
	Phase       string   `json:"phase"`
	UpdatedUnix int64    `json:"updatedUnix"`
	LastReceipt *Receipt `json:"lastReceipt,omitempty"`
	Counters    Counters `json:"lastAttemptCounters"`
}
type journalState struct {
	Format      string           `json:"format"`
	Self        string           `json:"self"`
	Domain      string           `json:"domain"`
	Repository  string           `json:"repository"`
	Epoch       uint64           `json:"epoch"`
	Jobs        map[string]Job   `json:"jobs"`
	Pages       []journalPageRef `json:"pages,omitempty"`
	IndexDigest string           `json:"indexDigest,omitempty"`
	selected    int
}
type Journal struct {
	root     *os.Root
	identity journalState
	Admit    statefile.Admission
	// A batch reserves the two possible pages and the index as a unit.
	// CheckWrite rechecks the worker fence before each file replacement.
	AdmitBatch func(context.Context, []diskbudget.Write) (func(int, bool) error, error)
	CheckWrite func(context.Context) error
}

func decode(raw []byte, v any, limit int) error {
	if len(raw) == 0 || len(raw) > limit {
		return ErrProtocol
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return ErrProtocol
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return ErrProtocol
	}
	return nil
}
func regularRead(root *os.Root, name string, limit int) ([]byte, error) {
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
		return nil, ErrProtocol
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) != i.Size() || len(b) > limit {
		return nil, ErrProtocol
	}
	return b, nil
}
func syncRoot(root *os.Root) error {
	f, e := root.Open(".")
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func (j *Journal) save(s journalState) error {
	return j.commit(context.Background(), s)
}
func (j *Journal) commit(ctx context.Context, s journalState) error {
	if len(s.Pages) > 0 || len(s.Jobs) > maxJobs {
		return j.savePaged(ctx, s)
	}
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	return j.writeRecord(ctx, "jobs.json", b)
}
func (j *Journal) writeRecord(ctx context.Context, name string, b []byte) error {
	if len(b) == 0 || len(b) > maxJournal {
		return ErrProtocol
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return statefile.Guard(j.Admit, name, len(b), func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return j.writeState(ctx, name, b)
	})
}
func (j *Journal) writeState(ctx context.Context, name string, b []byte) error {
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return e
	}
	temp := ".pending-" + hex.EncodeToString(nonce[:])
	f, e := localfs.OpenFile(j.root, temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer j.root.Remove(temp)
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
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = j.root.Rename(temp, name); e != nil {
		return e
	}
	return syncRoot(j.root)
}
func (j *Journal) binding(b Binding) bool {
	if b.Repair != "" && !validID(b.Repair) {
		return false
	}
	kind := b.Kind == "push" || b.Kind == "pull" || b.Kind == "receive" || b.Kind == "serve" || b.Kind == "recover" && b.Repair == ""
	return kind && validID(b.Operation) && validID(b.Generation) && validID(b.Peer) && b.Peer != b.Executor && b.Expected == b.Generation && b.Domain == j.identity.Domain && b.Repository == j.identity.Repository && b.Epoch == j.identity.Epoch && b.Executor == j.identity.Self
}
func jobKey(b Binding) string {
	return generation.Hash([]byte(b.Executor + "/" + b.Peer + "/" + b.Operation))
}
func phase(s string) bool {
	return s == "PENDING" || s == "TRANSFERRING" || s == "VERIFYING" || s == "COMPLETE" || s == "RETRYABLE" || s == "RELEASED"
}
func (j *Journal) load() (journalState, error) {
	var s journalState
	b, e := regularRead(j.root, "jobs.json", maxJournal)
	if e != nil {
		return s, e
	}
	if e = decode(b, &s, maxJournal); e != nil {
		return s, e
	}
	canonical, e := json.Marshal(s)
	if e != nil || !bytes.Equal(canonical, b) || s.Self != j.identity.Self || s.Domain != j.identity.Domain || s.Repository != j.identity.Repository || s.Epoch != j.identity.Epoch {
		return s, ErrProtocol
	}
	if s.Format == JournalIndexFormat {
		if s.Jobs != nil || !validJournalIndex(s.Pages) || !validID(s.IndexDigest) || s.IndexDigest != s.indexDigest() {
			return s, ErrProtocol
		}
		return s, nil
	}
	if s.Format != Format || s.Jobs == nil || s.Pages != nil || s.IndexDigest != "" || len(s.Jobs) > maxJobs {
		return s, ErrProtocol
	}
	return s, j.validateJobs(s.Jobs)
}
func (j *Journal) validateJobs(jobs map[string]Job) error {
	for id, job := range jobs {
		if !j.binding(job.Binding) || id != jobKey(job.Binding) || job.Attempt == 0 || !phase(job.Phase) || job.UpdatedUnix < 1 || job.Counters.ObjectBytesSubmitted < 0 || job.Counters.ObjectBytesReceived < 0 || job.Counters.ReadbackBytes < 0 {
			return ErrProtocol
		}
		if job.Binding.Kind == "recover" && job.Phase != "PENDING" && job.Phase != "TRANSFERRING" && job.Phase != "RELEASED" {
			return ErrProtocol
		}
		if job.LastReceipt != nil && !validReceipt(*job.LastReceipt, job.Binding) {
			return ErrProtocol
		}
		if job.Phase == "COMPLETE" && job.LastReceipt == nil {
			return ErrProtocol
		}
	}
	return nil
}
func OpenJournal(dir, self string, trust generation.Trust, initialize bool) (*Journal, error) {
	return OpenJournalAt(nil, dir, self, trust, initialize)
}
func OpenJournalAt(parent *os.Root, dir, self string, trust generation.Trust, initialize bool) (*Journal, error) {
	if !validID(self) || !validID(trust.Domain) || !validID(trust.Repository) || trust.Epoch == 0 {
		return nil, ErrDenied
	}
	r, e := localfs.Directory(parent, dir, false)
	if e != nil {
		return nil, e
	}
	j := &Journal{root: r, identity: journalState{Format: Format, Self: self, Domain: trust.Domain, Repository: trust.Repository, Epoch: trust.Epoch}}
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
			return nil, ErrDenied
		}
		s := j.identity
		s.Jobs = map[string]Job{}
		if e = j.save(s); e != nil {
			r.Close()
			return nil, e
		}
	}
	if e = j.verifyJournal(); e != nil {
		r.Close()
		return nil, e
	}
	return j, nil
}
func (j *Journal) Close() error { return j.root.Close() }
func lockFile(ctx context.Context, root *os.Root, name string) (func(), error) {
	f, e := localfs.OpenFile(root, name, os.O_CREATE|os.O_RDWR|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() {
		f.Close()
		return nil, ErrDenied
	}
	for {
		if e = ctx.Err(); e != nil {
			f.Close()
			return nil, e
		}
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if e == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
		}
		if e != syscall.EWOULDBLOCK && e != syscall.EAGAIN {
			f.Close()
			return nil, e
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}
func (j *Journal) with(ctx context.Context, key string, fn func(*journalState) error) error {
	unlock, e := lockFile(ctx, j.root, ".lock")
	if e != nil {
		return e
	}
	defer unlock()
	s, e := j.load()
	if e != nil {
		return e
	}
	if e := j.selectJournalPage(&s, key); e != nil {
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	return fn(&s)
}
func (j *Journal) Begin(ctx context.Context, b Binding) (Job, error) {
	return j.begin(ctx, b, false)
}

// A server must readmit a terminal operation under the same journal lock
// before it creates a pin or changes the replica. Client cleanup, by contrast,
// needs to see the last phase even when retrying an earlier operation.
func (j *Journal) begin(ctx context.Context, b Binding, readmit bool) (Job, error) {
	var result Job
	if !j.binding(b) {
		return result, ErrDenied
	}
	e := j.with(ctx, jobKey(b), func(s *journalState) error {
		k := jobKey(b)
		job, exists := s.Jobs[k]
		if exists && job.Binding != b {
			return ErrConflict
		}
		// Only PENDING can retry an uncertain POST. The same binding pins
		// the same generation, and no catalog or object GET was admitted yet.
		if exists && b.Kind == "recover" {
			if job.Phase != "RELEASED" {
				result = job
				if job.Phase != "PENDING" {
					return ErrConflict
				}
			}
			job.Phase, job.Counters = "PENDING", Counters{}
		}
		// Every inbound catalog attempt needs a fresh durable admission. A
		// previous TRANSFERRING phase must not authorize more bodies after a
		// refused retry. Keep the binding and any earlier successful receipt.
		if exists && readmit && (b.Kind == "serve" && job.Phase == "RELEASED" || b.Kind == "receive") {
			job.Phase = "PENDING"
		}
		if !exists {
			job = Job{Binding: b, Phase: "PENDING"}
		}
		if job.Attempt == ^uint64(0) {
			return ErrUnavailable
		}
		job.Attempt++
		job.UpdatedUnix = time.Now().Unix()
		s.Jobs[k] = job
		err := j.commit(ctx, *s)
		if err == nil || b.Kind != "recover" {
			result = job
		}
		return err
	})
	return result, e
}
func (j *Journal) Read(ctx context.Context, b Binding) (Job, error) {
	var result Job
	if !j.binding(b) {
		return result, ErrDenied
	}
	e := j.with(ctx, jobKey(b), func(s *journalState) error {
		job, ok := s.Jobs[jobKey(b)]
		if !ok {
			return ErrUnavailable
		}
		if job.Binding != b {
			return ErrConflict
		}
		result = job
		return nil
	})
	return result, e
}
func (j *Journal) Update(ctx context.Context, b Binding, state string, receipt *Receipt, c Counters) error {
	if !j.binding(b) || !phase(state) || (receipt != nil && !validReceipt(*receipt, b)) || (state == "COMPLETE" && receipt == nil) || c.ObjectBytesSubmitted < 0 || c.ObjectBytesReceived < 0 || c.ReadbackBytes < 0 {
		return ErrProtocol
	}
	return j.with(ctx, jobKey(b), func(s *journalState) error {
		k := jobKey(b)
		job, ok := s.Jobs[k]
		if !ok || job.Binding != b {
			return ErrConflict
		}
		if b.Kind == "recover" && state != "RELEASED" && !(job.Phase == "PENDING" && state == "TRANSFERRING") {
			return ErrConflict
		}
		job.Phase = state
		job.UpdatedUnix = time.Now().Unix()
		job.Counters = c
		if receipt != nil {
			copy := *receipt
			job.LastReceipt = &copy
		}
		s.Jobs[k] = job
		return j.commit(ctx, *s)
	})
}
func validReceipt(r Receipt, b Binding) bool {
	if b.Kind == "recover" {
		return false
	}
	target := b.Peer
	if b.Kind == "receive" || b.Kind == "pull" {
		target = b.Executor
	}
	level := r.Format == Format && (r.Verification == "target-full-read" || r.Verification == "client-full-readback" || r.Verification == "local-full-read") || r.Format == CachedReceiptFormat && r.Verification == "client-cached-readback" && b.Kind == "push"
	level = level || r.Format == WindowReceiptFormat && (r.Verification == "target-window-read" && (b.Kind == "receive" || b.Kind == "push") || r.Verification == "local-window-read" && b.Kind == "pull")
	return level && r.Target == target && r.Generation == b.Generation && r.CatalogDigest == b.Expected && r.Operation == b.Operation && r.ObservedUnix > 0
}
