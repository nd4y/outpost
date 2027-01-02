package upload

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"github.com/nd4y/outpost/internal/localfs"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/nd4y/outpost/internal/statefile"
	"github.com/nd4y/outpost/internal/storage"
)

const maxJournal = 8 << 20
const moveJournalFormat = "outpost-external-move-journal-1"

func journalFormat(p Plan) string {
	if p.Profile.WriteMode == storage.WebDAVMoveMode {
		return moveJournalFormat
	}
	return Format
}

type Progress struct {
	Round          int64  `json:"round"`
	Attempts       uint64 `json:"attempts"`
	Complete       bool   `json:"complete"`
	SubmittedBytes int64  `json:"submittedBytes"`
}
type Receipt struct {
	Target       string `json:"targetProfile"`
	Generation   string `json:"generation"`
	Operation    string `json:"operationId"`
	Executor     string `json:"executor"`
	Verification string `json:"verification"`
	ObservedUnix int64  `json:"observedUnix"`
}
type State struct {
	Format        string              `json:"format"`
	Plan          string              `json:"planDigest"`
	Worker        string              `json:"worker"`
	Revision      uint64              `json:"revision"`
	Phase         string              `json:"phase"`
	Parts         map[string]Progress `json:"parts"`
	Receipt       *Receipt            `json:"receipt,omitempty"`
	MoveBookReady bool                `json:"moveBookReady,omitempty"`
}
type Journal struct {
	root           *os.Root
	plan           Plan
	planID, worker string
	authority      Authority
	tasks          map[string]bool
	Admit          statefile.Admission
	CheckWrite     func(context.Context, string, int) error
	Readback       ReadbackOptions
	Guard          func(context.Context) error
	// BeforeRepairWrite is called outside state edits, only for missing-part repairs.
	BeforeRepairWrite func(context.Context) error
	Fault             func(string) error
}

func regular(root *os.Root, name string, max int) ([]byte, error) {
	f, e := localfs.OpenFile(root, name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	return readRegular(f, max)
}
func readRegular(f *os.File, max int) ([]byte, error) {
	s, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !s.Mode().IsRegular() || s.Size() < 1 || s.Size() > int64(max) {
		return nil, ErrDenied
	}
	data, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil {
		return nil, e
	}
	if len(data) > max || int64(len(data)) != s.Size() {
		return nil, ErrDenied
	}
	return data, nil
}
func syncDir(root *os.Root) error {
	f, e := root.Open(".")
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func atomicFile(root *os.Root, name string, data []byte) error {
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return e
	}
	temp := ".pending-" + hex.EncodeToString(nonce[:])
	f, e := localfs.OpenFile(root, temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer root.Remove(temp)
	_, e = f.Write(data)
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
	return syncDir(root)
}
func lock(ctx context.Context, root *os.Root, name string) (func(), error) {
	f, e := localfs.OpenFile(root, name, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() {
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
func Open(dir string, raw []byte, worker string, a Authority, initialize bool) (*Journal, error) {
	if !filepath.IsAbs(dir) {
		return nil, ErrDenied
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return nil, e
	}
	return openJournalRoot(r, raw, worker, a, initialize)
}
func openJournalRoot(r *os.Root, raw []byte, worker string, a Authority, initialize bool) (*Journal, error) {
	p, e := Verify(raw, a)
	if e != nil {
		r.Close()
		return nil, e
	}
	if _, ok := p.worker(worker); !ok {
		r.Close()
		return nil, ErrDenied
	}
	a.Planner = append([]byte(nil), a.Planner...)
	a.Generation.Writer = append([]byte(nil), a.Generation.Writer...)
	a.Generation.Maintenance = append([]byte(nil), a.Generation.Maintenance...)
	j := &Journal{root: r, plan: p, planID: storage.Hash(raw), worker: worker, authority: a, tasks: map[string]bool{}}
	tasks, _ := p.Tasks()
	for _, task := range tasks {
		j.tasks[task.Part.ID] = true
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
			return nil, ErrDenied
		}
		if e = atomicFile(r, "plan.json", raw); e != nil {
			r.Close()
			return nil, e
		}
		if e = j.save(State{Format: journalFormat(p), Plan: j.planID, Worker: worker, Phase: "PENDING", Parts: map[string]Progress{}}); e != nil {
			r.Close()
			return nil, e
		}
	}
	saved, e := regular(r, "plan.json", MaxPlan)
	if e != nil || !bytes.Equal(saved, raw) {
		r.Close()
		return nil, ErrConflict
	}
	if _, e = j.load(); e != nil {
		r.Close()
		return nil, e
	}
	return j, nil
}
func (j *Journal) Close() error { return j.root.Close() }
func (j *Journal) save(s State) error {
	raw, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if len(raw) > maxJournal {
		return ErrDenied
	}
	return statefile.Guard(j.Admit, "state.json", len(raw), func() error { return atomicFile(j.root, "state.json", raw) })
}
func (j *Journal) load() (State, error) {
	s, _, err := j.loadSized()
	return s, err
}

func (j *Journal) loadSized() (State, int, error) {
	raw, err := regular(j.root, "state.json", maxJournal)
	if err != nil {
		return State{}, 0, err
	}
	s, err := j.decodeState(raw)
	return s, len(raw), err
}

func (j *Journal) decodeState(raw []byte) (State, error) {
	var s State
	if storage.Decode(raw, &s, maxJournal) != nil || s.Format != journalFormat(j.plan) || s.Plan != j.planID || s.Worker != j.worker || s.Parts == nil || len(s.Parts) > MaxTasks {
		return s, ErrConflict
	}
	if s.Format == moveJournalFormat && !s.MoveBookReady && (len(s.Parts) != 0 || s.Receipt != nil) || s.Format != moveJournalFormat && s.MoveBookReady {
		return s, ErrConflict
	}
	if s.Phase != "PENDING" && s.Phase != "TRANSFERRING" && s.Phase != "RETRYABLE" && s.Phase != "COMPLETE" {
		return s, ErrDenied
	}
	for id, p := range s.Parts {
		if !j.tasks[id] || p.Round < 0 || p.Attempts == 0 || p.SubmittedBytes < 0 {
			return s, ErrDenied
		}
	}
	if s.Receipt != nil {
		r := s.Receipt
		if r.Target != j.plan.Profile.ID() || r.Generation != j.plan.Generation || r.Operation != j.plan.Operation || r.Executor != j.worker || !validVerification(r.Verification) || r.ObservedUnix < 1 {
			return s, ErrDenied
		}
	}
	if s.Phase == "COMPLETE" && s.Receipt == nil {
		return s, ErrDenied
	}
	return s, nil
}
func (j *Journal) edit(ctx context.Context, fn func(*State) error) error {
	unlock, e := lock(ctx, j.root, "state.lock")
	if e != nil {
		return e
	}
	defer unlock()
	s, e := j.load()
	if e != nil {
		return e
	}
	if e = fn(&s); e != nil {
		return e
	}
	if s.Revision == ^uint64(0) {
		return ErrDenied
	}
	s.Revision++
	return j.save(s)
}
func (j *Journal) Status(ctx context.Context) (State, error) {
	unlock, e := lock(ctx, j.root, "state.lock")
	if e != nil {
		return State{}, e
	}
	defer unlock()
	return j.load()
}

func (j *Journal) moveBookOptions() storage.MoveBookOptions {
	return storage.MoveBookOptions{Parent: j.root, Directory: "move-attempts",
		Scope:   storage.Hash([]byte(moveJournalFormat + "/" + j.planID + "/" + j.worker)),
		Profile: j.plan.Profile, Guard: j.Guard}
}

// openMoveBook runs under the worker lease, before the first external write.
// Its ready bit prevents a lost directory from becoming a fresh attempt scope.
func (j *Journal) openMoveBook(ctx context.Context) (*storage.MoveBook, error) {
	s, e := j.Status(ctx)
	if e != nil {
		return nil, e
	}
	var admit statefile.Admission
	if j.Admit != nil {
		admit = func(name string, size int) (func(bool) error, error) {
			return j.Admit("move-attempts/"+name, size)
		}
	}
	options := j.moveBookOptions()
	options.Initialize, options.Admission, options.Fault = !s.MoveBookReady, admit, j.Fault
	book, e := storage.OpenMoveBook(ctx, options)
	if e != nil {
		return nil, e
	}
	if !s.MoveBookReady {
		if e = j.edit(ctx, func(s *State) error { s.MoveBookReady = true; return nil }); e != nil {
			book.Close()
			return nil, e
		}
	}
	return book, nil
}
func (j *Journal) beginPart(ctx context.Context, id string, round int64) error {
	return j.edit(ctx, func(s *State) error {
		p := s.Parts[id]
		if !j.tasks[id] || round < 0 || p.Attempts == ^uint64(0) {
			return ErrDenied
		}
		p.Round = round
		p.Attempts++
		p.Complete = false
		s.Parts[id] = p
		s.Phase = "TRANSFERRING"
		return nil
	})
}

// checkPreparedPart rechecks capacity for a retry of an already durable intent.
// The earlier pending intent still protects crash recovery. Completed progress
// is saved separately. Attempts counts durable preparations, not RPCs.
func (j *Journal) checkPreparedPart(ctx context.Context, id string, round int64) error {
	if j.Guard != nil {
		if err := j.Guard(ctx); err != nil {
			return err
		}
	}
	unlock, err := lock(ctx, j.root, "state.lock")
	if err != nil {
		return err
	}
	defer unlock()
	s, size, err := j.loadSized()
	if err != nil {
		return err
	}
	p, ok := s.Parts[id]
	if !ok || !j.tasks[id] || p.Complete || round < 0 || p.Attempts == ^uint64(0) || s.Revision == ^uint64(0) {
		return ErrDenied
	}
	// decodeState requires canonical JSON. Only these three nonnegative
	// integers would change, so the exact size follows from their widths.
	width := func(n uint64) int {
		digits := 1
		for n >= 10 {
			n /= 10
			digits++
		}
		return digits
	}
	size += width(s.Revision+1) - width(s.Revision)
	size += width(p.Attempts+1) - width(p.Attempts)
	size += width(uint64(round)) - width(uint64(p.Round))
	if size > maxJournal {
		return ErrDenied
	}
	if j.CheckWrite != nil {
		return j.CheckWrite(ctx, "state.json", size)
	}
	if j.Admit == nil {
		return ctx.Err()
	}
	// Keep the existing admission contract for callers without a read-only
	// capacity check. Its completion result follows the caller's policy.
	finish, err := j.Admit("state.json", size)
	if err != nil {
		return err
	}
	if finish == nil {
		return ErrDenied
	}
	return finish(false)
}

func (j *Journal) donePart(ctx context.Context, id string, round, submitted int64) error {
	return j.edit(ctx, func(s *State) error {
		p, ok := s.Parts[id]
		if !ok || round < 0 || submitted < 0 || p.SubmittedBytes > int64(^uint64(0)>>1)-submitted {
			return ErrDenied
		}
		p.Complete = true
		p.Round = round
		p.SubmittedBytes += submitted
		s.Parts[id] = p
		return nil
	})
}
