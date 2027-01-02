package peer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nd4y/outpost/internal/diskbudget"
	"github.com/nd4y/outpost/internal/generation"
)

// A full v1 journal is still the authoritative state until both pages have
// been synced and jobs.json is replaced. No job is forgotten. Resuming a
// transfer or retrying cleanup uses the same lookup as before the split.
const (
	JournalIndexFormat = "outpost-peer-journal-2"
	journalPageFormat  = "outpost-peer-journal-page-1"
	maxJournalPages    = 64
)

type journalPageRef struct {
	ID     int    `json:"id"`
	Slot   int    `json:"slot"`
	Upper  string `json:"upper"`
	Count  int    `json:"count"`
	Active int    `json:"active"`
	Digest string `json:"digest"`
}

type journalPage struct {
	Format string         `json:"format"`
	ID     int            `json:"id"`
	Jobs   map[string]Job `json:"jobs"`
}

func (p journalPageRef) name() string {
	return fmt.Sprintf("jobs-page-%02d-%d.json", p.ID, p.Slot)
}

func activeJobs(jobs map[string]Job) int {
	count := 0
	for _, job := range jobs {
		if job.Phase != "COMPLETE" && job.Phase != "RELEASED" {
			count++
		}
	}
	return count
}

// The sorted inclusive upper bounds give each operation exactly one possible
// home. Page IDs are stable even when an earlier range splits.
func validJournalIndex(pages []journalPageRef) bool {
	if len(pages) < 2 || len(pages) > maxJournalPages {
		return false
	}
	var ids [maxJournalPages]bool
	active := 0
	lower := ""
	for _, p := range pages {
		if p.ID < 0 || p.ID >= len(pages) || ids[p.ID] || p.Slot < 0 || p.Slot > 1 ||
			!validID(p.Upper) || p.Upper <= lower || !validID(p.Digest) || p.Count < 1 || p.Count > maxJobs || p.Active < 0 || p.Active > p.Count {
			return false
		}
		ids[p.ID] = true
		lower = p.Upper
		active += p.Active
	}
	return active <= maxJobs && lower == strings.Repeat("f", 64)
}

func (j *Journal) decodeJournalPage(raw []byte, id int) (map[string]Job, error) {
	var p journalPage
	if decode(raw, &p, maxJournal) != nil || p.Format != journalPageFormat || p.ID != id ||
		len(p.Jobs) == 0 || len(p.Jobs) > maxJobs || j.validateJobs(p.Jobs) != nil {
		return nil, ErrProtocol
	}
	encoded, err := json.Marshal(p)
	if err != nil || !bytes.Equal(encoded, raw) {
		return nil, ErrProtocol
	}
	return p.Jobs, nil
}

func (j *Journal) readJournalPage(pages []journalPageRef, index int) (map[string]Job, error) {
	p := pages[index]
	raw, err := regularRead(j.root, p.name(), maxJournal)
	if err != nil {
		return nil, errors.Join(ErrProtocol, err)
	}
	if generation.Hash(raw) != p.Digest {
		return nil, ErrProtocol
	}
	jobs, err := j.decodeJournalPage(raw, p.ID)
	if err != nil || len(jobs) != p.Count || activeJobs(jobs) != p.Active {
		return nil, ErrProtocol
	}
	for k := range jobs {
		if k > p.Upper || index > 0 && k <= pages[index-1].Upper {
			return nil, ErrProtocol
		}
	}
	return jobs, nil
}

// Opening a paged journal checks every referenced page against one locked
// index. Ordinary requests only load the page for their own operation.
func (j *Journal) verifyJournal() error {
	s, err := j.load()
	if err != nil || s.Format != JournalIndexFormat {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	unlock, err := lockFile(ctx, j.root, ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	s, err = j.load()
	if err != nil {
		return err
	}
	if s.Format != JournalIndexFormat {
		return ErrProtocol
	}
	for i := range s.Pages {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := j.readJournalPage(s.Pages, i); err != nil {
			return err
		}
	}
	return nil
}

func (j *Journal) selectJournalPage(s *journalState, key string) error {
	if s.Format != JournalIndexFormat {
		return nil
	}
	i := sort.Search(len(s.Pages), func(i int) bool { return s.Pages[i].Upper >= key })
	if i == len(s.Pages) {
		return ErrProtocol
	}
	jobs, err := j.readJournalPage(s.Pages, i)
	if err != nil {
		return err
	}
	s.selected = i
	s.Jobs = jobs
	return nil
}

// The root checksum also covers the active counts of pages outside the
// current key range. A damaged count must never admit an extra operation.
func (s journalState) indexDigest() string {
	s.IndexDigest = ""
	raw, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	return generation.Hash(raw)
}

type journalWrite struct {
	name string
	raw  []byte
}

// Prepare the next slot without touching the old revision. Validate both
// destination pages before consuming the first byte of the spool.
func (j *Journal) planPage(ctx context.Context, p journalPageRef, jobs map[string]Job, plan *[]journalWrite) (journalPageRef, error) {
	if err := ctx.Err(); err != nil {
		return p, err
	}
	name := p.name()
	if prior, err := regularRead(j.root, name, maxJournal); err == nil {
		if _, err = j.decodeJournalPage(prior, p.ID); err != nil {
			return p, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return p, err
	}
	b, err := json.Marshal(journalPage{Format: journalPageFormat, ID: p.ID, Jobs: jobs})
	if err != nil {
		return p, err
	}
	p.Digest = generation.Hash(b)
	p.Count = len(jobs)
	p.Active = activeJobs(jobs)
	*plan = append(*plan, journalWrite{name, b})
	return p, nil
}

func (j *Journal) commitPages(ctx context.Context, plan []journalWrite) (err error) {
	writes := make([]diskbudget.Write, len(plan))
	for i, r := range plan {
		if len(r.raw) == 0 || len(r.raw) > maxJournal {
			return ErrProtocol
		}
		writes[i] = diskbudget.Write{Name: r.name, Size: len(r.raw)}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	var completed int
	var uncertain bool
	if j.AdmitBatch != nil {
		finish, e := j.AdmitBatch(ctx, writes)
		if e != nil {
			return e
		}
		defer func() { err = errors.Join(err, finish(completed, uncertain)) }()
	}
	for _, r := range plan {
		if err = ctx.Err(); err != nil {
			return err
		}
		if j.CheckWrite != nil {
			if err = j.CheckWrite(ctx); err != nil {
				return err
			}
		}
		if j.AdmitBatch == nil {
			if err = j.writeRecord(ctx, r.name, r.raw); err != nil {
				return err
			}
			continue
		}
		uncertain = true
		if err = j.writeState(ctx, r.name, r.raw); err != nil {
			return err
		}
		completed++
		uncertain = false
	}
	return nil
}

func (j *Journal) savePaged(ctx context.Context, s journalState) error {
	jobs := s.Jobs
	i := s.selected
	if s.Format == Format {
		// The legacy map is split only on first overflow. Its jobs.json remains
		// readable by existing installations until that specific admission.
		s.Format = JournalIndexFormat
		s.Pages = []journalPageRef{{ID: 0, Upper: strings.Repeat("f", 64), Slot: 1}}
	}
	if len(jobs) > maxJobs+1 || len(jobs) == 0 || i < 0 || i >= len(s.Pages) {
		return ErrProtocol
	}
	active := activeJobs(jobs)
	for k, p := range s.Pages {
		if k != i {
			active += p.Active
		}
	}
	if active > maxJobs {
		return ErrUnavailable
	}
	var plan []journalWrite
	current := s.Pages[i]
	current.Slot ^= 1
	if len(jobs) > maxJobs {
		if len(s.Pages) >= maxJournalPages {
			return ErrCapacity
		}
		keys := make([]string, 0, len(jobs))
		for k := range jobs {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		left := make(map[string]Job, len(jobs)/2)
		for _, k := range keys[:len(keys)/2] {
			left[k] = jobs[k]
			delete(jobs, k)
		}
		page := journalPageRef{ID: len(s.Pages), Upper: keys[len(keys)/2-1]}
		staged, err := j.planPage(ctx, page, left, &plan)
		if err != nil {
			return err
		}
		s.Pages = slices.Insert(s.Pages, i, staged)
		i++
	}
	staged, err := j.planPage(ctx, current, jobs, &plan)
	if err != nil {
		return err
	}
	s.Pages[i] = staged
	s.Jobs = nil
	if !validJournalIndex(s.Pages) {
		return ErrProtocol
	}
	s.IndexDigest = s.indexDigest()
	if !validID(s.IndexDigest) {
		return ErrProtocol
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return j.commitPages(ctx, append(plan, journalWrite{"jobs.json", b}))
}
