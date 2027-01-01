package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
	"github.com/nd4y/outpost/internal/statefile"
	"golang.org/x/sys/unix"
)

func TestCaptureProgressRequiresCommittedState(t *testing.T) {
	f := setup(t, 1)
	ctx := t.Context()
	var samples []Progress
	f.options.OnProgress = func(p Progress) { samples = append(samples, p) }
	f.reopen(t)
	s, err := f.job.Status(ctx)
	must(t, err)
	want := Progress{Phase: "PLANNED", TotalFiles: 3, ObservedUnix: s.ObservedUnix}
	if len(samples) != 1 || samples[0] != want {
		t.Fatalf("resume samples %v, want %v", samples, want)
	}
	raw, err := json.Marshal(samples[0])
	must(t, err)
	if string(raw) != fmt.Sprintf(`{"phase":"PLANNED","completedFiles":0,"totalFiles":3,"observedUnix":%d}`, s.ObservedUnix) {
		t.Fatalf("unexpected progress fields %s", raw)
	}

	must(t, f.job.state.SetAdmission(ctx, func(string, int) (func(bool) error, error) {
		return nil, statefile.ErrCapacity
	}))
	if err := f.job.Run(ctx); !errors.Is(err, statefile.ErrCapacity) || len(samples) != 1 {
		t.Fatalf("denied state write produced %v, samples %v", err, samples)
	}
}

func TestCaptureProgressRejectsCorruptResumePlan(t *testing.T) {
	f := setup(t, 1)
	must(t, f.job.state.Write("plan.json", []byte("{}")))
	must(t, f.job.Close())
	f.job = nil
	o := f.options
	o.Initialize = false
	o.OnProgress = func(Progress) { t.Error("reported progress for a corrupt plan") }
	job, err := Open(t.Context(), o)
	if job != nil {
		job.Close()
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("corrupt plan accepted or wrong error: %v", err)
	}
}

func TestCaptureReadProgressBoundsAndFinalSample(t *testing.T) {
	ctx := t.Context()
	var samples []Progress
	r := fileReadProgress{sample: func(p Progress) { samples = append(samples, p) }}
	s := State{Phase: "CAPTURING", CompletedFiles: 1, ObservedUnix: 10}
	for _, id := range []filekit.SourceIdentity{
		{Mode: unix.S_IFREG, Size: -1}, {Mode: unix.S_IFREG, Size: 0},
		{Mode: unix.S_IFREG, Size: filekit.MaxFileBytes + 1}, {Mode: unix.S_IFLNK, Size: 1},
	} {
		if r.forEntry(ctx, &s, 3, id) != ctx {
			t.Fatalf("unexpected observer for mode %d size %d", id.Mode, id.Size)
		}
	}
	p := Progress{Phase: s.Phase, CompletedFiles: 1, TotalFiles: 3, ObservedUnix: 10, CurrentFileSize: filekit.MaxFileBytes}
	start := time.Unix(10, 0)
	r.observe(p, 1, start.Add(-time.Second))
	r.observe(p, 0, start)
	r.observe(p, 1, start)
	r.observe(p, 2, start.Add(time.Second-time.Nanosecond))
	r.observe(p, 3, start.Add(time.Second))
	r.observe(p, filekit.MaxFileBytes, start.Add(time.Second))
	r.observe(p, filekit.MaxFileBytes+1, start.Add(2*time.Second))
	if len(samples) != 3 || samples[0].CurrentFileBytes != 1 || samples[1].CurrentFileBytes != 3 ||
		samples[2].CurrentFileBytes != filekit.MaxFileBytes || samples[2].ObservedUnix != 11 {
		t.Fatalf("unexpected read samples %v", samples)
	}
	if p.CurrentFileBytes != 0 || p.ObservedUnix != 10 || s.ObservedUnix != 10 || s.CompletedFiles != 1 {
		t.Fatal("sampling changed the saved count or timestamp")
	}
	p.CompletedFiles, p.CurrentFileSize = 2, 5
	r.observe(p, 5, start.Add(time.Second))
	raw, err := json.Marshal(samples[len(samples)-1])
	must(t, err)
	if len(samples) != 4 || string(raw) != `{"phase":"CAPTURING","completedFiles":2,"totalFiles":3,"observedUnix":11,"currentFileBytes":5,"currentFileSize":5}` {
		t.Fatalf("next file did not reset the byte count %s", raw)
	}
}

func TestCaptureReadProgressClearsAfterReceipt(t *testing.T) {
	f := setup(t, 1)
	var samples []Progress
	f.options.OnProgress = func(p Progress) { samples = append(samples, p) }
	f.reopen(t)
	must(t, f.job.Run(t.Context()))
	// The plan contains a directory, its regular file and a symbolic link.
	lastRead := -1
	for i, p := range samples {
		if p.CurrentFileBytes == 0 && p.CurrentFileSize == 0 {
			continue
		}
		if p.Phase != "CAPTURING" || p.CompletedFiles != 1 || p.TotalFiles != 3 ||
			p.CurrentFileSize != int64(len(f.content)) || p.CurrentFileBytes <= 0 || p.CurrentFileBytes > p.CurrentFileSize {
			t.Fatalf("unexpected active file %v", p)
		}
		lastRead = i
	}
	if lastRead < 0 || lastRead+1 >= len(samples) || samples[lastRead].CurrentFileBytes != int64(len(f.content)) {
		t.Fatalf("missing full source read %v", samples)
	}
	if p := samples[lastRead+1]; p.Phase != "CAPTURING" || p.CompletedFiles != 2 || p.CurrentFileBytes != 0 || p.CurrentFileSize != 0 {
		t.Fatalf("read count survived a saved receipt %v", p)
	}
}
