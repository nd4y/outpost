package sourceagent

import (
	"errors"
	"testing"

	"github.com/nd4y/outpost/internal/capture"
)

func TestRunWithCaptureProgressResumesOnlySavedCounts(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	must(t, f.a.Prepare(ctx, f.intent(t, 1, "")))
	stop := errors.New("stop before recording file count")
	f.a.Fault = func(point string) error {
		if point == "source-file-durable" {
			return stop
		}
		return nil
	}
	var first []capture.Progress
	if err := f.a.RunWithCaptureProgress(ctx, func(p capture.Progress) {
		first = append(first, p)
	}); !errors.Is(err, stop) {
		t.Fatalf("file interruption: %v", err)
	}
	if len(first) < 3 || first[0].Phase != "PLANNED" || first[1].Phase != "CAPTURING" {
		t.Fatalf("initial samples %v", first)
	}
	const size = int64(len("source") * 65536)
	var read int64
	for i, p := range first {
		if p.CompletedFiles != 0 || p.TotalFiles != 1 || p.ObservedUnix <= 0 {
			t.Fatalf("premature progress %v", p)
		}
		if i < 2 {
			if p.CurrentFileBytes != 0 || p.CurrentFileSize != 0 {
				t.Fatalf("bytes before reading %v", p)
			}
			continue
		}
		if p.Phase != "CAPTURING" || p.CurrentFileSize != size || p.CurrentFileBytes <= read || p.CurrentFileBytes > size {
			t.Fatalf("invalid source read %v", p)
		}
		read = p.CurrentFileBytes
	}
	if read != size {
		t.Fatalf("last read %d, want %d", read, size)
	}
	initialCount := len(first)

	f.reopen(t)
	stop = errors.New("stop before advancing agent head")
	f.a.Fault = func(point string) error {
		if point == "source-agent-before-head" {
			return stop
		}
		return nil
	}
	var resumed []capture.Progress
	if err := f.a.RunWithCaptureProgress(ctx, func(p capture.Progress) {
		resumed = append(resumed, p)
	}); !errors.Is(err, stop) {
		t.Fatalf("head interruption: %v", err)
	}
	if len(resumed) < 3 || resumed[0] != first[1] || resumed[len(resumed)-1].Phase != "COMPLETE" {
		t.Fatalf("resume samples %v", resumed)
	}
	var counted bool
	for i, p := range resumed {
		if p.CurrentFileBytes != 0 || p.CurrentFileSize != 0 {
			t.Fatalf("replayed bytes for a file with a saved receipt %v", p)
		}
		if p.TotalFiles != 1 || p.CompletedFiles < 0 || p.CompletedFiles > 1 ||
			i > 0 && (p.CompletedFiles < resumed[i-1].CompletedFiles || p.ObservedUnix < resumed[i-1].ObservedUnix) {
			t.Fatalf("invalid resume sequence %v", resumed)
		}
		if p.Phase == "CAPTURING" && p.CompletedFiles == 1 {
			counted = true
		}
	}
	if !counted {
		t.Fatalf("missing saved count before sealing %v", resumed)
	}

	n := len(resumed)
	f.a.Fault = nil
	must(t, f.a.Run(ctx))
	if len(first) != initialCount || len(resumed) != n {
		t.Fatal("observer leaked into another run")
	}
}
