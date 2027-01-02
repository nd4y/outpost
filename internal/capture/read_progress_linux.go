package capture

import (
	"context"
	"time"

	"github.com/nd4y/outpost/internal/filekit"
)

// Keep the sampling interval local to a single capture attempt. Each file
// gets its own snapshot of the last saved count, never a pointer to live state.
type fileReadProgress struct {
	sample func(Progress)
	last   time.Time
}

func (r *fileReadProgress) forEntry(ctx context.Context, s *State, total int, id filekit.SourceIdentity) context.Context {
	if id.Kind() != "regular" || id.Size <= 0 || id.Size > filekit.MaxFileBytes {
		return ctx
	}
	p := Progress{
		Phase: s.Phase, CompletedFiles: s.CompletedFiles, TotalFiles: total,
		ObservedUnix: s.ObservedUnix, CurrentFileSize: id.Size,
	}
	return filekit.WithSourceReadObserver(ctx, func(read int64) {
		r.observe(p, read, time.Now())
	})
}

func (r *fileReadProgress) observe(p Progress, read int64, now time.Time) {
	if read <= 0 || read > p.CurrentFileSize || now.Unix() < p.ObservedUnix ||
		read < p.CurrentFileSize && now.Sub(r.last) < time.Second {
		return
	}
	p.CurrentFileBytes, p.ObservedUnix = read, now.Unix()
	r.last = now
	r.sample(p)
}
