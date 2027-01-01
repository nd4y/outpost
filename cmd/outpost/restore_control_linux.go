package main

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/nd4y/outpost/internal/storage"
	"golang.org/x/sys/unix"
)

// Both endpoints use the existing private socketpair admission. Only one
// can be selected. A progress-only reader retains its original wire format.
type restoreObservation struct {
	progress, control restoreProgressSocket
}

func (o restoreObservation) observer(live context.Context) func(int, int) error {
	if o.control == 0 {
		return o.progress.observer()
	}
	p := restoreControl{fd: int(o.control)}
	return func(checked, total int) error {
		return p.checkpoint(live, checked, total)
	}
}

// A pause must not outlive the credentials used for this particular read.
// Use the original CLI context for publication and the existing audit path.
func (o restoreObservation) externalObserver(ctx context.Context, expires time.Time) (func(int, int) error, context.CancelFunc) {
	if o.control == 0 {
		return o.progress.observer(), func() {}
	}
	live, cancel := context.WithDeadlineCause(ctx, expires, storage.ErrCredentialsExpired)
	return o.observer(live), cancel
}

// One instance belongs to one selected read. Only its synchronous block
// callback advances the sequence. Odd numbers pause, even numbers resume.
type restoreControl struct {
	fd       int
	sequence int
}

func (p *restoreControl) paused() bool { return p.sequence%2 == 1 }

func (p *restoreControl) advance() bool {
	// End on an even sequence so every accepted pause can be resumed.
	if p.sequence >= 1<<31-2 {
		return false
	}
	action := "pause "
	if p.paused() {
		action = "resume "
	}
	want := action + strconv.Itoa(p.sequence+1)
	// One complete datagram, including its canonical decimal spelling.
	// Keep the buffer larger than any valid command so truncation cannot
	// match. Bound work even if stale or malformed messages keep arriving.
	var data [32]byte
	for range 16 {
		n, _, err := unix.Recvfrom(p.fd, data[:], unix.MSG_DONTWAIT)
		if err != nil {
			return false
		}
		if string(data[:n]) == want {
			p.sequence++
			return true
		}
	}
	return false
}

func (p *restoreControl) report(checked, total int) error {
	raw, err := json.Marshal(struct {
		Format  string `json:"format"`
		Checked int    `json:"checked"`
		Total   int    `json:"total"`
		Control int    `json:"control"`
		Paused  bool   `json:"paused"`
	}{restoreProgressFormat, checked, total, p.sequence, p.paused()})
	if err != nil {
		return err
	}
	err = unix.Send(p.fd, raw, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
	// Never block a running read on a slow observer. While paused, retry
	// transient send failures and abort if the controller has disappeared.
	if p.paused() && err != nil && err != unix.EAGAIN && err != unix.EINTR && err != unix.ENOBUFS {
		return context.Canceled
	}
	return nil
}

func (p *restoreControl) checkpoint(ctx context.Context, checked, total int) error {
	if checked == total {
		// No command can pause publication after the last block.
		return p.report(checked, total)
	}
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if checked == 0 {
		if err := p.report(checked, total); err != nil {
			return err
		}
	}
	if p.advance() || checked != 0 {
		if err := p.report(checked, total); err != nil {
			return err
		}
	}
	if !p.paused() {
		return context.Cause(ctx)
	}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for i := 1; ; i++ {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-tick.C:
		}
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if p.advance() || i%5 == 0 {
			if err := p.report(checked, total); err != nil {
				return err
			}
			if !p.paused() {
				return context.Cause(ctx)
			}
		}
	}
}
