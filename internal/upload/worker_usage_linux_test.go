package upload

import (
	"encoding/json"
	"syscall"
	"testing"
	"time"
)

type uploadWorkerUsage struct {
	ElapsedNS  int64 `json:"elapsedNS"`
	UserUS     int64 `json:"userUS"`
	SystemUS   int64 `json:"systemUS"`
	PeakRSSKiB int64 `json:"peakRSSKiB"`
}

func (u uploadWorkerUsage) valid() bool {
	return u.ElapsedNS > 0 && u.PeakRSSKiB > 0 && u.UserUS >= 0 && u.SystemUS >= 0 &&
		(u.UserUS > 0 || u.SystemUS > 0)
}

// Stop this worker's clock before signalling completion. A sibling may still
// be running, and the parent may join the children in a different order.
func (c *child) waitForUpload(started time.Time) {
	err := c.cmd.Wait()
	elapsed := time.Since(started)
	if c.onExit != nil {
		c.onExit(err)
	}
	// A restarted child must not inherit measurements from a previous run.
	c.usage = uploadWorkerUsage{}
	if err == nil {
		state := c.cmd.ProcessState
		if usage, ok := state.SysUsage().(*syscall.Rusage); ok && usage != nil {
			c.usage = uploadWorkerUsage{
				ElapsedNS:  elapsed.Nanoseconds(),
				UserUS:     state.UserTime().Microseconds(),
				SystemUS:   state.SystemTime().Microseconds(),
				PeakRSSKiB: int64(usage.Maxrss),
			}
		}
	}
	c.done <- err
}

func (c *child) checkedUsage(t *testing.T) uploadWorkerUsage {
	t.Helper()
	if !c.usage.valid() {
		t.Fatal("missing or invalid upload worker process measurements")
	}
	return c.usage
}

func TestUploadWorkerUsage(t *testing.T) {
	u := uploadWorkerUsage{123456789, 2300, 450, 8192}
	raw, err := json.Marshal(u)
	must(t, err)
	if !u.valid() || string(raw) != `{"elapsedNS":123456789,"userUS":2300,"systemUS":450,"peakRSSKiB":8192}` {
		t.Fatal("unexpected upload worker usage fields")
	}
	for _, cpu := range []uploadWorkerUsage{{1000, 1, 0, 1}, {1000, 0, 1, 1}} {
		if !cpu.valid() {
			t.Fatal("a single positive CPU counter is sufficient")
		}
	}
	for _, invalid := range []uploadWorkerUsage{
		{}, {0, 1, 1, 1}, {1, 0, 0, 1}, {1, -1, 2, 1}, {1, 2, -1, 1}, {1, 1, 1, 0},
	} {
		if invalid.valid() {
			t.Fatal("invalid upload worker usage accepted", invalid)
		}
	}
}
